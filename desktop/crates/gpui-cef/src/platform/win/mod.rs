//! Windows CEF backend: child `HWND` embedding with `RuntimeStyle::CHROME`
//! chromeless child windows (`chrome_child_window`) and CEF's Windows sandbox
//! bootstrap kept intact.
//!
//! # Architecture
//!
//! - Uses Strategy A from `docs/research/desktop-windows-linux-port.md`:
//!   extracts the GPUI window's native `HWND` via `raw_window_handle`, parents
//!   a CEF `RuntimeStyle::CHROME` chromeless child `HWND` (`WindowInfo::set_as_child`),
//!   and tracks GPUI layout bounds in physical pixels via `SetWindowPos`.
//!   `RuntimeStyle::CHROME` wires `BrowserWebContentsDelegate::RequestPointerLock`
//!   so Chromium's native `PointerLockController` + Win32 mouse lock work
//!   without a `CefPermissionHandler` (`AlloyBrowserHostImpl` does not override
//!   `WebContentsDelegate::RequestPointerLock` and rejects every lock request
//!   with `kUnknownError`).
//! - Drives CEF with `external_message_pump = 1` via a hidden `HWND_MESSAGE`
//!   timer window ([`pump`]) so CEF continues pumping during Windows modal
//!   resize loops without fighting GPUI's Win32 message loop.
//! - Preserves CEF's Windows sandbox bootstrap (`bootstrap.exe` -> `RunWinMain`
//!   supplying `HINSTANCE` + `windows_sandbox_info`): `Settings::no_sandbox` is
//!   unconditionally `0` and no sandbox- or site-isolation-weakening flags are
//!   ever added.

mod context_menu;
mod devtools;
mod handlers;
mod input;
mod pump;

pub use self::context_menu::WindowsContextAction;

use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicPtr, Ordering},
        OnceLock,
    },
};

use cef::{
    browser_host_create_browser, execute_process, initialize, BrowserSettings, CefString,
    CefStringList, CefStringUtf16, ImplBrowser, ImplBrowserHost, ImplFrame, MainArgs, Rect,
    RuntimeStyle, Settings, State, WindowInfo, ZoomCommand,
};
use gpui::{
    div, prelude::*, App, Bounds, Context, Element, ElementId, FocusHandle, GlobalElementId,
    InspectorElementId, LayoutId, Pixels, Render, Style, Subscription, Window,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::{
    Foundation::{HWND, LPARAM, POINT, RECT, WPARAM},
    Graphics::Gdi::{
        BitBlt, ClientToScreen, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject,
        GetDC, MapWindowPoints, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        CAPTUREBLT, DIB_RGB_COLORS, HGDIOBJ, SRCCOPY,
    },
    Storage::Xps::{PrintWindow, PRINT_WINDOW_FLAGS, PW_CLIENTONLY},
    UI::{
        Input::KeyboardAndMouse::{GetFocus, MapVirtualKeyW, MAPVK_VK_TO_VSC},
        WindowsAndMessaging::{
            ChildWindowFromPointEx, GetClientRect, GetWindow, PostMessageW, CWP_SKIPDISABLED,
            CWP_SKIPINVISIBLE, GW_CHILD, PW_RENDERFULLCONTENT, WM_KEYDOWN, WM_KEYUP,
            WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WS_EX_NOACTIVATE, WS_VISIBLE,
        },
    },
};

use self::handlers::{AppConfig, GpuiCefWinApp, GpuiCefWinClient, PhysicalRect, Shared};
use crate::{Error, RuntimeOptions, WebviewOptions};

/// Chromium's zoom factor base per CEF zoom level step.
const ZOOM_STEP: f64 = 1.2;

/// Optional `HINSTANCE` supplied by CEF's `bootstrap.exe` (`RunWinMain`).
static BOOTSTRAP_INSTANCE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
/// `windows_sandbox_info` supplied by CEF's `bootstrap.exe` (`RunWinMain`).
static BOOTSTRAP_SANDBOX_INFO: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
/// Set once [`execute_windows_subprocess`] has run `cef::execute_process`.
static SUBPROCESS_EXECUTED: AtomicBool = AtomicBool::new(false);
/// Resolved `Settings::browser_subprocess_path` used for sandboxed CEF child
/// processes (`<ProductName> Helper.exe`), recorded for smoke diagnostics.
static BROWSER_SUBPROCESS_PATH: OnceLock<Option<String>> = OnceLock::new();

/// Locates the sibling `<exe_stem> Helper.exe` sandbox subprocess bootstrapper.
///
/// Using a dedicated `bootstrap.exe` + minimal helper DLL (`RunWinMain`) keeps
/// Win32k-locked renderer/utility subprocesses from loading the full GPUI
/// browser DLL (whose static `user32.dll`/`gdi32.dll`/DirectX imports fail
/// `DllMain` under `MITIGATION_WIN32K_DISABLE`).
fn windows_helper_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    let helper = exe.with_file_name(format!("{stem} Helper.exe"));
    helper.is_file().then_some(helper)
}

/// Records the `HINSTANCE` and `windows_sandbox_info` passed by CEF's Windows
/// `bootstrap.exe` into `RunWinMain`. Must be called before [`execute_windows_subprocess`]
/// or [`init`].
pub fn set_bootstrap_context(instance: *mut c_void, sandbox_info: *mut c_void) {
    BOOTSTRAP_INSTANCE.store(instance, Ordering::Release);
    BOOTSTRAP_SANDBOX_INFO.store(sandbox_info, Ordering::Release);
}

/// Runs CEF's subprocess entry point (`cef_execute_process`) if this process is
/// a CEF child process (renderer, GPU, utility, etc.), returning
/// `Some(exit_code)` so `RunWinMain` can return directly to `bootstrap.exe`
/// before any browser-process disk I/O runs. Returns `None` in the browser
/// process.
pub fn execute_windows_subprocess() -> Option<i32> {
    let _ = cef::api_hash(cef::sys::CEF_API_VERSION_LAST, 0);
    let main_args = build_main_args();
    let exit_code = execute_process(Some(&main_args), None, sandbox_info_ptr());
    SUBPROCESS_EXECUTED.store(true, Ordering::Release);
    (exit_code >= 0).then_some(exit_code)
}

fn build_main_args() -> MainArgs {
    let instance = BOOTSTRAP_INSTANCE.load(Ordering::Acquire);
    if !instance.is_null() {
        MainArgs {
            instance: cef::sys::HINSTANCE(instance.cast()),
        }
    } else {
        cef::args::Args::new().as_main_args().clone()
    }
}

fn sandbox_info_ptr() -> *mut u8 {
    BOOTSTRAP_SANDBOX_INFO.load(Ordering::Acquire).cast::<u8>()
}

/// Process-wide Windows CEF runtime handle.
#[derive(Clone)]
pub struct Runtime(Rc<RuntimeInner>);

struct RuntimeInner {
    main_args: MainArgs,
    app: RefCell<cef::App>,
    options: RuntimeOptions,
    started: Cell<bool>,
}

impl Runtime {
    /// Initializes CEF inside `gpui::Application::run` and starts the Windows
    /// external message pump.
    pub fn start(&self, cx: &mut App) -> crate::Result<()> {
        if self.0.started.replace(true) {
            return Ok(());
        }

        let sandbox_info = sandbox_info_ptr();
        if sandbox_info.is_null() {
            log::warn!(
                "Windows CEF sandbox bootstrap info is null (process was not launched via \
                 bootstrap.exe); keeping no_sandbox=0 (sandbox is never relaxed)"
            );
        }

        let mut settings = Settings {
            // Security invariant: never disable the Chromium/CEF sandbox.
            no_sandbox: 0,
            multi_threaded_message_loop: 0,
            external_message_pump: 1,
            windowless_rendering_enabled: 0,
            command_line_args_disabled: self.0.options.ignore_command_line.into(),
            ..Default::default()
        };
        if let Some(helper) = windows_helper_exe() {
            let path_str = helper.to_string_lossy().into_owned();
            log::info!("Windows CEF subprocess helper: {path_str}");
            settings.browser_subprocess_path = path_str.as_str().into();
            let _ = BROWSER_SUBPROCESS_PATH.set(Some(path_str));
        } else {
            log::warn!(
                "Windows CEF helper executable (<Name> Helper.exe) not found next to current_exe; \
                 falling back to self-reexec (Win32k-locked subprocesses may fail loading GPUI DLL)"
            );
            let _ = BROWSER_SUBPROCESS_PATH.set(None);
        }
        if let Some(log_file) = &self.0.options.log_file {
            settings.log_file = log_file.to_string_lossy().as_ref().into();
            settings.log_severity = cef::LogSeverity::VERBOSE;
        }
        if let Some(cache) = &self.0.options.cache_path {
            settings.root_cache_path = cache.to_string_lossy().as_ref().into();
            settings.cache_path = cache.to_string_lossy().as_ref().into();
        }
        if !self.0.options.accept_languages.is_empty() {
            let languages = self.0.options.accept_languages.join(",");
            settings.accept_language_list = languages.as_str().into();
        }

        let mut app = self.0.app.borrow_mut();
        if initialize(
            Some(&self.0.main_args),
            Some(&settings),
            Some(&mut *app),
            sandbox_info,
        ) != 1
        {
            let notified = cef::sys::cef_resultcode_t::CEF_RESULT_CODE_NORMAL_EXIT_PROCESS_NOTIFIED;
            return Err(match cef::get_exit_code() == notified as i32 {
                true => Error::AlreadyRunning,
                false => Error::Initialize,
            });
        }

        pump::ensure_running();
        pump::schedule(0);

        // Ensure CEF browsers close and `cef::shutdown()` runs cleanly when GPUI quits.
        cx.on_app_quit(|_| async {
            pump::shutdown();
        })
        .detach();

        Ok(())
    }

    /// Setting cookies directly is not wired in the WP-0 spike.
    pub fn set_cookies(&self, _cookies: &[crate::CookieSpec]) -> crate::Result<usize> {
        Err(Error::Unsupported("setting cookies on Windows (WP-0 spike)"))
    }

    pub fn on_event(&self, listener: impl FnMut(crate::RuntimeEvent) + 'static) {
        pump::set_runtime_listener(Box::new(listener));
    }

    /// Download control is not wired in the WP-0 spike.
    pub fn control_download(&self, _id: u32, _action: crate::DownloadAction) {}

    /// Site permission clearing is not wired in the WP-0 spike.
    pub fn forget_site_permissions(&self, _url: &str) {}

    /// Keystrokes, in gpui binding syntax, intercepted from every page before
    /// the page sees them, in addition to per-webview `reserved_shortcuts`.
    pub fn reserve_shortcuts(&self, shortcuts: &[String]) {
        let parsed = shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        handlers::set_every_page_shortcuts(parsed);
    }

    /// Keystrokes intercepted from every page until the user next types into
    /// an editable field on a page (used for Ctrl+Z tab-close undo).
    pub fn reserve_until_typing(&self, shortcuts: &[String]) {
        let parsed = shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        handlers::set_until_typing_shortcuts(parsed);
    }

    pub fn reserved_until_typing(&self) -> bool {
        handlers::has_until_typing_shortcuts()
    }

    /// Shuts CEF down once `gpui::Application::run` returns.
    pub fn shutdown(self) {
        if self.0.started.get() {
            pump::shutdown();
        }
    }
}

impl Drop for RuntimeInner {
    fn drop(&mut self) {
        if self.started.get() && !pump::is_shut_down() {
            pump::shutdown();
        }
    }
}

/// Ephemeral request-context handle placeholder (not wired in the WP-0 spike).
#[derive(Clone, Debug)]
pub struct EphemeralStore;

impl EphemeralStore {
    pub fn new() -> Option<Self> {
        None
    }
}

/// Initializes CEF API versioning and executes CEF subprocesses if this process
/// was spawned as a renderer/GPU/utility child process.
pub fn init(options: RuntimeOptions) -> crate::Result<Runtime> {
    static INITIALIZED: AtomicBool = AtomicBool::new(false);
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return Err(Error::Backend("gpui_cef::init() called twice".into()));
    }

    // Pin the CEF C API version before creating any CEF objects.
    let _ = cef::api_hash(cef::sys::CEF_API_VERSION_LAST, 0);

    let main_args = build_main_args();
    let plain_arguments = options.ignore_command_line.then(|| {
        let argv: Vec<String> = std::env::args().collect();
        crate::options::plain_arguments(&argv)
    });

    let mut app = GpuiCefWinApp::new(AppConfig {
        remote_debugging_port: options.remote_debugging_port,
        // On Windows, `--enable-logging=stderr` overrides `Settings::log_file`,
        // so only enable stderr logging when file logging is not requested.
        log_to_stderr: options.log_to_stderr && options.log_file.is_none(),
        spellcheck_languages: options.spellcheck_languages.clone(),
        plain_arguments,
    });

    // If this process is a CEF subprocess (renderer, GPU, utility, etc.) and
    // `execute_windows_subprocess` was not already called from `RunWinMain`,
    // `execute_process` runs it to completion and returns >= 0.
    if !SUBPROCESS_EXECUTED.load(Ordering::Acquire) {
        let exit_code = execute_process(Some(&main_args), Some(&mut app), sandbox_info_ptr());
        if exit_code >= 0 {
            std::process::exit(exit_code);
        }
    }

    Ok(Runtime(Rc::new(RuntimeInner {
        main_args,
        app: RefCell::new(app),
        options,
        started: Cell::new(false),
    })))
}

fn parent_hwnd_from_window(window: &Window) -> Option<isize> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

/// Snapshot of a Windows child-`HWND` [`Webview`]'s render and load state,
/// used by the bounded CI smoke check.
#[derive(Clone, Debug, Default)]
pub struct WindowsSmokeState {
    pub parent_hwnd: isize,
    pub child_hwnd: isize,
    pub focused_hwnd: isize,
    pub bounds: Option<(i32, i32)>,
    pub child_rect: Option<(i32, i32, i32, i32)>,
    pub corner_radius_px: i32,
    pub scale_factor: f32,
    pub current_url: String,
    pub load_started_url: Option<String>,
    pub loaded_url: Option<String>,
    pub last_load_error: Option<String>,
    pub render_process_terminated: Option<String>,
    pub document_available: bool,
    pub is_loading: bool,
    pub loading_state_changes: u64,
    pub address_changes: u64,
    pub console_messages: u64,
    pub pump_hwnd: isize,
    pub pump_ticks: u64,
    pub schedule_calls: u64,
    pub open_browsers: usize,
    pub browser_subprocess_path: Option<String>,
    pub has_browser: bool,
    pub browser_is_loading: Option<bool>,
    pub main_frame_url: Option<String>,
}

/// Captured RGBA pixels of a Windows top-level window's client area, used only
/// by the bounded Windows CI smoke check.
pub struct WindowsWindowCapture {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub method: &'static str,
}

/// Captures the client area of `hwnd` (including composited DirectComposition
/// and child `HWND` content) into a top-down RGBA buffer using
/// `PrintWindow(PW_CLIENTONLY | PW_RENDERFULLCONTENT)`, falling back to screen
/// `BitBlt` if `PrintWindow` fails or returns an all-black buffer.
pub fn capture_windows_client_rgba(hwnd: isize) -> Result<WindowsWindowCapture, String> {
    if hwnd == 0 {
        return Err("capture_windows_client_rgba called with null HWND".into());
    }
    let hwnd = HWND(hwnd as *mut c_void);
    // SAFETY: Win32 GDI/PrintWindow calls on a live HWND owned by this process;
    // every allocated DC/bitmap handle is released before returning.
    unsafe {
        let mut rect = RECT::default();
        GetClientRect(hwnd, &mut rect)
            .map_err(|err| format!("GetClientRect failed: {err}"))?;
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width <= 0 || height <= 0 {
            return Err(format!("invalid client rect {width}x{height}"));
        }

        let screen_dc = GetDC(None);
        if screen_dc.is_invalid() {
            return Err("GetDC(None) returned null".into());
        }
        let mem_dc = CreateCompatibleDC(Some(screen_dc));
        if mem_dc.is_invalid() {
            let _ = ReleaseDC(None, screen_dc);
            return Err("CreateCompatibleDC failed".into());
        }

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                // Negative height requests a top-down DIB (row 0 = top).
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bits: *mut c_void = std::ptr::null_mut();
        let bitmap = match CreateDIBSection(
            Some(mem_dc),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            None,
            0,
        ) {
            Ok(bmp) if !bits.is_null() => bmp,
            Ok(bmp) => {
                let _ = DeleteObject(HGDIOBJ::from(bmp));
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err("CreateDIBSection returned null pixel pointer".into());
            }
            Err(err) => {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(format!("CreateDIBSection failed: {err}"));
            }
        };

        let old_obj = SelectObject(mem_dc, HGDIOBJ::from(bitmap));
        let byte_len = (width as usize) * (height as usize) * 4;
        std::ptr::write_bytes(bits.cast::<u8>(), 0, byte_len);

        let flags = PRINT_WINDOW_FLAGS(PW_CLIENTONLY.0 | PW_RENDERFULLCONTENT);
        let printed = PrintWindow(hwnd, mem_dc, flags).as_bool();
        let bgra = std::slice::from_raw_parts(bits.cast::<u8>(), byte_len);
        let has_nonzero_rgb = bgra
            .chunks_exact(4)
            .any(|px| px[0] != 0 || px[1] != 0 || px[2] != 0);

        let method = if printed && has_nonzero_rgb {
            "PrintWindow(PW_CLIENTONLY|PW_RENDERFULLCONTENT)"
        } else {
            let mut origin = POINT { x: 0, y: 0 };
            let _ = ClientToScreen(hwnd, &mut origin);
            if let Err(err) = BitBlt(
                mem_dc,
                0,
                0,
                width,
                height,
                Some(screen_dc),
                origin.x,
                origin.y,
                SRCCOPY | CAPTUREBLT,
            ) {
                let _ = SelectObject(mem_dc, old_obj);
                let _ = DeleteObject(HGDIOBJ::from(bitmap));
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(format!(
                    "PrintWindow(printed={printed}, nonzero={has_nonzero_rgb}) and BitBlt both failed: {err}"
                ));
            }
            "BitBlt(screen)"
        };

        let bgra = std::slice::from_raw_parts(bits.cast::<u8>(), byte_len);
        let mut rgba = Vec::with_capacity(byte_len);
        for px in bgra.chunks_exact(4) {
            rgba.push(px[2]);
            rgba.push(px[1]);
            rgba.push(px[0]);
            rgba.push(255);
        }

        let _ = SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(HGDIOBJ::from(bitmap));
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);

        Ok(WindowsWindowCapture {
            width: width as u32,
            height: height as u32,
            rgba,
            method,
        })
    }
}

/// Number of currently open CEF browsers tracked by the Windows pump.
pub fn windows_open_browsers() -> usize {
    pump::stats().open_browsers
}

/// Returns true if `candidate` equals `ancestor` or is a Win32 descendant of
/// `ancestor`.
pub fn is_windows_descendant(ancestor: isize, candidate: isize) -> bool {
    handlers::is_hwnd_or_descendant(ancestor, candidate)
}

/// Posts a synthetic Win32 `WM_KEYDOWN` + `WM_KEYUP` pair to the CEF child
/// window owning keyboard focus (or its first child / `child_hwnd`), so it
/// traverses GPUI's `GetMessageW` -> `translate_accelerator` ->
/// `TranslateMessage` -> `DispatchMessageW` loop end-to-end.
pub fn post_windows_key_to_webview(
    child_hwnd: isize,
    vk: u16,
    extended: bool,
) -> Result<isize, String> {
    if child_hwnd == 0 {
        return Err("post_windows_key_to_webview called with null child HWND".into());
    }
    // SAFETY: UI-thread Win32 queries and `PostMessageW` targeting handles
    // owned by this process's CEF child window hierarchy.
    unsafe {
        let focused = GetFocus().0 as isize;
        let target_raw = if handlers::is_hwnd_or_descendant(child_hwnd, focused) {
            focused
        } else {
            let first_child = GetWindow(HWND(child_hwnd as *mut c_void), GW_CHILD)
                .map(|hwnd| hwnd.0 as isize)
                .unwrap_or(0);
            if first_child != 0 {
                first_child
            } else {
                child_hwnd
            }
        };
        let target = HWND(target_raw as *mut c_void);
        let scancode = MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC) & 0xFF;
        let ext_bit: usize = if extended { 1 << 24 } else { 0 };
        let down_lparam = LPARAM((1usize | ((scancode as usize) << 16) | ext_bit) as isize);
        let up_lparam = LPARAM(
            (1usize | ((scancode as usize) << 16) | ext_bit | (1usize << 30) | (1usize << 31))
                as isize,
        );
        PostMessageW(
            Some(target),
            WM_KEYDOWN,
            WPARAM(usize::from(vk)),
            down_lparam,
        )
        .map_err(|err| format!("PostMessageW(WM_KEYDOWN, vk=0x{vk:x}) failed: {err}"))?;
        PostMessageW(Some(target), WM_KEYUP, WPARAM(usize::from(vk)), up_lparam)
            .map_err(|err| format!("PostMessageW(WM_KEYUP, vk=0x{vk:x}) failed: {err}"))?;
        Ok(target_raw)
    }
}

fn make_mouse_lparam(x: i32, y: i32) -> LPARAM {
    let lx = (x.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16) as usize;
    let ly = (y.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16) as usize;
    LPARAM((lx | (ly << 16)) as isize)
}

/// Posts synthetic Win32 `WM_MOUSEMOVE` + `WM_LBUTTONDOWN` + `WM_LBUTTONUP` +
/// `WM_MOUSEMOVE` messages at physical client coordinates `(x, y)` inside
/// `child_hwnd` (descending to the deepest visible enabled child such as
/// `Chrome_RenderWidgetHostHWND`) so they traverse GPUI's real Win32 message
/// loop end-to-end.
pub fn post_windows_mouse_click_to_webview(
    child_hwnd: isize,
    x: i32,
    y: i32,
) -> Result<isize, String> {
    const MK_LBUTTON_FLAG: usize = 0x0001;
    if child_hwnd == 0 {
        return Err("post_windows_mouse_click_to_webview called with null child HWND".into());
    }
    // SAFETY: UI-thread Win32 child hit-testing, coordinate mapping, and
    // `PostMessageW` targeting handles owned by this process's CEF child tree.
    unsafe {
        let mut target = HWND(child_hwnd as *mut c_void);
        let mut pt = POINT { x, y };
        for _ in 0..16 {
            let next =
                ChildWindowFromPointEx(target, pt, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED);
            if next.0.is_null() || next == target {
                break;
            }
            let mut mapped = [pt];
            let _ = MapWindowPoints(Some(target), Some(next), &mut mapped);
            pt = mapped[0];
            target = next;
        }
        let move_before = make_mouse_lparam(pt.x.saturating_sub(16).max(0), pt.y);
        let click_pos = make_mouse_lparam(pt.x, pt.y);
        let move_after = make_mouse_lparam(pt.x.saturating_add(16), pt.y);
        PostMessageW(Some(target), WM_MOUSEMOVE, WPARAM(0), move_before)
            .map_err(|err| format!("PostMessageW(WM_MOUSEMOVE pre) failed: {err}"))?;
        PostMessageW(Some(target), WM_MOUSEMOVE, WPARAM(0), click_pos)
            .map_err(|err| format!("PostMessageW(WM_MOUSEMOVE center) failed: {err}"))?;
        PostMessageW(
            Some(target),
            WM_LBUTTONDOWN,
            WPARAM(MK_LBUTTON_FLAG),
            click_pos,
        )
        .map_err(|err| format!("PostMessageW(WM_LBUTTONDOWN) failed: {err}"))?;
        PostMessageW(Some(target), WM_LBUTTONUP, WPARAM(0), click_pos)
            .map_err(|err| format!("PostMessageW(WM_LBUTTONUP) failed: {err}"))?;
        PostMessageW(Some(target), WM_MOUSEMOVE, WPARAM(0), move_after)
            .map_err(|err| format!("PostMessageW(WM_MOUSEMOVE post) failed: {err}"))?;
        Ok(target.0 as isize)
    }
}

impl gpui::EventEmitter<crate::WebviewEvent> for Webview {}

/// A CEF `RuntimeStyle::ALLOY` browser hosted as a Win32 child `HWND` inside a
/// GPUI window.
pub struct Webview {
    shared: Rc<Shared>,
    focus_handle: FocusHandle,
    _pump: pump::Registration,
    _focus_subscriptions: [Subscription; 2],
}

impl Webview {
    /// Creates a child-`HWND` CEF Alloy browser parented to `window`.
    pub fn new(window: &mut Window, cx: &mut Context<Self>, options: WebviewOptions) -> Self {
        let parent_hwnd = parent_hwnd_from_window(window).unwrap_or(0);
        let reserved_shortcuts = options
            .reserved_shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        let shared = Rc::new(Shared::new(
            Window::window_handle(window),
            options.url.clone(),
            parent_hwnd,
            options.hidden,
            options.corner_radius,
            window.scale_factor(),
            options.message_source.clone(),
            reserved_shortcuts,
        ));
        let registration = pump::register(shared.clone(), cx.weak_entity(), cx.to_async());
        let focus_handle = cx.focus_handle();
        let focus_subscriptions = Self::follow_focus(&focus_handle, window, cx);

        if parent_hwnd == 0 {
            log::error!("gpui-cef (win): could not obtain Win32 HWND from GPUI window");
        } else {
            let viewport = window.viewport_size();
            // `WindowInfo::set_as_child` interprets initial bounds as DIPs;
            // `WebviewBoundsTracker::prepaint` subsequently applies exact
            // physical-pixel client bounds via `SetWindowPos`.
            let initial_rect = Rect {
                x: 0,
                y: 0,
                width: f32::from(viewport.width).round().max(1.) as i32,
                height: f32::from(viewport.height).round().max(1.) as i32,
            };

            let parent_handle = cef::sys::HWND(parent_hwnd as *mut _);
            let mut window_info = WindowInfo::default().set_as_child(parent_handle, &initial_rect);
            // Use Chrome style with `set_as_child` (`chrome_child_window`):
            // creates a chromeless child HWND (no toolbar/tabs/address bar)
            // backed by `ChromeBrowserWebContentsDelegate`, which implements
            // `WebContentsDelegate::RequestPointerLock` -> `PointerLockController`
            // (`AlloyBrowserHostImpl` does not override `RequestPointerLock`).
            window_info.runtime_style = RuntimeStyle::CHROME;
            if options.hidden {
                window_info.style &= !WS_VISIBLE.0;
                window_info.ex_style |= WS_EX_NOACTIVATE.0;
            }

            let mut client = GpuiCefWinClient::build(shared.clone());
            let url = CefString::from(options.url.as_str());
            let mut browser_settings = BrowserSettings::default();
            browser_settings.chrome_status_bubble = State::DISABLED;
            browser_settings.chrome_zoom_bubble = State::DISABLED;

            log::info!(
                "gpui-cef (win): creating browser parent_hwnd=0x{:x} hidden={} initial_dip={}x{} url={:?}",
                parent_hwnd,
                options.hidden,
                initial_rect.width,
                initial_rect.height,
                options.url
            );
            // Queue creation asynchronously so `CreateWindowExW` runs inside
            // `pump::do_pump_tick()` outside GPUI's `Window`/`App` borrows.
            if browser_host_create_browser(
                Some(&window_info),
                Some(&mut client),
                Some(&url),
                Some(&browser_settings),
                None,
                None,
            ) == 0
            {
                log::error!("gpui-cef (win): cef_browser_host_create_browser returned 0");
            } else {
                pump::schedule(0);
            }
        }

        Self {
            shared,
            focus_handle,
            _pump: registration,
            _focus_subscriptions: focus_subscriptions,
        }
    }

    /// Synchronizes GPUI focus changes with CEF's `BrowserHost::set_focus` and
    /// Win32 child/parent `HWND` focus.
    fn follow_focus(
        focus_handle: &FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> [Subscription; 2] {
        [
            cx.on_focus_in(focus_handle, window, |this, _, _| {
                this.shared.set_focus_target(true);
            }),
            cx.on_focus_out(focus_handle, window, |this, _, _, _| {
                this.shared.set_focus_target(false);
            }),
        ]
    }

    pub fn target_id(&self) -> Option<String> {
        None
    }

    pub fn load_url(&self, url: &str) {
        self.shared.request_load_url(url);
    }

    pub fn reload(&self) {
        if let Some(browser) = self.shared.browser() {
            browser.reload();
        }
    }

    pub fn reload_ignoring_cache(&self) {
        if let Some(browser) = self.shared.browser() {
            browser.reload_ignore_cache();
        }
    }

    pub fn go_back(&self) {
        if let Some(browser) = self.shared.browser() {
            browser.go_back();
        }
    }

    pub fn go_forward(&self) {
        if let Some(browser) = self.shared.browser() {
            browser.go_forward();
        }
    }

    pub fn stop(&self) {
        if let Some(browser) = self.shared.browser() {
            browser.stop_load();
        }
    }

    pub fn eval(&self, script: &str) {
        if let Some(frame) = self.shared.browser().and_then(|b| b.main_frame()) {
            let code = CefString::from(script);
            frame.execute_java_script(Some(&code), None, 0);
        }
    }

    pub fn eval_as_user(&self, script: &str) {
        self.eval(script);
    }

    pub fn eval_in_all_frames(&self, script: &str) {
        let Some(browser) = self.shared.browser() else {
            return;
        };
        let mut ids = CefStringList::new();
        browser.frame_identifiers(Some(&mut ids));
        let code = CefString::from(script);
        for id in handlers::strings(&ids) {
            let id = CefString::from(id.as_str());
            if let Some(frame) = browser.frame_by_identifier(Some(&id)) {
                frame.execute_java_script(Some(&code), None, 0);
            }
        }
    }

    pub fn title(&self) -> String {
        self.shared.title()
    }

    pub fn engine(&self) -> crate::Engine {
        crate::Engine::Chromium
    }

    pub fn url(&self) -> String {
        self.shared.url()
    }

    pub fn is_loading(&self) -> bool {
        self.shared.is_loading()
    }

    /// Snapshot of the Win32 parent/child handles, physical bounds, pump
    /// counters, and main frame load state for the bounded Windows smoke test.
    pub fn windows_smoke_state(&self) -> WindowsSmokeState {
        let pump_stats = pump::stats();
        let browser = self.shared.browser();
        let browser_is_loading = browser.as_ref().map(|b| b.is_loading() != 0);
        let main_frame_url = browser
            .as_ref()
            .and_then(ImplBrowser::main_frame)
            .map(|frame| CefStringUtf16::from(&frame.url()).to_string());
        // SAFETY: UI-thread read-only query of the focused HWND.
        let focused_hwnd = unsafe { GetFocus().0 as isize };
        WindowsSmokeState {
            parent_hwnd: self.shared.parent_hwnd(),
            child_hwnd: self.shared.child_hwnd(),
            focused_hwnd,
            bounds: self.shared.bounds().map(|rect| (rect.width, rect.height)),
            child_rect: self
                .shared
                .bounds()
                .map(|rect| (rect.x, rect.y, rect.width, rect.height)),
            corner_radius_px: self.shared.corner_radius_px(),
            scale_factor: self.shared.scale_factor(),
            current_url: self.shared.url(),
            load_started_url: self.shared.load_started_url(),
            loaded_url: self.shared.loaded_url(),
            last_load_error: self.shared.last_load_error(),
            render_process_terminated: self.shared.render_process_terminated(),
            document_available: self.shared.document_available(),
            is_loading: self.shared.is_loading(),
            loading_state_changes: self.shared.loading_state_changes(),
            address_changes: self.shared.address_changes(),
            console_messages: self.shared.console_messages(),
            pump_hwnd: pump_stats.pump_hwnd,
            pump_ticks: pump_stats.pump_ticks,
            schedule_calls: pump_stats.schedule_calls,
            open_browsers: pump_stats.open_browsers,
            browser_subprocess_path: BROWSER_SUBPROCESS_PATH.get().cloned().flatten(),
            has_browser: browser.is_some(),
            browser_is_loading,
            main_frame_url,
        }
    }

    pub fn can_go_back(&self) -> bool {
        self.shared.can_go_back()
    }

    pub fn can_go_forward(&self) -> bool {
        self.shared.can_go_forward()
    }

    pub fn permission_requests(&self) -> Vec<crate::PermissionRequest> {
        Vec::new()
    }

    pub fn answer_permission(&self, _id: u64, _allow: bool) {}

    pub fn ask_permission(&self, _origin: &str, _wants: crate::MediaPermissions) -> u64 {
        0
    }

    pub fn withdraw_permission(&self, _id: u64) {}

    pub fn media_access(&self) -> crate::MediaAccess {
        crate::MediaAccess::default()
    }

    pub fn float_video(&self) -> bool {
        false
    }

    pub fn toggle_webkit_float(&self) -> bool {
        false
    }

    pub fn can_float_video(&self) -> bool {
        false
    }

    pub fn unfloat_video(&self) -> bool {
        false
    }

    pub fn video_floats(&self) -> Option<bool> {
        None
    }

    pub fn hold_in_place(&self, _prefix: Option<String>) {}

    pub fn set_audio_muted(&self, muted: bool) {
        if let Some(host) = self.shared.host() {
            host.set_audio_muted(muted.into());
        }
    }

    pub fn is_audio_muted(&self) -> bool {
        self.shared
            .host()
            .is_some_and(|host| host.is_audio_muted() != 0)
    }

    pub fn favicon(&self) -> Option<std::sync::Arc<gpui::RenderImage>> {
        None
    }

    pub fn zoom_factor(&self) -> f64 {
        self.shared
            .host()
            .map_or(1., |host| ZOOM_STEP.powf(host.zoom_level()))
    }

    pub fn set_zoom_factor(&self, factor: f64) {
        if let Some(host) = self.shared.host() {
            host.set_zoom_level(factor.max(0.25).ln() / ZOOM_STEP.ln());
        }
    }

    pub fn zoom(&self, zoom: crate::Zoom) {
        if let Some(host) = self.shared.host() {
            let cmd = match zoom {
                crate::Zoom::In => ZoomCommand::IN,
                crate::Zoom::Out => ZoomCommand::OUT,
                crate::Zoom::Reset => ZoomCommand::RESET,
            };
            host.zoom(cmd);
        }
    }

    pub fn find(&self, text: &str, forward: bool) {
        if let Some(host) = self.shared.host() {
            let text = CefString::from(text);
            host.find(Some(&text), forward.into(), 0, 1);
        }
    }

    pub fn stop_finding(&self) {
        if let Some(host) = self.shared.host() {
            host.stop_finding(1);
        }
    }

    pub fn show_dev_tools(&self) {
        self.shared.request_show_dev_tools();
    }

    pub fn inspect_at(&self, x: i32, y: i32) {
        self.shared.request_inspect_at(x, y);
    }

    pub fn close_dev_tools(&self) {
        self.shared.close_dev_tools();
    }

    pub fn has_dev_tools(&self) -> bool {
        self.shared.has_dev_tools()
    }

    pub fn edit(&self, command: crate::EditCommand) {
        let Some(frame) = self.shared.browser().and_then(|b| b.focused_frame()) else {
            return;
        };
        match command {
            crate::EditCommand::Undo => frame.undo(),
            crate::EditCommand::Redo => frame.redo(),
            crate::EditCommand::Cut => frame.cut(),
            crate::EditCommand::Copy => frame.copy(),
            crate::EditCommand::Paste => frame.paste(),
            crate::EditCommand::SelectAll => frame.select_all(),
        }
    }

    pub fn set_hidden(&self, hidden: bool) {
        self.shared.set_hidden(hidden);
    }

    pub fn hold_size(&self, _size: Option<gpui::Size<gpui::Pixels>>) {}

    pub fn set_overlay(&self, _overlay: Option<(gpui::Bounds<gpui::Pixels>, gpui::Pixels, f32)>) {}

    pub fn set_overlay_spots(&self, _spots: Vec<(gpui::Bounds<gpui::Pixels>, gpui::Pixels)>) {}

    pub fn corner_radius(&self) -> gpui::Pixels {
        gpui::px(self.shared.corner_radius())
    }

    pub fn set_corner_radius(&mut self, radius: gpui::Pixels) {
        self.shared.set_corner_radius(f32::from(radius));
    }

    pub fn move_to_window(&self, window: &Window) {
        self.shared.set_window(Window::window_handle(window));
        if let Some(parent_hwnd) = parent_hwnd_from_window(window) {
            self.shared.reparent(parent_hwnd);
        }
    }

    pub fn settle_in_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to_window(window);
        self._focus_subscriptions = Self::follow_focus(&self.focus_handle, window, cx);
    }

    pub fn is_moving(&self) -> bool {
        false
    }

    pub fn is_windowed(&self) -> bool {
        true
    }

    pub fn adopt(
        _popup: crate::PopupId,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Self> {
        None
    }

    pub fn can_adopt(_popup: crate::PopupId) -> bool {
        false
    }

    pub fn popup_size(_popup: crate::PopupId) -> Option<(i32, i32)> {
        None
    }

    pub fn decline(_popup: crate::PopupId) {}

    pub fn page_requests(&self) -> Vec<crate::PageRequest> {
        Vec::new()
    }

    pub fn answer_page_request(&self, _id: u64, _answer: crate::PageAnswer) {}

    pub fn password_prompt(&self) -> Option<crate::PasswordPrompt> {
        None
    }

    pub fn answer_password_prompt(&self, _id: i32, _answer: crate::PasswordAnswer) {}

    pub fn find_result(&self) -> crate::FindResult {
        crate::FindResult::default()
    }

    pub fn close_gracefully(&self) {
        self.shared.close_gracefully();
    }

    pub fn exit_fullscreen(&self) {
        if let Some(host) = self.shared.host() {
            host.exit_fullscreen(1);
        }
    }

    pub fn print(&self) {
        if let Some(host) = self.shared.host() {
            host.print();
        }
    }

    pub fn print_to_pdf(&self, _path: &std::path::Path) {}

    pub fn download(&self, url: &str) {
        if let Some(host) = self.shared.host() {
            let url = CefString::from(url);
            host.start_download(Some(&url));
        }
    }

    pub fn download_to(&self, url: &str, path: &std::path::Path) {
        self.shared
            .request_save_as_download(context_menu::PendingSaveAs::ToPath {
                url: url.to_string(),
                path: path.to_path_buf(),
            });
        self.download(url);
    }

    pub fn page_security(&self) -> Option<crate::PageSecurity> {
        None
    }

    pub fn view_source(&self) {
        let url = self.shared.url();
        if context_menu::logic::view_source_url(&url).is_some() {
            self.shared
                .push_event(crate::WebviewEvent::WindowsContextAction(
                    WindowsContextAction::ViewSource { url },
                ));
        }
    }

    pub fn replace_misspelling(&self, word: &str) {
        if let Some(host) = self.shared.host() {
            let word = CefString::from(word);
            host.replace_misspelling(Some(&word));
        }
    }

    pub fn add_to_dictionary(&self, word: &str) {
        if let Some(host) = self.shared.host() {
            let word = CefString::from(word);
            host.add_word_to_dictionary(Some(&word));
        }
    }
}

impl Drop for Webview {
    fn drop(&mut self) {
        if pump::is_shut_down() {
            return;
        }
        self.shared.begin_close();
        pump::dispose_browser(self.shared.clone());
    }
}

impl gpui::Focusable for Webview {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for Webview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        for message in self.shared.take_messages() {
            cx.emit(crate::WebviewEvent::Message(message));
        }
        for event in self.shared.take_events() {
            cx.emit(event);
        }
        div()
            .track_focus(&self.focus_handle)
            .size_full()
            .child(WebviewBoundsTracker {
                shared: self.shared.clone(),
            })
    }
}

/// Reports GPUI's laid-out bounds (converted to physical pixels) to [`Shared`]
/// so the Windows CEF pump applies `SetWindowPos` outside GPUI's `prepaint`
/// borrows.
struct WebviewBoundsTracker {
    shared: Rc<Shared>,
}

impl Element for WebviewBoundsTracker {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = gpui::relative(1.).into();
        style.size.height = gpui::relative(1.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        _cx: &mut App,
    ) {
        self.shared.set_window(Window::window_handle(window));
        if let Some(parent_hwnd) = parent_hwnd_from_window(window) {
            self.shared.reparent(parent_hwnd);
        }
        let scale = window.scale_factor();
        let rect = PhysicalRect {
            x: (f32::from(bounds.origin.x) * scale).round() as i32,
            y: (f32::from(bounds.origin.y) * scale).round() as i32,
            width: (f32::from(bounds.size.width) * scale).round().max(1.) as i32,
            height: (f32::from(bounds.size.height) * scale).round().max(1.) as i32,
        };
        self.shared.set_bounds(rect, scale);
    }

    fn paint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        _window: &mut Window,
        _cx: &mut App,
    ) {
    }
}

impl IntoElement for WebviewBoundsTracker {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}
