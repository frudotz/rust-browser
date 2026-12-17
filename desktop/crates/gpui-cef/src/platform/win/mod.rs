//! Windows CEF backend (WP-0 spike): child `HWND` embedding with
//! `RuntimeStyle::ALLOY` and CEF's Windows sandbox bootstrap kept intact.
//!
//! # Architecture
//!
//! - Uses Strategy A from `docs/research/desktop-windows-linux-port.md`:
//!   extracts the GPUI window's native `HWND` via `raw_window_handle`, parents
//!   a CEF `RuntimeStyle::ALLOY` child `HWND` (`WindowInfo::set_as_child`), and
//!   tracks GPUI layout bounds in physical pixels via `SetWindowPos`.
//! - Drives CEF with `external_message_pump = 1` via a hidden `HWND_MESSAGE`
//!   timer window ([`pump`]) so CEF continues pumping during Windows modal
//!   resize loops without fighting GPUI's Win32 message loop.
//! - Preserves CEF's Windows sandbox bootstrap (`bootstrap.exe` -> `RunWinMain`
//!   supplying `HINSTANCE` + `windows_sandbox_info`): `Settings::no_sandbox` is
//!   unconditionally `0` and no sandbox- or site-isolation-weakening flags are
//!   ever added.

mod handlers;
#[allow(dead_code)]
#[path = "../cef/input.rs"]
mod input;
mod pump;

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
    RuntimeStyle, Settings, WindowInfo, ZoomCommand,
};
use gpui::{
    div, prelude::*, App, Bounds, Context, Element, ElementId, FocusHandle, GlobalElementId,
    InspectorElementId, KeyDownEvent, KeyUpEvent, LayoutId, Pixels, Render, Style, Subscription,
    Window,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::{
    Foundation::{HWND, POINT, RECT},
    Graphics::Gdi::{
        BitBlt, ClientToScreen, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject,
        GetDC, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
        DIB_RGB_COLORS, HGDIOBJ, SRCCOPY,
    },
    Storage::Xps::{PrintWindow, PRINT_WINDOW_FLAGS, PW_CLIENTONLY},
    UI::WindowsAndMessaging::{GetClientRect, PW_RENDERFULLCONTENT, WS_VISIBLE},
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

    /// Keystrokes, in gpui binding syntax, taken from every page before it
    /// sees them (see `GpuiCefWinKeyboardHandler`). Replaces the last list.
    pub fn reserve_shortcuts(&self, shortcuts: &[String]) {
        handlers::set_every_page_shortcuts(
            shortcuts
                .iter()
                .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
                .collect(),
        );
    }

    /// Shortcut interception is deferred to WP-2 on Windows.
    pub fn reserve_until_typing(&self, _shortcuts: &[String]) {}

    pub fn reserved_until_typing(&self) -> bool {
        false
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
    pub bounds: Option<(i32, i32)>,
    pub child_rect: Option<(i32, i32, i32, i32)>,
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

impl gpui::EventEmitter<crate::WebviewEvent> for Webview {}

/// A CEF `RuntimeStyle::ALLOY` browser hosted as a Win32 child `HWND` inside a
/// GPUI window.
pub struct Webview {
    shared: Rc<Shared>,
    focus_handle: FocusHandle,
    _pump: pump::Registration,
    _focus: [Subscription; 2],
}

impl Webview {
    /// Creates a child-`HWND` CEF Alloy browser parented to `window`.
    pub fn new(window: &mut Window, cx: &mut Context<Self>, options: WebviewOptions) -> Self {
        let parent_hwnd = parent_hwnd_from_window(window).unwrap_or(0);
        let shared = Rc::new(Shared::new(
            options.url.clone(),
            parent_hwnd,
            options.hidden,
            options.message_source.clone(),
        ));
        shared.set_corner_radius(options.corner_radius);
        shared.set_reserved_shortcuts(
            options
                .reserved_shortcuts
                .iter()
                .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
                .collect(),
        );
        let registration = pump::register(
            shared.clone(),
            cx.weak_entity(),
            cx.to_async(),
            window.window_handle(),
        );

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
            window_info.runtime_style = RuntimeStyle::ALLOY;
            if options.hidden {
                window_info.style &= !WS_VISIBLE.0;
            }

            let mut client = GpuiCefWinClient::build(shared.clone());
            let url = CefString::from(options.url.as_str());
            let browser_settings = BrowserSettings::default();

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

        let focus_handle = cx.focus_handle();
        // gpui focus decides whether CEF treats the page as focused; the
        // Win32 side of it is applied by the pump (`Shared::request_focus`).
        let focus = [
            cx.on_focus_in(&focus_handle, window, |this, _, _| {
                this.shared.request_focus(true)
            }),
            cx.on_focus_out(&focus_handle, window, |this, _, _, _| {
                this.shared.request_focus(false)
            }),
        ];
        Self {
            shared,
            focus_handle,
            _pump: registration,
            _focus: focus,
        }
    }

    /// A key gpui had (it has Win32 focus until the page's HWND is clicked)
    /// is given to the page the way Windows would: key down, then the
    /// character it makes, then key up.
    fn send_key_down(&self, event: &KeyDownEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let keystroke = &event.keystroke;
        host.send_key_event(Some(&input::key_down_event(keystroke)));
        let modifiers = keystroke.modifiers;
        // Ctrl-letter and Win-key combinations are commands, not text; Ctrl
        // with Alt is AltGr, which makes text.
        if (modifiers.control && !modifiers.alt) || modifiers.platform || modifiers.function {
            return;
        }
        let text = match keystroke.key.as_str() {
            "enter" => Some("\r"),
            _ => keystroke
                .key_char
                .as_deref()
                .filter(|text| !text.is_empty() && text.chars().all(|c| !c.is_control())),
        };
        if let Some(text) = text {
            for character in input::text_events(text) {
                host.send_key_event(Some(&character));
            }
        }
    }

    fn send_key_up(&self, event: &KeyUpEvent) {
        if let Some(host) = self.shared.host() {
            host.send_key_event(Some(&input::key_up_event(&event.keystroke)));
        }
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
        WindowsSmokeState {
            parent_hwnd: self.shared.parent_hwnd(),
            child_hwnd: self.shared.child_hwnd(),
            bounds: self.shared.bounds().map(|rect| (rect.width, rect.height)),
            child_rect: self
                .shared
                .bounds()
                .map(|rect| (rect.x, rect.y, rect.width, rect.height)),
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

    pub fn show_dev_tools(&self) {}

    pub fn inspect_at(&self, _x: i32, _y: i32) {}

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

    /// Rounds the page's child `HWND` with `SetWindowRgn`, applied by the
    /// pump with the next geometry and re-applied on resize and DPI change.
    pub fn set_corner_radius(&mut self, radius: gpui::Pixels) {
        self.shared.set_corner_radius(f32::from(radius));
    }

    pub fn move_to_window(&self, window: &Window) {
        if let Some(parent_hwnd) = parent_hwnd_from_window(window) {
            self.shared.reparent(parent_hwnd);
        }
    }

    pub fn settle_in_window(&mut self, window: &mut Window, _cx: &mut Context<Self>) {
        self.move_to_window(window);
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
        if let Some(host) = self.shared.host() {
            let _ = host.try_close_browser();
        }
    }

    pub fn exit_fullscreen(&self) {}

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

    pub fn download_to(&self, url: &str, _path: &std::path::Path) {
        self.download(url);
    }

    pub fn page_security(&self) -> Option<crate::PageSecurity> {
        None
    }

    pub fn view_source(&self) {
        if let Some(frame) = self.shared.browser().and_then(|b| b.main_frame()) {
            frame.view_source();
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
        self.shared.force_close();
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
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, _| this.send_key_down(event)))
            .on_key_up(cx.listener(|this, event: &KeyUpEvent, _, _| this.send_key_up(event)))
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
        if let Some(parent_hwnd) = parent_hwnd_from_window(window) {
            self.shared.reparent(parent_hwnd);
        }
        let scale = window.scale_factor();
        self.shared.set_scale(scale);
        let rect = PhysicalRect {
            x: (f32::from(bounds.origin.x) * scale).round() as i32,
            y: (f32::from(bounds.origin.y) * scale).round() as i32,
            width: (f32::from(bounds.size.width) * scale).round().max(1.) as i32,
            height: (f32::from(bounds.size.height) * scale).round().max(1.) as i32,
        };
        self.shared.set_bounds(rect);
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
