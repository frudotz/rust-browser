//! Linux CEF backend (WP-5a feasibility spike): Strategy B1 CPU off-screen
//! rendering (`windowless_rendering_enabled = 1`, `on_paint` BGRA ->
//! `gpui::RenderImage`) for both Wayland and X11, with Chromium's Linux
//! namespace/seccomp-BPF sandbox kept strictly enabled (`no_sandbox = 0`).

mod handlers;
mod ime;
mod input;
mod pump;
mod shared;

use std::{
    cell::{Cell, RefCell},
    ffi::{c_char, CString},
    os::unix::ffi::OsStringExt as _,
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
};

use cef::{
    browser_host_create_browser, cookie_manager_get_global_manager, execute_process, initialize,
    BrowserSettings, CefString, CefStringList, CefStringUtf16, ImplBrowser, ImplBrowserHost,
    ImplCookieManager, ImplFrame, MainArgs, RuntimeStyle, Settings, WindowInfo, ZoomCommand,
};
use gpui::{
    div, px, relative, AnyElement, App, Bounds, Context, Element,
    ElementId, FocusHandle, Focusable, GlobalElementId, Hitbox, HitboxBehavior, ImageSource,
    InspectorElementId, InteractiveElement, IntoElement, KeyDownEvent, KeyUpEvent, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, ObjectFit, ParentElement, Pixels,
    Render, RenderImage, ScrollDelta, ScrollWheelEvent, Style, Styled, StyledImage, Subscription,
    Window,
};

use self::{
    handlers::{AppConfig, GpuiCefLinuxApp, GpuiCefLinuxClient},
    shared::Shared,
};
use crate::{Error, RuntimeOptions, WebviewOptions};

/// Pixels scrolled per wheel line for `ScrollDelta::Lines`.
const LINE_HEIGHT: f32 = 20.;
/// Chromium's zoom factor base per CEF zoom level step.
const ZOOM_STEP: f64 = 1.2;

static SUBPROCESS_EXECUTED: AtomicBool = AtomicBool::new(false);
static BROWSER_SUBPROCESS_PATH: OnceLock<Option<String>> = OnceLock::new();

/// Owns the `argc`/`argv` backing storage passed to CEF's Unix `MainArgs`.
struct CommandLineArgs {
    _strings: Vec<CString>,
    _pointers: Vec<*mut c_char>,
    main_args: MainArgs,
}

impl CommandLineArgs {
    fn new(program_only: bool) -> Self {
        let strings: Vec<CString> = std::env::args_os()
            .take(if program_only { 1 } else { usize::MAX })
            .filter_map(|arg| CString::new(arg.into_vec()).ok())
            .collect();
        let mut pointers: Vec<*mut c_char> = strings
            .iter()
            .map(|s| s.as_ptr().cast_mut())
            .chain([std::ptr::null_mut()])
            .collect();
        let main_args = MainArgs {
            argc: (pointers.len().saturating_sub(1)) as i32,
            argv: pointers.as_mut_ptr(),
        };
        Self {
            _strings: strings,
            _pointers: pointers,
            main_args,
        }
    }

    fn as_main_args(&self) -> &MainArgs {
        &self.main_args
    }
}

/// Locates the sibling `orbit-browser_helper` (or `<exe_stem>_helper`) binary
/// next to `current_exe()`, falling back to self-reexec if absent.
fn linux_helper_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    let sibling = exe.with_file_name(format!("{stem}_helper"));
    if sibling.is_file() {
        return Some(sibling);
    }
    let default_helper = exe.with_file_name("orbit-browser_helper");
    default_helper.is_file().then_some(default_helper)
}

/// Runs CEF's subprocess entry point (`cef_execute_process`) immediately if
/// this process was spawned via self-reexec as a CEF child process (zygote,
/// renderer, GPU, network, utility) before any browser-process disk I/O runs.
/// Returns `None` in the main browser process.
pub fn execute_linux_subprocess() -> Option<i32> {
    let _ = cef::api_hash(cef::sys::CEF_API_VERSION_LAST, 0);
    let args = CommandLineArgs::new(false);
    let exit_code = execute_process(Some(args.as_main_args()), None, std::ptr::null_mut());
    SUBPROCESS_EXECUTED.store(true, Ordering::Release);
    (exit_code >= 0).then_some(exit_code)
}

/// Process-wide Linux CEF runtime handle.
#[derive(Clone)]
pub struct Runtime(Rc<RuntimeInner>);

struct RuntimeInner {
    app: RefCell<cef::App>,
    options: RuntimeOptions,
    started: Cell<bool>,
}

impl Runtime {
    /// Initializes CEF inside `gpui::Application::run` and starts the Linux
    /// external message pump.
    pub fn start(&self, cx: &mut App) -> crate::Result<()> {
        if self.0.started.replace(true) {
            return Ok(());
        }

        let args = CommandLineArgs::new(self.0.options.ignore_command_line);
        let mut settings = Settings {
            // Security invariant: never disable the Chromium/CEF Linux sandbox.
            no_sandbox: 0,
            multi_threaded_message_loop: 0,
            external_message_pump: 1,
            windowless_rendering_enabled: 1,
            command_line_args_disabled: self.0.options.ignore_command_line.into(),
            ..Default::default()
        };

        if let Some(helper) = linux_helper_exe() {
            let path_str = helper.to_string_lossy().into_owned();
            log::info!("Linux CEF subprocess helper: {path_str}");
            settings.browser_subprocess_path = path_str.as_str().into();
            let _ = BROWSER_SUBPROCESS_PATH.set(Some(path_str));
        } else {
            log::info!(
                "Linux CEF helper binary (<exe>_helper) not found beside current_exe; \
                 using self-reexec subprocess fallback"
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

        crate::blocking::initialize();

        let mut app = self.0.app.borrow_mut();
        if initialize(
            Some(args.as_main_args()),
            Some(&settings),
            Some(&mut *app),
            std::ptr::null_mut(),
        ) != 1
        {
            let notified = cef::sys::cef_resultcode_t::CEF_RESULT_CODE_NORMAL_EXIT_PROCESS_NOTIFIED;
            return Err(match cef::get_exit_code() == notified as i32 {
                true => Error::AlreadyRunning,
                false => Error::Initialize,
            });
        }

        pump::start(cx);
        pump::schedule(0);

        cx.on_app_quit(|_| async {
            pump::shutdown();
        })
        .detach();

        Ok(())
    }

    pub fn set_cookies(&self, cookies: &[crate::CookieSpec]) -> crate::Result<usize> {
        if !self.0.started.get() {
            return Err(Error::Backend("set_cookies() called before start()".into()));
        }
        let manager = cookie_manager_get_global_manager(None)
            .ok_or_else(|| Error::Backend("no cookie store".into()))?;
        let mut accepted = 0;
        for spec in cookies {
            let cookie = cef_cookie(spec);
            let url = CefString::from(spec.url.as_str());
            if manager.set_cookie(Some(&url), Some(&cookie), None) != 0 {
                accepted += 1;
            }
        }
        Ok(accepted)
    }

    pub fn on_event(&self, listener: impl FnMut(crate::RuntimeEvent) + 'static) {
        pump::set_runtime_listener(Box::new(listener));
    }

    pub fn control_download(&self, _id: u32, _action: crate::DownloadAction) {}

    pub fn forget_site_permissions(&self, _url: &str) {}

    pub fn reserve_shortcuts(&self, shortcuts: &[String]) {
        let parsed = shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        shared::set_every_page_shortcuts(parsed);
    }

    pub fn reserve_until_typing(&self, shortcuts: &[String]) {
        let parsed = shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        shared::set_until_typing_shortcuts(parsed);
    }

    pub fn reserved_until_typing(&self) -> bool {
        shared::has_until_typing_shortcuts()
    }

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

/// Ephemeral request-context handle placeholder (not wired in the WP-5a spike).
#[derive(Clone, Debug)]
pub struct EphemeralStore;

impl EphemeralStore {
    pub fn new() -> Option<Self> {
        None
    }
}

/// Initializes CEF API versioning and executes CEF subprocesses if this process
/// was spawned as a child process without `execute_linux_subprocess`.
pub fn init(options: RuntimeOptions) -> crate::Result<Runtime> {
    static INITIALIZED: AtomicBool = AtomicBool::new(false);
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return Err(Error::Backend("gpui_cef::init() called twice".into()));
    }

    let _ = cef::api_hash(cef::sys::CEF_API_VERSION_LAST, 0);

    let plain_arguments = options.ignore_command_line.then(|| {
        let argv: Vec<String> = std::env::args_os()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        crate::options::plain_arguments(&argv)
    });

    let mut app = GpuiCefLinuxApp::new(AppConfig {
        remote_debugging_port: options.remote_debugging_port,
        log_to_stderr: options.log_to_stderr && options.log_file.is_none(),
        spellcheck_languages: options.spellcheck_languages.clone(),
        plain_arguments,
    });

    if !SUBPROCESS_EXECUTED.load(Ordering::Acquire) {
        let args = CommandLineArgs::new(false);
        let exit_code = execute_process(
            Some(args.as_main_args()),
            Some(&mut app),
            std::ptr::null_mut(),
        );
        if exit_code >= 0 {
            std::process::exit(exit_code);
        }
    }

    Ok(Runtime(Rc::new(RuntimeInner {
        app: RefCell::new(app),
        options,
        started: Cell::new(false),
    })))
}

/// Number of currently open CEF browsers tracked by the Linux pump.
pub fn linux_open_browsers() -> usize {
    pump::stats().open_browsers
}

/// Snapshot of a Linux OSR [`Webview`]'s render and load state, used by the
/// bounded CI smoke check.
#[derive(Clone, Debug, Default)]
pub struct LinuxSmokeState {
    pub view_size_dip: (i32, i32),
    pub scale_factor: f32,
    pub paint_count: u64,
    pub last_paint_size: Option<(u32, u32)>,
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
    pub pump_ticks: u64,
    pub schedule_calls: u64,
    pub open_browsers: usize,
    pub browser_subprocess_path: Option<String>,
    pub has_browser: bool,
    pub browser_is_loading: Option<bool>,
    pub main_frame_url: Option<String>,
}

/// Top-down RGBA pixels converted from the latest OSR `on_paint` BGRA
/// [`RenderImage`], used by the bounded Linux CI smoke check.
pub struct LinuxFrameCapture {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl gpui::EventEmitter<crate::WebviewEvent> for Webview {}

/// A windowless CEF `RuntimeStyle::ALLOY` browser rendered off-screen via
/// `RenderHandler::on_paint` into a [`gpui::RenderImage`].
pub struct Webview {
    shared: Rc<Shared>,
    focus_handle: FocusHandle,
    pending_printable_key: Option<gpui::Keystroke>,
    _pump: pump::Registration,
    _focus_subscriptions: [Subscription; 2],
}

impl Webview {
    /// Creates a windowless OSR CEF Alloy browser rendered into `window`.
    pub fn new(window: &mut Window, cx: &mut Context<Self>, options: WebviewOptions) -> Self {
        let reserved_shortcuts = options
            .reserved_shortcuts
            .iter()
            .filter_map(|shortcut| gpui::Keystroke::parse(shortcut).ok())
            .collect();
        let shared = Shared::new(
            window.window_handle(),
            options.url.clone(),
            window.viewport_size(),
            window.scale_factor(),
            options.hidden,
            options.corner_radius,
            options.message_source.clone(),
            reserved_shortcuts,
        );
        let registration = pump::register(shared.clone(), cx.weak_entity(), cx.to_async());
        let focus_handle = cx.focus_handle();
        let focus_subscriptions = Self::follow_focus(&focus_handle, window, cx);

        // Strategy B1 (CPU OSR): windowless rendering with `shared_texture_enabled = 0`
        // works identically across Wayland, X11, and headless Xvfb without
        // platform child-window parenting or custom GPUI shader patches.
        let mut window_info = WindowInfo::default().set_as_windowless(0);
        window_info.runtime_style = RuntimeStyle::ALLOY;
        window_info.shared_texture_enabled = 0;
        window_info.external_begin_frame_enabled = 0;

        let browser_settings = BrowserSettings {
            windowless_frame_rate: options.frame_rate.clamp(1, 120),
            background_color: if options.transparent {
                0
            } else {
                0xFF_FF_FF_FF
            },
            ..Default::default()
        };

        let mut client = GpuiCefLinuxClient::build(shared.clone());
        let url = CefString::from(options.url.as_str());

        log::info!(
            "gpui-cef (linux): creating OSR browser hidden={} frame_rate={} url={:?}",
            options.hidden,
            browser_settings.windowless_frame_rate,
            options.url
        );
        if browser_host_create_browser(
            Some(&window_info),
            Some(&mut client),
            Some(&url),
            Some(&browser_settings),
            None,
            None,
        ) == 0
        {
            log::error!("gpui-cef (linux): cef_browser_host_create_browser returned 0");
        } else {
            pump::schedule(0);
        }

        Self {
            shared,
            focus_handle,
            pending_printable_key: None,
            _pump: registration,
            _focus_subscriptions: focus_subscriptions,
        }
    }

    fn follow_focus(
        focus_handle: &FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> [Subscription; 2] {
        [
            cx.on_focus_in(focus_handle, window, |this, _, cx| {
                this.shared.set_focus_target(true);
                // Repaint so `WebviewSurface::paint` registers `window.handle_input`
                // while `focus_handle.is_focused(window)` is true.
                cx.notify();
            }),
            cx.on_focus_out(focus_handle, window, |this, _, _, cx| {
                this.pending_printable_key = None;
                this.shared.set_focus_target(false);
                cx.notify();
            }),
        ]
    }

    pub fn linux_smoke_state(&self) -> LinuxSmokeState {
        let pump_stats = pump::stats();
        let browser = self.shared.browser();
        let browser_is_loading = browser.as_ref().map(|b| b.is_loading() != 0);
        let main_frame_url = browser
            .as_ref()
            .and_then(ImplBrowser::main_frame)
            .map(|frame| CefStringUtf16::from(&frame.url()).to_string());
        let view = self.shared.view_size();
        LinuxSmokeState {
            view_size_dip: (
                f32::from(view.width).round() as i32,
                f32::from(view.height).round() as i32,
            ),
            scale_factor: self.shared.scale_factor(),
            paint_count: self.shared.paint_count(),
            last_paint_size: self.shared.last_paint_size(),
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
            pump_ticks: pump_stats.pump_ticks,
            schedule_calls: pump_stats.schedule_calls,
            open_browsers: pump_stats.open_browsers,
            browser_subprocess_path: BROWSER_SUBPROCESS_PATH.get().cloned().flatten(),
            has_browser: browser.is_some(),
            browser_is_loading,
            main_frame_url,
        }
    }

    /// Reads back the latest OSR `on_paint` [`RenderImage`] converted from BGRA
    /// to top-down RGBA for bounded CI smoke verification.
    pub fn capture_linux_frame_rgba(&self) -> Result<LinuxFrameCapture, String> {
        self.shared.with_frame(|frame| {
            let Some(image) = frame else {
                return Err("no OSR frame has been painted yet".into());
            };
            let dims = image.size(0);
            let width = dims.width.0;
            let height = dims.height.0;
            if width <= 0 || height <= 0 {
                return Err(format!("invalid OSR frame dimensions {width}x{height}"));
            }
            let Some(bgra) = image.as_bytes(0) else {
                return Err("RenderImage frame 0 has no byte buffer".into());
            };
            let expected = (width as usize) * (height as usize) * 4;
            if bgra.len() < expected {
                return Err(format!(
                    "RenderImage byte length {} smaller than expected {expected}",
                    bgra.len()
                ));
            }
            let mut rgba = Vec::with_capacity(expected);
            for px in bgra[..expected].chunks_exact(4) {
                rgba.push(px[2]);
                rgba.push(px[1]);
                rgba.push(px[0]);
                rgba.push(px[3]);
            }
            Ok(LinuxFrameCapture {
                width: width as u32,
                height: height as u32,
                rgba,
            })
        })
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

    pub fn page_activity(&self) -> crate::PageActivity {
        self.shared.page_activity()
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

    pub fn favicon(&self) -> Option<Arc<RenderImage>> {
        self.shared.favicon()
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

    pub fn find_result(&self) -> crate::FindResult {
        self.shared.find_result()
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

    pub fn hold_size(&self, _size: Option<gpui::Size<Pixels>>) {}

    pub fn set_overlay(&self, _overlay: Option<(Bounds<Pixels>, Pixels, f32)>) {}

    pub fn set_overlay_spots(&self, _spots: Vec<(Bounds<Pixels>, Pixels)>) {}

    pub fn corner_radius(&self) -> Pixels {
        px(self.shared.corner_radius())
    }

    pub fn set_corner_radius(&mut self, radius: Pixels) {
        self.shared.set_corner_radius(f32::from(radius));
    }

    pub fn move_to_window(&self, window: &Window) {
        self.shared.set_window(window.window_handle());
    }

    pub fn settle_in_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to_window(window);
        self._focus_subscriptions = Self::follow_focus(&self.focus_handle, window, cx);
    }

    pub fn is_moving(&self) -> bool {
        false
    }

    /// Strategy B1 renders off-screen into a [`gpui::RenderImage`], so GPUI
    /// composites overlays and rounded corners directly over the webview.
    pub fn is_windowed(&self) -> bool {
        false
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

    pub fn print_to_pdf(&self, path: &std::path::Path, options: crate::PdfOptions) {
        if let Some(host) = self.shared.host() {
            let path = path.to_string_lossy();
            let mut callback = handlers::GpuiCefPdfCallback::new(self.shared.clone());
            host.print_to_pdf(
                Some(&CefString::from(path.as_ref())),
                Some(&handlers::pdf_settings(options)),
                Some(&mut callback),
            );
        }
    }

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

    fn send_mouse_move(&self, event: &MouseMoveEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let flags =
            input::with_pressed_button(input::modifiers(&event.modifiers), event.pressed_button);
        let cef_event = input::mouse_event(event.position, self.shared.bounds(), flags);
        host.send_mouse_move_event(Some(&cef_event), 0);
        pump::schedule(0);
    }

    fn send_mouse_down(&self, event: &MouseDownEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let Some(button) = input::mouse_button(event.button) else {
            return;
        };
        let flags =
            input::with_pressed_button(input::modifiers(&event.modifiers), Some(event.button));
        let cef_event = input::mouse_event(event.position, self.shared.bounds(), flags);
        host.send_mouse_click_event(Some(&cef_event), button, 0, event.click_count as i32);
        pump::schedule(0);
    }

    fn send_mouse_up(&self, event: &MouseUpEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let Some(button) = input::mouse_button(event.button) else {
            return;
        };
        let flags = input::modifiers(&event.modifiers);
        let cef_event = input::mouse_event(event.position, self.shared.bounds(), flags);
        host.send_mouse_click_event(Some(&cef_event), button, 1, event.click_count as i32);
        pump::schedule(0);
    }

    fn send_scroll(&self, event: &ScrollWheelEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let flags = input::modifiers(&event.modifiers);
        let cef_event = input::mouse_event(event.position, self.shared.bounds(), flags);
        let (dx, dy) = match event.delta {
            ScrollDelta::Pixels(delta) => (f32::from(delta.x), f32::from(delta.y)),
            ScrollDelta::Lines(delta) => (delta.x * LINE_HEIGHT, delta.y * LINE_HEIGHT),
        };
        host.send_mouse_wheel_event(Some(&cef_event), dx.round() as i32, dy.round() as i32);
        pump::schedule(0);
    }

    fn send_key_down(&mut self, event: &KeyDownEvent) {
        let keystroke = event.keystroke.clone();
        if input::should_wait_for_text_input(&keystroke) {
            self.pending_printable_key = Some(keystroke);
        } else if let Some(host) = self.shared.host() {
            host.send_key_event(Some(&input::key_down_event(&keystroke)));
            if keystroke.key == "enter"
                && !keystroke.modifiers.control
                && !keystroke.modifiers.alt
                && !keystroke.modifiers.platform
            {
                let flags = input::modifiers(&keystroke.modifiers);
                host.send_key_event(Some(&input::enter_char_event(flags)));
            }
            pump::schedule(0);
        }
    }

    fn send_key_up(&mut self, event: &KeyUpEvent) {
        let Some(host) = self.shared.host() else {
            return;
        };
        host.send_key_event(Some(&input::key_up_event(&event.keystroke)));
        pump::schedule(0);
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

impl Focusable for Webview {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for Webview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        for frame in self.shared.take_stale_cpu_frames() {
            cx.drop_image(frame, None);
        }
        for message in self.shared.take_messages() {
            cx.emit(crate::WebviewEvent::Message(message));
        }
        for event in self.shared.take_events() {
            cx.emit(event);
        }
        let corner_radius = px(self.shared.corner_radius());
        div()
            .track_focus(&self.focus_handle)
            .key_context("Webview")
            .size_full()
            .overflow_hidden()
            .bg(gpui::rgb(self.shared.backdrop()))
            .rounded(corner_radius)
            .on_mouse_move(
                cx.listener(|this, event: &MouseMoveEvent, _, _| this.send_mouse_move(event)),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus_handle, cx);
                    this.send_mouse_down(event);
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(|this, event: &MouseDownEvent, _, _| this.send_mouse_down(event)),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, event: &MouseDownEvent, _, _| this.send_mouse_down(event)),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, event: &MouseUpEvent, _, _| this.send_mouse_up(event)),
            )
            .on_mouse_up(
                MouseButton::Middle,
                cx.listener(|this, event: &MouseUpEvent, _, _| this.send_mouse_up(event)),
            )
            .on_mouse_up(
                MouseButton::Right,
                cx.listener(|this, event: &MouseUpEvent, _, _| this.send_mouse_up(event)),
            )
            .on_scroll_wheel(
                cx.listener(|this, event: &ScrollWheelEvent, _, _| this.send_scroll(event)),
            )
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, _| {
                this.send_key_down(event);
            }))
            .on_key_up(cx.listener(|this, event: &KeyUpEvent, _, _| {
                this.send_key_up(event);
            }))
            .child(WebviewSurface {
                shared: self.shared.clone(),
                webview: cx.entity(),
                focus_handle: self.focus_handle.clone(),
                corner_radius,
            })
    }
}

/// Paints the most recent CPU OSR [`RenderImage`] (plus any open `<select>`
/// popup layer), records GPUI layout bounds/DPI scale into [`Shared`], syncs
/// the cursor shape, and registers the webview as GPUI's IME input target.
struct WebviewSurface {
    shared: Rc<Shared>,
    webview: gpui::Entity<Webview>,
    focus_handle: FocusHandle,
    corner_radius: Pixels,
}

impl WebviewSurface {
    fn page_element(&self, image: &Arc<RenderImage>) -> AnyElement {
        let scale = self.shared.scale_factor().max(1.);
        let dims = image.size(0);
        let width = px(dims.width.0 as f32 / scale);
        let height = px(dims.height.0 as f32 / scale);
        let view = self.shared.view_size();
        let fits = (f32::from(width) - f32::from(view.width)).abs() < 1.
            && (f32::from(height) - f32::from(view.height)).abs() < 1.;
        if fits {
            return frame_element(image, self.corner_radius);
        }
        gpui::img(ImageSource::Render(image.clone()))
            .object_fit(ObjectFit::Fill)
            .w(width)
            .h(height)
            .flex_shrink_0()
            .rounded_tl(self.corner_radius)
            .into_any_element()
    }

    fn build_child(&self) -> Option<AnyElement> {
        let page = self
            .shared
            .with_frame(|frame| frame.map(|image| self.page_element(image)))?;
        let popup = self.shared.with_popup(|popup| {
            popup.map(|(image, rect)| {
                div()
                    .absolute()
                    .left(rect.origin.x)
                    .top(rect.origin.y)
                    .w(rect.size.width)
                    .h(rect.size.height)
                    .child(frame_element(image, px(0.)))
                    .into_any_element()
            })
        });
        Some(match popup {
            Some(popup) => div()
                .relative()
                .size_full()
                .child(page)
                .child(popup)
                .into_any_element(),
            None => page,
        })
    }
}

fn frame_element(image: &Arc<RenderImage>, corner_radius: Pixels) -> AnyElement {
    gpui::img(ImageSource::Render(image.clone()))
        .object_fit(ObjectFit::Fill)
        .size_full()
        .rounded(corner_radius)
        .into_any_element()
}

impl Element for WebviewSurface {
    type RequestLayoutState = Option<AnyElement>;
    type PrepaintState = Hitbox;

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
        style.size.width = relative(1.).into();
        style.size.height = relative(1.).into();

        let mut child = self.build_child();
        let layout_id = match child.as_mut() {
            Some(child) => {
                let child_id = child.request_layout(window, cx);
                window.request_layout(style, [child_id], cx)
            }
            None => window.request_layout(style, [], cx),
        };
        (layout_id, child)
    }

    fn prepaint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        child: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Hitbox {
        self.shared.set_window(window.window_handle());
        self.shared.set_layout(bounds, window.scale_factor());
        if let Some(child) = child.as_mut() {
            child.prepaint(window, cx);
        }
        window.insert_hitbox(bounds, HitboxBehavior::Normal)
    }

    fn paint(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        child: &mut Self::RequestLayoutState,
        hitbox: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(child) = child.as_mut() {
            child.paint(window, cx);
        }
        window.set_cursor_style(self.shared.cursor(), hitbox);
        window.handle_input(
            &self.focus_handle,
            gpui::ElementInputHandler::new(bounds, self.webview.clone()),
            cx,
        );
    }
}

impl IntoElement for WebviewSurface {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

fn cef_cookie(spec: &crate::CookieSpec) -> cef::Cookie {
    const EPOCH_GAP_SECONDS: i64 = 11_644_473_600;
    let expires = spec.expires.map(|unix| cef::Basetime {
        val: (unix + EPOCH_GAP_SECONDS) * 1_000_000,
    });
    cef::Cookie {
        name: spec.name.as_str().into(),
        value: spec.value.as_str().into(),
        domain: spec.domain.as_str().into(),
        path: spec.path.as_str().into(),
        secure: spec.secure.into(),
        httponly: spec.http_only.into(),
        has_expires: expires.is_some().into(),
        expires: expires.unwrap_or_default(),
        same_site: match spec.same_site {
            crate::SameSite::Unspecified => cef::CookieSameSite::UNSPECIFIED,
            crate::SameSite::None => cef::CookieSameSite::NO_RESTRICTION,
            crate::SameSite::Lax => cef::CookieSameSite::LAX_MODE,
            crate::SameSite::Strict => cef::CookieSameSite::STRICT_MODE,
        },
        ..Default::default()
    }
}
