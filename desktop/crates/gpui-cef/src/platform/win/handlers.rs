//! Windows CEF `App` and per-browser `Client` handlers for WP-0 child-`HWND`
//! embedding (`RuntimeStyle::ALLOY`).
//!
//! Security invariant: never append `--no-sandbox`, `--disable-gpu-sandbox`,
//! `--disable-site-isolation-trials`, or any switch weakening Chromium's
//! sandbox or site isolation.

use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    rc::Rc,
};

use cef::{rc::Rc as _, *};
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{
        SetParent, SetWindowPos, ShowWindow, SWP_NOACTIVATE, SWP_NOOWNERZORDER, SWP_NOZORDER,
        SW_HIDE, SW_SHOWNOACTIVATE,
    },
};

use super::pump;

/// Process-wide settings forwarded into `cef::App`.
#[derive(Clone)]
pub(crate) struct AppConfig {
    pub(crate) remote_debugging_port: Option<u16>,
    pub(crate) log_to_stderr: bool,
    pub(crate) spellcheck_languages: Vec<String>,
    pub(crate) plain_arguments: Option<Vec<String>>,
}

/// Alloy-incompatible Chrome-UI features disabled in the browser process.
const ALLOY_DISABLED_FEATURES: &[&str] = &[
    "SuppressFullscreenFromUnfocusedView",
    "FedCm",
    "UserMediaElement",
    "UserMediaElementLegacy",
    "GeolocationElement",
    "WebAppInstallation",
];

/// Physical-pixel rectangle for a child `HWND`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PhysicalRect {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: i32,
    pub(crate) height: i32,
}

/// Shared state between a [`super::Webview`] and its CEF callbacks on the UI thread.
pub(crate) struct Shared {
    browser: RefCell<Option<Browser>>,
    child_hwnd: Cell<isize>,
    parent_hwnd: Cell<isize>,
    url: RefCell<String>,
    load_started_url: RefCell<Option<String>>,
    loaded_url: RefCell<Option<String>>,
    last_load_error: RefCell<Option<String>>,
    render_process_terminated: RefCell<Option<String>>,
    document_available: Cell<bool>,
    title: RefCell<String>,
    is_loading: Cell<bool>,
    can_go_back: Cell<bool>,
    can_go_forward: Cell<bool>,
    loading_state_changes: Cell<u64>,
    address_changes: Cell<u64>,
    console_messages: Cell<u64>,
    hidden: Cell<bool>,
    bounds: Cell<Option<PhysicalRect>>,
    message_source: Option<String>,
    messages: RefCell<Vec<String>>,
    events: RefCell<Vec<crate::WebviewEvent>>,
    dirty: Cell<bool>,
}

impl Shared {
    pub(crate) fn new(
        initial_url: String,
        parent_hwnd: isize,
        hidden: bool,
        message_source: Option<String>,
    ) -> Self {
        Self {
            browser: RefCell::new(None),
            child_hwnd: Cell::new(0),
            parent_hwnd: Cell::new(parent_hwnd),
            url: RefCell::new(initial_url),
            load_started_url: RefCell::new(None),
            loaded_url: RefCell::new(None),
            last_load_error: RefCell::new(None),
            render_process_terminated: RefCell::new(None),
            document_available: Cell::new(false),
            title: RefCell::new(String::new()),
            is_loading: Cell::new(true),
            can_go_back: Cell::new(false),
            can_go_forward: Cell::new(false),
            loading_state_changes: Cell::new(0),
            address_changes: Cell::new(0),
            console_messages: Cell::new(0),
            hidden: Cell::new(hidden),
            bounds: Cell::new(None),
            message_source,
            messages: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            dirty: Cell::new(false),
        }
    }

    pub(crate) fn browser(&self) -> Option<Browser> {
        self.browser.borrow().clone()
    }

    pub(crate) fn host(&self) -> Option<BrowserHost> {
        self.browser.borrow().as_ref().and_then(ImplBrowser::host)
    }

    pub(crate) fn set_browser(&self, browser: Option<Browser>) {
        if let Some(ref browser) = browser {
            if let Some(host) = browser.host() {
                let handle = host.window_handle();
                self.child_hwnd.set(handle.0 as isize);
            }
        } else {
            self.child_hwnd.set(0);
        }
        *self.browser.borrow_mut() = browser;
        self.apply_geometry();
        self.apply_visibility();
    }

    pub(crate) fn force_close(&self) {
        if let Some(host) = self.host() {
            host.close_browser(1);
        }
    }

    pub(crate) fn set_bounds(&self, rect: PhysicalRect) {
        if self.bounds.get() == Some(rect) {
            return;
        }
        self.bounds.set(Some(rect));
        self.apply_geometry();
    }

    pub(crate) fn set_hidden(&self, hidden: bool) {
        if self.hidden.replace(hidden) == hidden {
            return;
        }
        self.apply_visibility();
    }

    pub(crate) fn reparent(&self, new_parent_hwnd: isize) {
        if new_parent_hwnd == 0 || self.parent_hwnd.get() == new_parent_hwnd {
            return;
        }
        self.parent_hwnd.set(new_parent_hwnd);
        let child = self.child_hwnd.get();
        if child != 0 {
            // SAFETY: both handles belong to this process's UI thread.
            unsafe {
                let _ = SetParent(
                    HWND(child as *mut c_void),
                    Some(HWND(new_parent_hwnd as *mut c_void)),
                );
            }
            self.apply_geometry();
        }
    }

    fn apply_geometry(&self) {
        let child = self.child_hwnd.get();
        let Some(rect) = self.bounds.get() else {
            return;
        };
        if child == 0 {
            return;
        }
        // SAFETY: `child` is the live CEF child HWND on this UI thread.
        unsafe {
            let _ = SetWindowPos(
                HWND(child as *mut c_void),
                None,
                rect.x,
                rect.y,
                rect.width.max(1),
                rect.height.max(1),
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER,
            );
        }
    }

    fn apply_visibility(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
        }
        let cmd = if self.hidden.get() {
            SW_HIDE
        } else {
            SW_SHOWNOACTIVATE
        };
        // SAFETY: `child` is the live CEF child HWND on this UI thread.
        unsafe {
            let _ = ShowWindow(HWND(child as *mut c_void), cmd);
        }
    }

    pub(crate) fn parent_hwnd(&self) -> isize {
        self.parent_hwnd.get()
    }

    pub(crate) fn child_hwnd(&self) -> isize {
        self.child_hwnd.get()
    }

    pub(crate) fn bounds(&self) -> Option<PhysicalRect> {
        self.bounds.get()
    }

    pub(crate) fn load_started_url(&self) -> Option<String> {
        self.load_started_url.borrow().clone()
    }

    pub(crate) fn loaded_url(&self) -> Option<String> {
        self.loaded_url.borrow().clone()
    }

    pub(crate) fn last_load_error(&self) -> Option<String> {
        self.last_load_error.borrow().clone()
    }

    pub(crate) fn render_process_terminated(&self) -> Option<String> {
        self.render_process_terminated.borrow().clone()
    }

    pub(crate) fn document_available(&self) -> bool {
        self.document_available.get()
    }

    pub(crate) fn loading_state_changes(&self) -> u64 {
        self.loading_state_changes.get()
    }

    pub(crate) fn address_changes(&self) -> u64 {
        self.address_changes.get()
    }

    pub(crate) fn console_messages(&self) -> u64 {
        self.console_messages.get()
    }

    pub(crate) fn note_main_frame_load_start(&self, url: String) {
        *self.load_started_url.borrow_mut() = Some(url.clone());
        if !url.is_empty() {
            self.set_url(url);
        }
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_main_frame_loaded(&self, url: String) {
        *self.loaded_url.borrow_mut() = Some(url.clone());
        if !url.is_empty() {
            self.set_url(url);
        }
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_load_error(&self, summary: String) {
        *self.last_load_error.borrow_mut() = Some(summary);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_document_available(&self) {
        self.document_available.set(true);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_render_process_terminated(&self, kind: crate::CrashKind, summary: String) {
        *self.render_process_terminated.borrow_mut() = Some(summary);
        self.is_loading.set(false);
        self.events
            .borrow_mut()
            .push(crate::WebviewEvent::Crashed(kind));
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_address_change(&self, url: String) {
        self.address_changes
            .set(self.address_changes.get().saturating_add(1));
        self.set_url(url);
        pump::schedule(0);
    }

    pub(crate) fn url(&self) -> String {
        self.url.borrow().clone()
    }

    pub(crate) fn set_url(&self, url: String) {
        let mut slot = self.url.borrow_mut();
        if *slot != url {
            *slot = url;
            self.dirty.set(true);
        }
    }

    pub(crate) fn title(&self) -> String {
        self.title.borrow().clone()
    }

    pub(crate) fn set_title(&self, title: String) {
        let mut slot = self.title.borrow_mut();
        if *slot != title {
            *slot = title;
            self.dirty.set(true);
        }
    }

    pub(crate) fn is_loading(&self) -> bool {
        self.is_loading.get()
    }

    pub(crate) fn can_go_back(&self) -> bool {
        self.can_go_back.get()
    }

    pub(crate) fn can_go_forward(&self) -> bool {
        self.can_go_forward.get()
    }

    pub(crate) fn set_loading_state(
        &self,
        is_loading: bool,
        can_go_back: bool,
        can_go_forward: bool,
    ) {
        self.loading_state_changes
            .set(self.loading_state_changes.get().saturating_add(1));
        let changed = self.is_loading.replace(is_loading) != is_loading
            || self.can_go_back.replace(can_go_back) != can_go_back
            || self.can_go_forward.replace(can_go_forward) != can_go_forward;
        if changed {
            self.dirty.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn push_message(&self, line: &str, source: &str) -> bool {
        self.console_messages
            .set(self.console_messages.get().saturating_add(1));
        let page_url = self.url();
        let Some(payload) =
            crate::trusted_payload(line, source, &page_url, self.message_source.as_deref())
        else {
            return false;
        };
        if payload == crate::FIRST_PAINT {
            return true;
        }
        self.messages.borrow_mut().push(payload.to_string());
        pump::schedule(0);
        true
    }

    pub(crate) fn take_messages(&self) -> Vec<String> {
        std::mem::take(&mut *self.messages.borrow_mut())
    }

    pub(crate) fn take_events(&self) -> Vec<crate::WebviewEvent> {
        std::mem::take(&mut *self.events.borrow_mut())
    }

    pub(crate) fn take_dirty(&self) -> bool {
        self.dirty.replace(false)
    }
}

wrap_app! {
    pub(crate) struct GpuiCefWinApp {
        config: AppConfig,
    }

    impl App {
        fn on_before_command_line_processing(
            &self,
            process_type: Option<&CefString>,
            command_line: Option<&mut CommandLine>,
        ) {
            let Some(command_line) = command_line else {
                return;
            };

            command_line.append_switch(Some(&"no-startup-window".into()));
            command_line.append_switch(Some(&"noerrdialogs".into()));
            command_line.append_switch(Some(&"hide-crash-restore-bubble".into()));

            if !self.config.spellcheck_languages.is_empty() {
                command_line.append_switch_with_value(
                    Some(&"override-spell-check-lang".into()),
                    Some(&self.config.spellcheck_languages.join(",").as_str().into()),
                );
            }

            if self.config.log_to_stderr {
                command_line.append_switch_with_value(
                    Some(&"enable-logging".into()),
                    Some(&"stderr".into()),
                );
            }

            let browser_process = process_type.is_none_or(|kind| kind.to_string().is_empty());
            if let Some(arguments) = self
                .config
                .plain_arguments
                .as_ref()
                .filter(|_| browser_process)
            {
                for argument in arguments {
                    command_line.append_argument(Some(&argument.as_str().into()));
                }
            }

            if browser_process {
                disable_features(command_line, ALLOY_DISABLED_FEATURES);
                command_line.append_switch(Some(&"disable-chrome-login-prompt".into()));
            }

            if let Some(port) = self.config.remote_debugging_port {
                command_line.append_switch_with_value(
                    Some(&"remote-debugging-port".into()),
                    Some(&port.to_string().as_str().into()),
                );
            }
        }

        fn browser_process_handler(&self) -> Option<BrowserProcessHandler> {
            Some(GpuiCefWinBrowserProcessHandler::new())
        }
    }
}

wrap_browser_process_handler! {
    pub(crate) struct GpuiCefWinBrowserProcessHandler;

    impl BrowserProcessHandler {
        fn on_schedule_message_pump_work(&self, delay_ms: i64) {
            pump::schedule(delay_ms);
        }

        fn on_already_running_app_relaunch(
            &self,
            command_line: Option<&mut CommandLine>,
            _current_directory: Option<&CefString>,
        ) -> ::std::os::raw::c_int {
            let mut arguments = CefStringList::new();
            if let Some(command_line) = command_line {
                command_line.arguments(Some(&mut arguments));
            }
            pump::post(crate::RuntimeEvent::Relaunched(strings(&arguments)));
            1
        }
    }
}

wrap_life_span_handler! {
    pub(crate) struct GpuiCefWinLifeSpanHandler {
        shared: Rc<Shared>,
    }

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            pump::note_browser_opened();
            self.shared.set_browser(browser.cloned());
        }

        fn do_close(&self, _browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            0
        }

        fn on_before_close(&self, _browser: Option<&mut Browser>) {
            self.shared.set_browser(None);
            pump::note_browser_closed();
        }
    }
}

wrap_display_handler! {
    pub(crate) struct GpuiCefWinDisplayHandler {
        shared: Rc<Shared>,
    }

    impl DisplayHandler {
        fn on_title_change(&self, _browser: Option<&mut Browser>, title: Option<&CefString>) {
            let text = title.map(ToString::to_string).unwrap_or_default();
            self.shared.set_title(text);
        }

        fn on_address_change(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            url: Option<&CefString>,
        ) {
            if frame.is_some_and(|frame| frame.is_main() != 0) {
                let text = url.map(ToString::to_string).unwrap_or_default();
                self.shared.note_address_change(text);
            }
        }

        fn on_console_message(
            &self,
            _browser: Option<&mut Browser>,
            _level: LogSeverity,
            message: Option<&CefString>,
            source: Option<&CefString>,
            _line: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            let line = message.map(ToString::to_string).unwrap_or_default();
            let src = source.map(ToString::to_string).unwrap_or_default();
            i32::from(self.shared.push_message(&line, &src))
        }
    }
}

wrap_load_handler! {
    pub(crate) struct GpuiCefWinLoadHandler {
        shared: Rc<Shared>,
    }

    impl LoadHandler {
        fn on_loading_state_change(
            &self,
            _browser: Option<&mut Browser>,
            is_loading: ::std::os::raw::c_int,
            can_go_back: ::std::os::raw::c_int,
            can_go_forward: ::std::os::raw::c_int,
        ) {
            self.shared
                .set_loading_state(is_loading != 0, can_go_back != 0, can_go_forward != 0);
        }

        fn on_load_start(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _transition_type: TransitionType,
        ) {
            if let Some(frame) = frame.filter(|frame| frame.is_main() != 0) {
                let url = CefStringUtf16::from(&frame.url()).to_string();
                self.shared.note_main_frame_load_start(url);
            }
        }

        fn on_load_end(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _http_status_code: ::std::os::raw::c_int,
        ) {
            if let Some(frame) = frame.filter(|frame| frame.is_main() != 0) {
                let url = CefStringUtf16::from(&frame.url()).to_string();
                self.shared.note_main_frame_loaded(url);
            }
        }

        fn on_load_error(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            error_code: Errorcode,
            error_text: Option<&CefString>,
            failed_url: Option<&CefString>,
        ) {
            if error_code == Errorcode::from(cef::sys::cef_errorcode_t::ERR_ABORTED) {
                return;
            }
            if frame.is_some_and(|frame| frame.is_main() != 0) {
                let text = error_text.map(ToString::to_string).unwrap_or_default();
                let url = failed_url.map(ToString::to_string).unwrap_or_default();
                let summary = format!("{error_code:?} ({text}) url={url}");
                log::warn!("gpui-cef (win): main frame load error: {summary}");
                self.shared.note_load_error(summary);
            }
        }
    }
}

fn crash_kind(status: TerminationStatus) -> crate::CrashKind {
    match status {
        TerminationStatus::PROCESS_WAS_KILLED => crate::CrashKind::Killed,
        TerminationStatus::PROCESS_OOM => crate::CrashKind::OutOfMemory,
        TerminationStatus::LAUNCH_FAILED => crate::CrashKind::LaunchFailed,
        _ => crate::CrashKind::Crashed,
    }
}

wrap_request_handler! {
    pub(crate) struct GpuiCefWinRequestHandler {
        shared: Rc<Shared>,
    }

    impl RequestHandler {
        fn on_render_process_terminated(
            &self,
            _browser: Option<&mut Browser>,
            status: TerminationStatus,
            error_code: ::std::os::raw::c_int,
            error_string: Option<&CefString>,
        ) {
            let detail = error_string.map(ToString::to_string).unwrap_or_default();
            let summary = format!("status={status:?} error_code={error_code} detail={detail:?}");
            log::error!("gpui-cef (win): render process terminated: {summary}");
            self.shared
                .note_render_process_terminated(crash_kind(status), summary);
        }

        fn on_document_available_in_main_frame(&self, _browser: Option<&mut Browser>) {
            self.shared.note_document_available();
        }
    }
}

#[derive(Clone)]
struct ClientHandlers {
    life_span: LifeSpanHandler,
    display: DisplayHandler,
    load: LoadHandler,
    request: RequestHandler,
}

wrap_client! {
    pub(crate) struct GpuiCefWinClient {
        handlers: ClientHandlers,
    }

    impl Client {
        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(self.handlers.life_span.clone())
        }

        fn display_handler(&self) -> Option<DisplayHandler> {
            Some(self.handlers.display.clone())
        }

        fn load_handler(&self) -> Option<LoadHandler> {
            Some(self.handlers.load.clone())
        }

        fn request_handler(&self) -> Option<RequestHandler> {
            Some(self.handlers.request.clone())
        }
    }
}

impl GpuiCefWinClient {
    pub(crate) fn build(shared: Rc<Shared>) -> Client {
        Self::new(ClientHandlers {
            life_span: GpuiCefWinLifeSpanHandler::new(shared.clone()),
            display: GpuiCefWinDisplayHandler::new(shared.clone()),
            load: GpuiCefWinLoadHandler::new(shared.clone()),
            request: GpuiCefWinRequestHandler::new(shared),
        })
    }
}

/// Appends `features` to `--disable-features`, preserving any existing list.
fn disable_features(command_line: &mut CommandLine, features: &[&str]) {
    let switch = CefString::from("disable-features");
    let existing = CefString::from(&command_line.switch_value(Some(&switch))).to_string();
    let mut combined: Vec<&str> = existing
        .split(',')
        .filter(|item| !item.is_empty())
        .collect();
    for feature in features {
        if !combined.contains(feature) {
            combined.push(feature);
        }
    }
    let joined = combined.join(",");
    command_line.append_switch_with_value(Some(&switch), Some(&joined.as_str().into()));
}

pub(crate) fn strings(list: &CefStringList) -> Vec<String> {
    let raw: *const cef::sys::_cef_string_list_t = list.into();
    if raw.is_null() {
        return Vec::new();
    }
    let raw = raw.cast_mut();
    // SAFETY: `raw` is valid for this call; each copied UTF-16 string is freed
    // immediately after conversion.
    unsafe {
        (0..cef::sys::cef_string_list_size(raw))
            .filter_map(|index| {
                let mut value = std::mem::zeroed();
                if cef::sys::cef_string_list_value(raw, index, &mut value) == 0 {
                    return None;
                }
                let text = CefStringUtf16::from(std::ptr::from_ref(&value)).to_string();
                cef::sys::cef_string_utf16_clear(&mut value);
                Some(text)
            })
            .collect()
    }
}
