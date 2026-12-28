//! Linux CEF `App` and per-browser `Client` handlers for Strategy B1 CPU
//! off-screen rendering (`windowless_rendering_enabled = 1`,
//! `RuntimeStyle::ALLOY`).
//!
//! Security invariants:
//! - Never append `--no-sandbox`, `--disable-gpu-sandbox`,
//!   `--disable-site-isolation-trials`, or any flag weakening Chromium's
//!   sandbox or Site Isolation.
//! - No new permission handler types are registered (`permission_handler` is
//!   omitted so Alloy defaults deny unsolicited permission prompts).

#![allow(clippy::too_many_arguments)]

use std::{rc::Rc, sync::Arc};

use cef::{rc::Rc as _, *};
use gpui::{px, size, Bounds, CursorStyle, RenderImage};

use super::{pump, shared::Shared};

/// Process-wide settings forwarded into `cef::App`.
#[derive(Clone)]
pub(crate) struct AppConfig {
    pub(crate) remote_debugging_port: Option<u16>,
    pub(crate) log_to_stderr: bool,
    pub(crate) spellcheck_languages: Vec<String>,
    pub(crate) plain_arguments: Option<Vec<String>>,
}

/// Chrome-UI features incompatible with `RuntimeStyle::ALLOY` tabs.
const ALLOY_DISABLED_FEATURES: &[&str] = &[
    "SuppressFullscreenFromUnfocusedView",
    "FedCm",
    "UserMediaElement",
    "UserMediaElementLegacy",
    "GeolocationElement",
    "WebAppInstallation",
];

wrap_app! {
    pub(crate) struct GpuiCefLinuxApp {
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
            Some(GpuiCefLinuxBrowserProcessHandler::new())
        }
    }
}

wrap_browser_process_handler! {
    pub(crate) struct GpuiCefLinuxBrowserProcessHandler;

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

wrap_render_handler! {
    pub(crate) struct GpuiCefLinuxRenderHandler {
        shared: Rc<Shared>,
    }

    impl RenderHandler {
        fn view_rect(&self, _browser: Option<&mut Browser>, rect: Option<&mut Rect>) {
            let Some(rect) = rect else {
                return;
            };
            let size = self.shared.reported_size();
            rect.x = 0;
            rect.y = 0;
            rect.width = (f32::from(size.width).round() as i32).max(1);
            rect.height = (f32::from(size.height).round() as i32).max(1);
        }

        fn screen_info(
            &self,
            _browser: Option<&mut Browser>,
            screen_info: Option<&mut ScreenInfo>,
        ) -> ::std::os::raw::c_int {
            let Some(screen_info) = screen_info else {
                return 0;
            };
            screen_info.device_scale_factor = self.shared.scale_factor();
            1
        }

        fn on_ime_composition_range_changed(
            &self,
            _browser: Option<&mut Browser>,
            _selected_range: Option<&Range>,
            character_bounds: Option<&[Rect]>,
        ) {
            let bounds = character_bounds
                .unwrap_or_default()
                .iter()
                .map(|rect| Bounds {
                    origin: gpui::point(px(rect.x as f32), px(rect.y as f32)),
                    size: size(px(rect.width as f32), px(rect.height as f32)),
                })
                .collect();
            self.shared.set_composition_bounds(bounds);
        }

        fn on_popup_show(&self, _browser: Option<&mut Browser>, show: ::std::os::raw::c_int) {
            self.shared.set_popup_visible(show != 0);
        }

        fn on_popup_size(&self, _browser: Option<&mut Browser>, rect: Option<&Rect>) {
            let Some(rect) = rect else {
                return;
            };
            self.shared.set_popup_rect(Bounds {
                origin: gpui::point(px(rect.x as f32), px(rect.y as f32)),
                size: size(px(rect.width as f32), px(rect.height as f32)),
            });
        }

        fn on_paint(
            &self,
            _browser: Option<&mut Browser>,
            type_: PaintElementType,
            _dirty_rects: Option<&[Rect]>,
            buffer: *const u8,
            width: ::std::os::raw::c_int,
            height: ::std::os::raw::c_int,
        ) {
            if buffer.is_null() || width <= 0 || height <= 0 {
                return;
            }
            let (w, h) = (width as usize, height as usize);
            let Some(len) = w.checked_mul(h).and_then(|px_count| px_count.checked_mul(4)) else {
                return;
            };
            // SAFETY: CEF guarantees `buffer` points to `width * height * 4`
            // contiguous BGRA bytes for the duration of `on_paint`.
            let pixels = unsafe { std::slice::from_raw_parts(buffer, len) }.to_vec();

            if type_ != PaintElementType::POPUP {
                self.shared.frame_arrived(w, h);
                let at = ((h / 2) * w + (w - 1)) * 4;
                let [b, g, r] = [pixels[at], pixels[at + 1], pixels[at + 2]];
                self.shared.set_backdrop(u32::from_be_bytes([0, r, g, b]));
            }

            // `gpui::RenderImage` expects BGRA pixels on all backends, including
            // `gpui_wgpu` on Linux, matching CEF's `BGRA_8888` output directly.
            let Some(image) = image::ImageBuffer::from_raw(width as u32, height as u32, pixels)
            else {
                return;
            };
            let render_image = Arc::new(RenderImage::new(vec![image::Frame::new(image)]));
            if type_ == PaintElementType::POPUP {
                self.shared.put_popup_frame(render_image);
            } else {
                self.shared.put_frame(render_image);
            }
        }
    }
}

wrap_download_image_callback! {
    pub(crate) struct FaviconDownload {
        shared: Rc<Shared>,
        ticket: u64,
    }

    impl DownloadImageCallback {
        fn on_download_image_finished(
            &self,
            _image_url: Option<&CefString>,
            _http_status_code: ::std::os::raw::c_int,
            image: Option<&mut Image>,
        ) {
            let icon = image.and_then(|img| favicon_image(img));
            self.shared.set_favicon(self.ticket, icon);
        }
    }
}

fn favicon_image(image: &Image) -> Option<Arc<RenderImage>> {
    let (mut width, mut height) = (0, 0);
    let bitmap = image.as_bitmap(
        2.,
        ColorType::BGRA_8888,
        AlphaType::POSTMULTIPLIED,
        Some(&mut width),
        Some(&mut height),
    )?;
    if width <= 0 || height <= 0 {
        return None;
    }
    let mut pixels = vec![0u8; bitmap.size()];
    bitmap.data(Some(&mut pixels), 0);
    let buffer = image::ImageBuffer::from_raw(width as u32, height as u32, pixels)?;
    Some(Arc::new(RenderImage::new(vec![image::Frame::new(buffer)])))
}

wrap_display_handler! {
    pub(crate) struct GpuiCefLinuxDisplayHandler {
        shared: Rc<Shared>,
    }

    impl DisplayHandler {
        fn on_title_change(&self, _browser: Option<&mut Browser>, title: Option<&CefString>) {
            let text = title.map(ToString::to_string).unwrap_or_default();
            self.shared.set_title(text);
        }

        fn on_fullscreen_mode_change(
            &self,
            _browser: Option<&mut Browser>,
            fullscreen: ::std::os::raw::c_int,
        ) {
            self.shared
                .push_event(crate::WebviewEvent::Fullscreen(fullscreen != 0));
        }

        fn on_status_message(&self, _browser: Option<&mut Browser>, value: Option<&CefString>) {
            self.shared.push_event(crate::WebviewEvent::StatusText(
                value.map(ToString::to_string).unwrap_or_default(),
            ));
        }

        fn on_favicon_urlchange(
            &self,
            browser: Option<&mut Browser>,
            icon_urls: Option<&mut CefStringList>,
        ) {
            let ticket = self.shared.next_favicon_request();
            let url = icon_urls.and_then(|urls| strings(urls).into_iter().next());
            let (Some(url), Some(host)) = (url, browser.and_then(|b| b.host())) else {
                self.shared.set_favicon(ticket, None);
                return;
            };
            let mut callback = FaviconDownload::new(self.shared.clone(), ticket);
            host.download_image(Some(&url.as_str().into()), 1, 32, 0, Some(&mut callback));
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

        fn on_cursor_change(
            &self,
            _browser: Option<&mut Browser>,
            _cursor: ::std::os::raw::c_ulong,
            type_: CursorType,
            _custom_cursor_info: Option<&CursorInfo>,
        ) -> ::std::os::raw::c_int {
            self.shared.set_cursor(cursor_style(type_));
            1
        }
    }
}

pub(crate) fn cursor_style(cursor: CursorType) -> CursorStyle {
    match cursor {
        CursorType::HAND => CursorStyle::PointingHand,
        CursorType::IBEAM => CursorStyle::IBeam,
        CursorType::VERTICALTEXT => CursorStyle::IBeamCursorForVerticalLayout,
        CursorType::CROSS | CursorType::CELL => CursorStyle::Crosshair,
        CursorType::MOVE | CursorType::MIDDLEPANNING => CursorStyle::ClosedHand,
        CursorType::GRAB => CursorStyle::OpenHand,
        CursorType::GRABBING => CursorStyle::ClosedHand,
        CursorType::CONTEXTMENU => CursorStyle::ContextualMenu,
        CursorType::ALIAS | CursorType::DND_LINK => CursorStyle::DragLink,
        CursorType::COPY | CursorType::DND_COPY => CursorStyle::DragCopy,
        CursorType::NOTALLOWED | CursorType::NODROP | CursorType::DND_NONE => {
            CursorStyle::OperationNotAllowed
        }
        CursorType::NONE => CursorStyle::Arrow,
        CursorType::EASTRESIZE | CursorType::WESTRESIZE | CursorType::EASTWESTRESIZE => {
            CursorStyle::ResizeLeftRight
        }
        CursorType::NORTHRESIZE | CursorType::SOUTHRESIZE | CursorType::NORTHSOUTHRESIZE => {
            CursorStyle::ResizeUpDown
        }
        CursorType::NORTHEASTRESIZE
        | CursorType::SOUTHWESTRESIZE
        | CursorType::NORTHEASTSOUTHWESTRESIZE => CursorStyle::ResizeUpRightDownLeft,
        CursorType::NORTHWESTRESIZE
        | CursorType::SOUTHEASTRESIZE
        | CursorType::NORTHWESTSOUTHEASTRESIZE => CursorStyle::ResizeUpLeftDownRight,
        CursorType::COLUMNRESIZE => CursorStyle::ResizeColumn,
        CursorType::ROWRESIZE => CursorStyle::ResizeRow,
        _ => CursorStyle::Arrow,
    }
}

wrap_load_handler! {
    pub(crate) struct GpuiCefLinuxLoadHandler {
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
            if let Some(frame) = frame {
                let url = CefStringUtf16::from(&frame.url()).to_string();
                if frame.is_main() != 0 {
                    self.shared.note_main_frame_load_start(url.clone());
                }
                if crate::page_activity::should_inject(&url) {
                    let code = CefString::from(self.shared.activity_shim().as_str());
                    frame.execute_java_script(Some(&code), None, 0);
                }
            }
        }

        fn on_load_end(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            http_status_code: ::std::os::raw::c_int,
        ) {
            if let Some(frame) = frame.filter(|frame| frame.is_main() != 0) {
                let url = CefStringUtf16::from(&frame.url()).to_string();
                self.shared.note_main_frame_loaded(url, http_status_code);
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
                log::warn!("gpui-cef (linux): main frame load error: {summary}");
                self.shared.note_load_error(summary);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PopupAction {
    Block,
    External,
    Tab(crate::Disposition),
}

pub(crate) fn popup_action(url: &str, user_gesture: bool, background: bool) -> PopupAction {
    if !user_gesture {
        PopupAction::Block
    } else if !crate::is_browser_url(url) {
        PopupAction::External
    } else if background {
        PopupAction::Tab(crate::Disposition::BackgroundTab)
    } else {
        PopupAction::Tab(crate::Disposition::ForegroundTab)
    }
}

fn frame_origin_url(frame: Option<&Frame>) -> String {
    let mut current = frame.cloned();
    while let Some(f) = current {
        let url = CefStringUtf16::from(&f.url()).to_string();
        if !crate::page::inherits_origin(&url) {
            return url;
        }
        current = f.parent();
    }
    String::new()
}

wrap_life_span_handler! {
    pub(crate) struct GpuiCefLinuxLifeSpanHandler {
        shared: Rc<Shared>,
    }

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            pump::note_browser_opened();
            self.shared.set_browser(browser.cloned());
            if self.shared.is_closing() {
                pump::dispose_browser(self.shared.clone());
            }
        }

        fn on_before_popup(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _popup_id: ::std::os::raw::c_int,
            target_url: Option<&CefString>,
            _target_frame_name: Option<&CefString>,
            target_disposition: WindowOpenDisposition,
            user_gesture: ::std::os::raw::c_int,
            _popup_features: Option<&PopupFeatures>,
            _window_info: Option<&mut WindowInfo>,
            _client: Option<&mut Option<Client>>,
            _settings: Option<&mut BrowserSettings>,
            _extra_info: Option<&mut Option<DictionaryValue>>,
            _no_javascript_access: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let url = target_url.map(ToString::to_string).unwrap_or_default();
            let background = target_disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB;
            match popup_action(&url, user_gesture != 0, background) {
                PopupAction::Block => {
                    self.shared.push_event(crate::WebviewEvent::PopupBlocked(url));
                }
                PopupAction::External => {
                    self.shared.push_event(crate::WebviewEvent::ExternalUrl {
                        url,
                        frame_url: frame_origin_url(frame.as_deref()),
                        user_gesture: true,
                        main_frame: frame.is_some_and(|frame| frame.is_main() != 0),
                    });
                }
                PopupAction::Tab(disposition) => {
                    self.shared
                        .push_event(crate::WebviewEvent::OpenUrl { url, disposition });
                }
            }
            1
        }

        fn do_close(&self, _browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            if !self.shared.is_closing() {
                self.shared.push_event(crate::WebviewEvent::CloseRequested);
                return 1;
            }
            // Windowless OSR browsers have no native OS window; returning 0
            // lets CEF destroy the browser directly and fire `on_before_close`.
            0
        }

        fn on_before_close(&self, _browser: Option<&mut Browser>) {
            self.shared.set_browser(None);
            pump::note_browser_closed();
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

fn open_disposition(disposition: WindowOpenDisposition) -> Option<crate::Disposition> {
    match disposition {
        WindowOpenDisposition::NEW_FOREGROUND_TAB => Some(crate::Disposition::ForegroundTab),
        WindowOpenDisposition::NEW_BACKGROUND_TAB => Some(crate::Disposition::BackgroundTab),
        WindowOpenDisposition::NEW_WINDOW => Some(crate::Disposition::NewWindow),
        WindowOpenDisposition::NEW_POPUP => Some(crate::Disposition::Popup),
        _ => None,
    }
}

wrap_request_handler! {
    pub(crate) struct GpuiCefLinuxRequestHandler {
        shared: Rc<Shared>,
    }

    impl RequestHandler {
        fn resource_request_handler(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            is_navigation: ::std::os::raw::c_int,
            _is_download: ::std::os::raw::c_int,
            request_initiator: Option<&CefString>,
            _disable_default_handling: Option<&mut ::std::os::raw::c_int>,
        ) -> Option<ResourceRequestHandler> {
            crate::blocking::resource_request_handler(
                frame.as_deref(),
                request.as_deref(),
                is_navigation != 0,
                request_initiator,
            )
        }

        fn on_before_browse(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            user_gesture: ::std::os::raw::c_int,
            _is_redirect: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            let Some(url) = request.map(|req| CefStringUtf16::from(&req.url()).to_string()) else {
                return 0;
            };
            if crate::is_browser_url(&url) {
                return 0;
            }
            self.shared.push_event(crate::WebviewEvent::ExternalUrl {
                url,
                frame_url: frame_origin_url(frame.as_deref()),
                user_gesture: user_gesture != 0,
                main_frame: frame.is_none_or(|frame| frame.is_main() != 0),
            });
            1
        }

        fn on_open_urlfrom_tab(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            target_url: Option<&CefString>,
            target_disposition: WindowOpenDisposition,
            user_gesture: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            let (Some(url), Some(disposition)) = (
                target_url.map(ToString::to_string),
                open_disposition(target_disposition),
            ) else {
                return 0;
            };
            if user_gesture == 0 {
                self.shared.push_event(crate::WebviewEvent::PopupBlocked(url));
            } else if !crate::is_browser_url(&url) {
                self.shared.push_event(crate::WebviewEvent::ExternalUrl {
                    url,
                    frame_url: frame_origin_url(frame.as_deref()),
                    user_gesture: true,
                    main_frame: frame.is_some_and(|frame| frame.is_main() != 0),
                });
            } else {
                self.shared
                    .push_event(crate::WebviewEvent::OpenUrl { url, disposition });
            }
            1
        }

        fn on_render_process_terminated(
            &self,
            _browser: Option<&mut Browser>,
            status: TerminationStatus,
            error_code: ::std::os::raw::c_int,
            error_string: Option<&CefString>,
        ) {
            let detail = error_string.map(ToString::to_string).unwrap_or_default();
            let summary = format!("status={status:?} error_code={error_code} detail={detail:?}");
            log::error!("gpui-cef (linux): render process terminated: {summary}");
            self.shared
                .note_render_process_terminated(crash_kind(status), summary);
        }

        fn on_document_available_in_main_frame(&self, _browser: Option<&mut Browser>) {
            self.shared.note_document_available();
        }
    }
}

wrap_keyboard_handler! {
    pub(crate) struct GpuiCefLinuxKeyboardHandler {
        shared: Rc<Shared>,
    }

    impl KeyboardHandler {
        fn on_pre_key_event(
            &self,
            browser: Option<&mut Browser>,
            event: Option<&KeyEvent>,
            _os_event: Option<&mut cef::sys::XEvent>,
            _is_keyboard_shortcut: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let Some(event) = event else {
                return 0;
            };
            if event.type_ != KeyEventType::RAWKEYDOWN {
                return 0;
            }
            if super::input::is_plain_escape(event.modifiers, event.windows_key_code) {
                let host = browser.and_then(|browser| browser.host());
                if let Some(host) = host.filter(|host| host.is_fullscreen() != 0) {
                    host.exit_fullscreen(1);
                    return 1;
                }
            }
            match super::input::shortcut_candidates(event.modifiers, event.windows_key_code)
                .into_iter()
                .find(|keystroke| self.shared.is_reserved_shortcut(keystroke))
            {
                Some(keystroke) => {
                    self.shared.push_shortcut(keystroke);
                    1
                }
                None => {
                    if event.focus_on_editable_field != 0
                        && !super::input::is_modifier_key(event.windows_key_code)
                    {
                        super::shared::typed_into_a_page();
                    }
                    0
                }
            }
        }
    }
}

wrap_focus_handler! {
    pub(crate) struct GpuiCefLinuxFocusHandler {
        shared: Rc<Shared>,
    }

    impl FocusHandler {
        fn on_got_focus(&self, _browser: Option<&mut Browser>) {
            self.shared.note_page_got_focus();
        }
    }
}

wrap_find_handler! {
    pub(crate) struct GpuiCefLinuxFindHandler {
        shared: Rc<Shared>,
    }

    impl FindHandler {
        fn on_find_result(
            &self,
            _browser: Option<&mut Browser>,
            _identifier: ::std::os::raw::c_int,
            count: ::std::os::raw::c_int,
            _selection_rect: Option<&Rect>,
            active_match_ordinal: ::std::os::raw::c_int,
            final_update: ::std::os::raw::c_int,
        ) {
            self.shared.set_find_result(crate::FindResult {
                count: count.max(0) as u32,
                active: active_match_ordinal.max(0) as u32,
                finished: final_update != 0,
            });
        }
    }
}

pub(crate) fn pdf_settings(options: crate::PdfOptions) -> PdfPrintSettings {
    let mut settings = PdfPrintSettings {
        landscape: options.landscape as _,
        print_background: 1,
        ..Default::default()
    };
    match options.margins {
        crate::PdfMargins::Default => {}
        crate::PdfMargins::None => settings.margin_type = PdfPrintMarginType::NONE,
        crate::PdfMargins::Minimum => {
            settings.margin_type = PdfPrintMarginType::CUSTOM;
            settings.margin_top = 0.4;
            settings.margin_right = 0.4;
            settings.margin_bottom = 0.4;
            settings.margin_left = 0.4;
        }
    }
    settings
}

wrap_pdf_print_callback! {
    pub(crate) struct GpuiCefPdfCallback {
        shared: Rc<Shared>,
    }

    impl PdfPrintCallback {
        fn on_pdf_print_finished(
            &self,
            path: Option<&CefString>,
            ok: ::std::os::raw::c_int,
        ) {
            self.shared.push_event(crate::WebviewEvent::PdfSaved {
                path: path.map(ToString::to_string).unwrap_or_default().into(),
                ok: ok != 0,
            });
        }
    }
}

#[derive(Clone)]
struct ClientHandlers {
    render: RenderHandler,
    life_span: LifeSpanHandler,
    display: DisplayHandler,
    load: LoadHandler,
    request: RequestHandler,
    keyboard: KeyboardHandler,
    focus: FocusHandler,
    find: FindHandler,
}

wrap_client! {
    pub(crate) struct GpuiCefLinuxClient {
        handlers: ClientHandlers,
    }

    impl Client {
        fn render_handler(&self) -> Option<RenderHandler> {
            Some(self.handlers.render.clone())
        }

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

        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(self.handlers.keyboard.clone())
        }

        fn focus_handler(&self) -> Option<FocusHandler> {
            Some(self.handlers.focus.clone())
        }

        fn find_handler(&self) -> Option<FindHandler> {
            Some(self.handlers.find.clone())
        }
    }
}

impl GpuiCefLinuxClient {
    pub(crate) fn build(shared: Rc<Shared>) -> Client {
        Self::new(ClientHandlers {
            render: GpuiCefLinuxRenderHandler::new(shared.clone()),
            life_span: GpuiCefLinuxLifeSpanHandler::new(shared.clone()),
            display: GpuiCefLinuxDisplayHandler::new(shared.clone()),
            load: GpuiCefLinuxLoadHandler::new(shared.clone()),
            request: GpuiCefLinuxRequestHandler::new(shared.clone()),
            keyboard: GpuiCefLinuxKeyboardHandler::new(shared.clone()),
            focus: GpuiCefLinuxFocusHandler::new(shared.clone()),
            find: GpuiCefLinuxFindHandler::new(shared),
        })
    }
}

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
    // SAFETY: `raw` is valid for the duration of this call; each copied UTF-16
    // string is cleared immediately after conversion.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_mapping_covers_pointer_text_and_resize_shapes() {
        assert_eq!(cursor_style(CursorType::HAND), CursorStyle::PointingHand);
        assert_eq!(cursor_style(CursorType::IBEAM), CursorStyle::IBeam);
        assert_eq!(
            cursor_style(CursorType::EASTRESIZE),
            CursorStyle::ResizeLeftRight
        );
        assert_eq!(
            cursor_style(CursorType::NORTHRESIZE),
            CursorStyle::ResizeUpDown
        );
        assert_eq!(cursor_style(CursorType::POINTER), CursorStyle::Arrow);
    }

    #[test]
    fn popup_action_enforces_user_gesture_and_scheme_filter() {
        assert_eq!(
            popup_action("https://example.com/", false, false),
            PopupAction::Block
        );
        assert_eq!(
            popup_action("mailto:test@example.com", true, false),
            PopupAction::External
        );
        assert_eq!(
            popup_action("https://example.com/", true, false),
            PopupAction::Tab(crate::Disposition::ForegroundTab)
        );
    }
}
