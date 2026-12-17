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
    Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, SetWindowRgn, HGDIOBJ},
    UI::Input::KeyboardAndMouse::{GetFocus, SetFocus},
    UI::WindowsAndMessaging::{
        GetWindowLongPtrW, IsChild, SetParent, SetWindowLongPtrW, SetWindowPos, ShowWindow, GWL_STYLE,
        HWND_TOP, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE,
        SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNOACTIVATE, WS_CLIPCHILDREN,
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
    /// The page's corner radius in DIPs, and the window's DPI scale, which
    /// together give the rounded `SetWindowRgn` clip (as macOS rounds its
    /// page view's layer).
    corner_radius: Cell<f32>,
    scale: Cell<f32>,
    /// The (width, height, radius in physical pixels) the clip region was
    /// last built for, so it is only rebuilt when one of them changes.
    clip_applied: Cell<Option<(i32, i32, i32)>>,
    geometry_dirty: Cell<bool>,
    visibility_dirty: Cell<bool>,
    reparent_dirty: Cell<bool>,
    pending_url: RefCell<Option<String>>,
    message_source: Option<String>,
    messages: RefCell<Vec<String>>,
    events: RefCell<Vec<crate::WebviewEvent>>,
    dirty: Cell<bool>,
    reserved_shortcuts: RefCell<Vec<gpui::Keystroke>>,
    pending_shortcuts: RefCell<Vec<gpui::Keystroke>>,
    page_got_focus: Cell<bool>,
    /// A `CefBrowserHost::SetFocus` to make on the next pump tick.
    browser_focus: Cell<Option<bool>>,
    /// Win32 keyboard focus is to go back to the gpui window on the next tick.
    release_native_focus: Cell<bool>,
}

thread_local! {
    static EVERY_PAGE_SHORTCUTS: RefCell<Vec<gpui::Keystroke>> = const { RefCell::new(Vec::new()) };
}

/// See `Runtime::reserve_shortcuts`.
pub(crate) fn set_every_page_shortcuts(shortcuts: Vec<gpui::Keystroke>) {
    EVERY_PAGE_SHORTCUTS.with(|slot| *slot.borrow_mut() = shortcuts);
}

/// Ensures `parent_hwnd` has `WS_CLIPCHILDREN` so Win32 parent painting never
/// overwrites the embedded CEF child `HWND`.
fn ensure_parent_clip_children(parent_hwnd: isize) {
    if parent_hwnd == 0 {
        return;
    }
    let hwnd = HWND(parent_hwnd as *mut c_void);
    // SAFETY: `parent_hwnd` is the GPUI top-level HWND on this UI thread.
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let clip = WS_CLIPCHILDREN.0 as isize;
        if (style & clip) == 0 {
            SetWindowLongPtrW(hwnd, GWL_STYLE, style | clip);
            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_NOMOVE
                    | SWP_NOSIZE
                    | SWP_NOZORDER
                    | SWP_NOACTIVATE
                    | SWP_NOOWNERZORDER
                    | SWP_FRAMECHANGED,
            );
        }
    }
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
            corner_radius: Cell::new(0.),
            scale: Cell::new(1.),
            clip_applied: Cell::new(None),
            geometry_dirty: Cell::new(false),
            visibility_dirty: Cell::new(true),
            reparent_dirty: Cell::new(false),
            pending_url: RefCell::new(None),
            message_source,
            messages: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            dirty: Cell::new(false),
            reserved_shortcuts: RefCell::new(Vec::new()),
            pending_shortcuts: RefCell::new(Vec::new()),
            page_got_focus: Cell::new(false),
            browser_focus: Cell::new(None),
            release_native_focus: Cell::new(false),
        }
    }

    pub(crate) fn set_reserved_shortcuts(&self, shortcuts: Vec<gpui::Keystroke>) {
        *self.reserved_shortcuts.borrow_mut() = shortcuts;
    }

    pub(crate) fn is_reserved_shortcut(&self, keystroke: &gpui::Keystroke) -> bool {
        let matches = |reserved: &gpui::Keystroke| {
            reserved.modifiers == keystroke.modifiers && reserved.key == keystroke.key
        };
        self.reserved_shortcuts.borrow().iter().any(matches)
            || EVERY_PAGE_SHORTCUTS.with(|shortcuts| shortcuts.borrow().iter().any(matches))
    }

    /// A browser shortcut the page's own HWND received: handed to gpui by the pump.
    pub(crate) fn push_shortcut(&self, keystroke: gpui::Keystroke) {
        self.pending_shortcuts.borrow_mut().push(keystroke);
        pump::schedule(0);
    }

    pub(crate) fn take_shortcuts(&self) -> Vec<gpui::Keystroke> {
        std::mem::take(&mut *self.pending_shortcuts.borrow_mut())
    }

    /// CEF reports the page took the keyboard (a click in it).
    pub(crate) fn set_page_got_focus(&self) {
        self.page_got_focus.set(true);
        pump::schedule(0);
    }

    pub(crate) fn take_page_got_focus(&self) -> bool {
        self.page_got_focus.replace(false)
    }

    /// Queues CEF's focus flag (and, on losing it, Win32 keyboard focus) for
    /// the pump: Win32 focus changes send messages straight into gpui's
    /// `WndProc`, which must not happen inside a gpui callback.
    pub(crate) fn request_focus(&self, focused: bool) {
        self.browser_focus.set(Some(focused));
        if !focused {
            self.release_native_focus.set(true);
        }
        pump::schedule(0);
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
            ensure_parent_clip_children(self.parent_hwnd.get());
            log::info!(
                "gpui-cef (win): on_after_created parent_hwnd=0x{:x} child_hwnd=0x{:x} hidden={} url={:?}",
                self.parent_hwnd.get(),
                self.child_hwnd.get(),
                self.hidden.get(),
                self.url()
            );
        } else {
            log::info!(
                "gpui-cef (win): browser cleared parent_hwnd=0x{:x} child_hwnd=0x{:x}",
                self.parent_hwnd.get(),
                self.child_hwnd.get()
            );
            self.child_hwnd.set(0);
        }
        let pending_url = browser
            .as_ref()
            .and_then(|_| self.pending_url.borrow_mut().take());
        *self.browser.borrow_mut() = browser;
        if let Some(url) = pending_url {
            if let Some(frame) = self.browser().and_then(|b| b.main_frame()) {
                log::info!("gpui-cef (win): loading queued url={url:?}");
                let url = CefString::from(url.as_str());
                frame.load_url(Some(&url));
            }
        }
        self.geometry_dirty.set(true);
        self.visibility_dirty.set(true);
        // Safe to flush immediately here: `on_after_created` / `on_before_close`
        // run inside `pump::do_pump_tick()` outside any GPUI `Window`/`App` borrow.
        self.flush_native();
    }

    pub(crate) fn request_load_url(&self, url: &str) {
        self.set_url(url.to_string());
        if let Some(frame) = self.browser().and_then(|b| b.main_frame()) {
            *self.pending_url.borrow_mut() = None;
            log::info!(
                "gpui-cef (win): load_url child_hwnd=0x{:x} url={url:?}",
                self.child_hwnd.get()
            );
            let url = CefString::from(url);
            frame.load_url(Some(&url));
        } else {
            log::info!("gpui-cef (win): queuing load_url until on_after_created url={url:?}");
            *self.pending_url.borrow_mut() = Some(url.to_string());
            pump::schedule(0);
        }
    }

    /// Hides the page's HWND and parents it to nothing, so a close of it
    /// cannot reach the gpui window (see `do_close`).
    pub(crate) fn detach_for_close(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
        }
        let child = HWND(child as *mut c_void);
        // SAFETY: `child` is this browser's own HWND, on this UI thread.
        unsafe {
            let _ = ShowWindow(child, SW_HIDE);
            let _ = SetParent(child, None);
        }
        self.parent_hwnd.set(0);
    }

    pub(crate) fn force_close(&self) {
        if let Some(host) = self.host() {
            host.close_browser(1);
        }
    }

    /// Records the latest laid-out physical rect from GPUI's `prepaint` and
    /// schedules the Windows CEF pump to apply `SetWindowPos` outside GPUI's
    /// `Window`/`App` `RefCell` borrow.
    pub(crate) fn set_bounds(&self, rect: PhysicalRect) {
        if self.bounds.get() == Some(rect) {
            return;
        }
        self.bounds.set(Some(rect));
        self.geometry_dirty.set(true);
        pump::schedule(0);
    }

    /// Sets the rounded-corner radius (DIPs) of the page's child `HWND`.
    pub(crate) fn set_corner_radius(&self, radius: f32) {
        let radius = radius.max(0.);
        if self.corner_radius.replace(radius) == radius {
            return;
        }
        self.geometry_dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn corner_radius(&self) -> f32 {
        self.corner_radius.get()
    }

    /// Records the window's DPI scale; a change re-rounds the clip.
    pub(crate) fn set_scale(&self, scale: f32) {
        if self.scale.replace(scale) == scale {
            return;
        }
        self.geometry_dirty.set(true);
        pump::schedule(0);
    }

    /// Clips the child `HWND` to a rounded rectangle of its current size, or
    /// removes the clip when there is no rounding. The system owns the region
    /// once `SetWindowRgn` accepts it.
    fn apply_clip(&self, child: isize, width: i32, height: i32) {
        let radius = (self.corner_radius.get() * self.scale.get()).round() as i32;
        let radius = radius.min(width / 2).min(height / 2).max(0);
        let key = (width, height, radius);
        if self.clip_applied.get() == Some(key) {
            return;
        }
        self.clip_applied.set(Some(key));
        let hwnd = HWND(child as *mut c_void);
        // SAFETY: `hwnd` is the live CEF child HWND on this UI thread; on
        // success the OS takes ownership of the region, otherwise we free it.
        unsafe {
            if radius == 0 {
                let _ = SetWindowRgn(hwnd, None, true);
                return;
            }
            // The ellipse width/height are diameters; the region's right and
            // bottom edges are exclusive, hence the +1.
            let region = CreateRoundRectRgn(0, 0, width + 1, height + 1, radius * 2, radius * 2);
            if region.is_invalid() {
                return;
            }
            if SetWindowRgn(hwnd, Some(region), true) == 0 {
                let _ = DeleteObject(HGDIOBJ::from(region));
            }
        }
    }

    /// Records visibility changes and defers Win32 `ShowWindow`/`SetWindowPos`
    /// to the Windows CEF pump outside GPUI's `RefCell` borrow.
    pub(crate) fn set_hidden(&self, hidden: bool) {
        if self.hidden.replace(hidden) == hidden {
            return;
        }
        self.visibility_dirty.set(true);
        pump::schedule(0);
    }

    /// Records a parent `HWND` change and defers Win32 `SetParent` to the pump.
    pub(crate) fn reparent(&self, new_parent_hwnd: isize) {
        if new_parent_hwnd == 0 || self.parent_hwnd.get() == new_parent_hwnd {
            return;
        }
        self.parent_hwnd.set(new_parent_hwnd);
        self.reparent_dirty.set(true);
        self.geometry_dirty.set(true);
        pump::schedule(0);
    }

    /// Applies any queued Win32 parent/geometry/visibility updates. Must only
    /// be called from the pump outside GPUI's `Window`/`App` borrows so Win32
    /// synchronous messages cannot re-enter GPUI's `WndProc` mid-borrow.
    pub(crate) fn flush_native(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
        }
        if let Some(focused) = self.browser_focus.take() {
            if let Some(host) = self.host() {
                host.set_focus(focused as i32);
            }
        }
        if self.release_native_focus.replace(false) {
            let parent = self.parent_hwnd.get();
            // SAFETY: plain focus queries and a focus move on this UI thread.
            unsafe {
                let focus = GetFocus();
                let child = HWND(child as *mut c_void);
                if parent != 0
                    && !focus.0.is_null()
                    && (focus == child || IsChild(child, focus).as_bool())
                {
                    let _ = SetFocus(Some(HWND(parent as *mut c_void)));
                }
            }
        }
        if self.reparent_dirty.replace(false) {
            let new_parent_hwnd = self.parent_hwnd.get();
            if new_parent_hwnd != 0 {
                ensure_parent_clip_children(new_parent_hwnd);
                // SAFETY: both handles belong to this process's UI thread.
                unsafe {
                    let _ = SetParent(
                        HWND(child as *mut c_void),
                        Some(HWND(new_parent_hwnd as *mut c_void)),
                    );
                }
                log::info!(
                    "gpui-cef (win): reparented child_hwnd=0x{:x} to parent_hwnd=0x{:x}",
                    child,
                    new_parent_hwnd
                );
            }
        }
        if self.geometry_dirty.replace(false) {
            self.apply_geometry();
        }
        if self.visibility_dirty.replace(false) {
            self.apply_visibility();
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
        let hidden = self.hidden.get();
        let (insert_after, flags) = if hidden {
            (None, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER)
        } else {
            (Some(HWND_TOP), SWP_NOACTIVATE | SWP_NOOWNERZORDER)
        };
        // SAFETY: `child` is the live CEF child HWND on this UI thread.
        unsafe {
            let _ = SetWindowPos(
                HWND(child as *mut c_void),
                insert_after,
                rect.x,
                rect.y,
                rect.width.max(1),
                rect.height.max(1),
                flags,
            );
        }
        self.apply_clip(child, rect.width.max(1), rect.height.max(1));
        log::info!(
            "gpui-cef (win): set_geometry child_hwnd=0x{:x} rect=({}, {}, {}x{}) hidden={}",
            child,
            rect.x,
            rect.y,
            rect.width.max(1),
            rect.height.max(1),
            hidden
        );
    }

    fn apply_visibility(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
        }
        let hidden = self.hidden.get();
        let cmd = if hidden { SW_HIDE } else { SW_SHOWNOACTIVATE };
        // SAFETY: `child` is the live CEF child HWND on this UI thread.
        unsafe {
            let _ = ShowWindow(HWND(child as *mut c_void), cmd);
            if !hidden {
                let _ = SetWindowPos(
                    HWND(child as *mut c_void),
                    Some(HWND_TOP),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_SHOWWINDOW,
                );
            }
        }
        log::info!(
            "gpui-cef (win): set_visibility child_hwnd=0x{:x} hidden={hidden}",
            child
        );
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
        log::info!(
            "gpui-cef (win): on_load_start child_hwnd=0x{:x} url={url:?}",
            self.child_hwnd.get()
        );
        *self.load_started_url.borrow_mut() = Some(url.clone());
        if !url.is_empty() {
            self.set_url(url);
        }
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_main_frame_loaded(&self, url: String, status_code: i32) {
        log::info!(
            "gpui-cef (win): on_load_end child_hwnd=0x{:x} status={status_code} url={url:?}",
            self.child_hwnd.get()
        );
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
        log::info!(
            "gpui-cef (win): on_document_available_in_main_frame child_hwnd=0x{:x} url={:?}",
            self.child_hwnd.get(),
            self.url()
        );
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
        log::info!(
            "gpui-cef (win): on_address_change child_hwnd=0x{:x} url={url:?}",
            self.child_hwnd.get()
        );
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
            pump::schedule(0);
        }
    }

    pub(crate) fn title(&self) -> String {
        self.title.borrow().clone()
    }

    pub(crate) fn set_title(&self, title: String) {
        let mut slot = self.title.borrow_mut();
        if *slot != title {
            log::info!(
                "gpui-cef (win): on_title_change child_hwnd=0x{:x} title={title:?}",
                self.child_hwnd.get()
            );
            *slot = title;
            self.dirty.set(true);
            pump::schedule(0);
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
        log::info!(
            "gpui-cef (win): on_loading_state_change child_hwnd=0x{:x} is_loading={is_loading} can_go_back={can_go_back} can_go_forward={can_go_forward}",
            self.child_hwnd.get()
        );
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
            // For a browser parented with `SetAsChild`, CEF's default close
            // posts WM_CLOSE to the *top-level parent*, which is the whole
            // gpui window: closing a tab closed the app. Take the page's
            // HWND out from under the window first, so that the default
            // close only reaches (and destroys) the page itself.
            self.shared.detach_for_close();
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

/// Keys that reach the page's own HWND (it has Win32 focus after a click in
/// it) never pass through gpui's key bindings, so the browser's shortcuts are
/// picked out here, before the page sees them, and handed to gpui.
wrap_keyboard_handler! {
    pub(crate) struct GpuiCefWinKeyboardHandler {
        shared: Rc<Shared>,
    }

    impl KeyboardHandler {
        fn on_pre_key_event(
            &self,
            browser: Option<&mut Browser>,
            event: Option<&KeyEvent>,
            _os_event: *mut u8,
            _is_keyboard_shortcut: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let Some(event) = event else { return 0 };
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
                None => 0,
            }
        }
    }
}

wrap_focus_handler! {
    pub(crate) struct GpuiCefWinFocusHandler {
        shared: Rc<Shared>,
    }

    impl FocusHandler {
        fn on_got_focus(&self, _browser: Option<&mut Browser>) {
            self.shared.set_page_got_focus();
        }
    }
}

#[derive(Clone)]
struct ClientHandlers {
    keyboard: KeyboardHandler,
    focus: FocusHandler,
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
        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(self.handlers.keyboard.clone())
        }

        fn focus_handler(&self) -> Option<FocusHandler> {
            Some(self.handlers.focus.clone())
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
    }
}

impl GpuiCefWinClient {
    pub(crate) fn build(shared: Rc<Shared>) -> Client {
        Self::new(ClientHandlers {
            keyboard: GpuiCefWinKeyboardHandler::new(shared.clone()),
            focus: GpuiCefWinFocusHandler::new(shared.clone()),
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
