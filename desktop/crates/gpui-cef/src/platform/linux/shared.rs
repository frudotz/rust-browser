//! Shared UI-thread state between a Linux OSR [`super::Webview`] and its CEF
//! callbacks.
//!
//! CEF runs with `external_message_pump = 1` and `multi_threaded_message_loop = 0`,
//! so `RenderHandler` and UI-thread callbacks execute on the same main thread as
//! GPUI while [`super::pump`] holds no GPUI `App` or `Window` borrows.

use std::{
    cell::{Cell, RefCell},
    ops::Range,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use cef::{
    Browser, BrowserHost, CefString, ImplBrowser, ImplBrowserHost, ImplFrame, PaintElementType,
};
use gpui::{px, size, AnyWindowHandle, Bounds, CursorStyle, Keystroke, Pixels, RenderImage, Size};

use super::pump;

thread_local! {
    /// Shortcuts reserved across every page (see `Runtime::reserve_shortcuts`).
    static EVERY_PAGE_SHORTCUTS: RefCell<Vec<Keystroke>> = const { RefCell::new(Vec::new()) };
    /// Shortcuts reserved only until the user types into an editable page field
    /// (see `Runtime::reserve_until_typing`).
    static UNTIL_TYPING_SHORTCUTS: RefCell<Vec<Keystroke>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn set_every_page_shortcuts(shortcuts: Vec<Keystroke>) {
    EVERY_PAGE_SHORTCUTS.with(|slot| *slot.borrow_mut() = shortcuts);
}

pub(crate) fn set_until_typing_shortcuts(shortcuts: Vec<Keystroke>) {
    UNTIL_TYPING_SHORTCUTS.with(|slot| *slot.borrow_mut() = shortcuts);
}

pub(crate) fn has_until_typing_shortcuts() -> bool {
    UNTIL_TYPING_SHORTCUTS.with(|slot| !slot.borrow().is_empty())
}

pub(crate) fn typed_into_a_page() {
    UNTIL_TYPING_SHORTCUTS.with(|slot| slot.borrow_mut().clear());
}

fn matches_shortcut(list: &[Keystroke], candidate: &Keystroke) -> bool {
    list.iter()
        .any(|reserved| reserved.modifiers == candidate.modifiers && reserved.key == candidate.key)
}

/// Tracks the latest CPU BGRA [`RenderImage`] for a CEF paint layer (`VIEW` or
/// `POPUP`) along with superseded textures that GPUI must drop from its atlas.
#[derive(Default)]
struct FrameSlot {
    frame: RefCell<Option<Arc<RenderImage>>>,
    stale: RefCell<Vec<Arc<RenderImage>>>,
}

impl FrameSlot {
    fn put(&self, frame: Arc<RenderImage>) {
        if let Some(old) = self.frame.replace(Some(frame)) {
            self.stale.borrow_mut().push(old);
        }
    }

    fn clear(&self) {
        if let Some(old) = self.frame.replace(None) {
            self.stale.borrow_mut().push(old);
        }
    }

    fn take_stale(&self) -> Vec<Arc<RenderImage>> {
        std::mem::take(&mut *self.stale.borrow_mut())
    }
}

/// Shared state for a single Linux OSR [`super::Webview`].
pub(crate) struct Shared {
    browser: RefCell<Option<Browser>>,
    window: Cell<Option<AnyWindowHandle>>,
    bounds: Cell<Bounds<Pixels>>,
    view_size: Cell<Size<Pixels>>,
    reported_size: Cell<Size<Pixels>>,
    scale_factor: Cell<f32>,
    corner_radius: Cell<f32>,
    view: FrameSlot,
    popup: FrameSlot,
    popup_visible: Cell<bool>,
    popup_rect: Cell<Bounds<Pixels>>,
    paint_count: Cell<u64>,
    last_paint_size: Cell<Option<(u32, u32)>>,
    backdrop: Cell<u32>,
    resized: Cell<bool>,
    resize_in_flight: Cell<Option<((usize, usize), Instant)>>,
    capture_refresh_wanted: Cell<bool>,
    last_capture_refresh: Cell<Option<Instant>>,
    hidden: Cell<bool>,
    hidden_dirty: Cell<bool>,
    wants_focus: Cell<bool>,
    focus_dirty: Cell<bool>,
    page_got_focus: Cell<bool>,
    closing: Cell<bool>,
    cursor: Cell<CursorStyle>,
    composition: RefCell<String>,
    composition_bounds: RefCell<Vec<Bounds<Pixels>>>,
    url: RefCell<String>,
    pending_url: RefCell<Option<String>>,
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
    favicon: RefCell<Option<Arc<RenderImage>>>,
    favicon_request: Cell<u64>,
    find_result: Cell<crate::FindResult>,
    message_source: Option<String>,
    reserved_shortcuts: RefCell<Vec<Keystroke>>,
    pending_shortcuts: RefCell<Vec<Keystroke>>,
    activity: RefCell<crate::page_activity::ActivityTracker>,
    messages: RefCell<Vec<String>>,
    events: RefCell<Vec<crate::WebviewEvent>>,
    dirty: Cell<bool>,
}

impl Shared {
    pub(crate) fn new(
        window: AnyWindowHandle,
        initial_url: String,
        initial_size: Size<Pixels>,
        scale_factor: f32,
        hidden: bool,
        corner_radius: f32,
        message_source: Option<String>,
        reserved_shortcuts: Vec<Keystroke>,
    ) -> Rc<Self> {
        let clamped_size = size(
            px(f32::from(initial_size.width).max(1.)),
            px(f32::from(initial_size.height).max(1.)),
        );
        let scale = if scale_factor.is_finite() && scale_factor > 0. {
            scale_factor
        } else {
            1.
        };
        Rc::new(Self {
            browser: RefCell::new(None),
            window: Cell::new(Some(window)),
            bounds: Cell::new(Bounds {
                origin: gpui::point(px(0.), px(0.)),
                size: clamped_size,
            }),
            view_size: Cell::new(clamped_size),
            reported_size: Cell::new(clamped_size),
            scale_factor: Cell::new(scale),
            corner_radius: Cell::new(if corner_radius.is_finite() {
                corner_radius.max(0.)
            } else {
                0.
            }),
            view: FrameSlot::default(),
            popup: FrameSlot::default(),
            popup_visible: Cell::new(false),
            popup_rect: Cell::new(Bounds::default()),
            paint_count: Cell::new(0),
            last_paint_size: Cell::new(None),
            backdrop: Cell::new(0xffffff),
            resized: Cell::new(false),
            resize_in_flight: Cell::new(None),
            capture_refresh_wanted: Cell::new(false),
            last_capture_refresh: Cell::new(None),
            hidden: Cell::new(hidden),
            hidden_dirty: Cell::new(hidden),
            wants_focus: Cell::new(false),
            focus_dirty: Cell::new(false),
            page_got_focus: Cell::new(false),
            closing: Cell::new(false),
            cursor: Cell::new(CursorStyle::Arrow),
            composition: RefCell::new(String::new()),
            composition_bounds: RefCell::new(Vec::new()),
            url: RefCell::new(initial_url),
            pending_url: RefCell::new(None),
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
            favicon: RefCell::new(None),
            favicon_request: Cell::new(0),
            find_result: Cell::new(crate::FindResult::default()),
            message_source,
            reserved_shortcuts: RefCell::new(reserved_shortcuts),
            pending_shortcuts: RefCell::new(Vec::new()),
            activity: RefCell::new(crate::page_activity::ActivityTracker::new()),
            messages: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            dirty: Cell::new(false),
        })
    }

    pub(crate) fn window(&self) -> Option<AnyWindowHandle> {
        self.window.get()
    }

    pub(crate) fn set_window(&self, window: AnyWindowHandle) {
        self.window.set(Some(window));
    }

    pub(crate) fn browser(&self) -> Option<Browser> {
        self.browser.borrow().clone()
    }

    pub(crate) fn host(&self) -> Option<BrowserHost> {
        self.browser.borrow().as_ref().and_then(ImplBrowser::host)
    }

    pub(crate) fn set_browser(&self, browser: Option<Browser>) {
        let pending_url = browser
            .as_ref()
            .and_then(|_| self.pending_url.borrow_mut().take());
        *self.browser.borrow_mut() = browser;
        if let Some(url) = pending_url {
            if let Some(frame) = self.browser().and_then(|b| b.main_frame()) {
                let url = CefString::from(url.as_str());
                frame.load_url(Some(&url));
            }
        }
        if self.browser.borrow().is_some() {
            self.resized.set(true);
            self.hidden_dirty.set(true);
            if self.wants_focus.get() && !self.hidden.get() && !self.closing.get() {
                self.focus_dirty.set(true);
            }
            self.flush_host();
        }
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.get()
    }

    pub(crate) fn begin_close(&self) {
        self.closing.set(true);
        self.hidden.set(true);
        self.wants_focus.set(false);
        self.hidden_dirty.set(true);
        self.focus_dirty.set(true);
    }

    pub(crate) fn close_gracefully(&self) {
        if let Some(host) = self.host() {
            host.close_browser(0);
            pump::schedule(0);
        } else {
            self.push_event(crate::WebviewEvent::CloseRequested);
        }
    }

    pub(crate) fn force_close(&self) {
        self.begin_close();
        if let Some(host) = self.host() {
            host.was_hidden(1);
            host.set_focus(0);
            host.close_browser(1);
            pump::schedule(0);
        }
    }

    pub(crate) fn request_load_url(&self, url: &str) {
        self.set_url(url.to_string());
        if let Some(frame) = self.browser().and_then(|b| b.main_frame()) {
            *self.pending_url.borrow_mut() = None;
            let url = CefString::from(url);
            frame.load_url(Some(&url));
        } else {
            *self.pending_url.borrow_mut() = Some(url.to_string());
            pump::schedule(0);
        }
    }

    /// Updates laid-out DIP bounds and scale factor from GPUI's `prepaint`.
    /// Defers `BrowserHost::was_resized()` to [`super::pump`] so CEF is never
    /// invoked while GPUI's `Window`/`App` borrows are active.
    pub(crate) fn set_layout(&self, bounds: Bounds<Pixels>, scale_factor: f32) {
        self.bounds.set(bounds);
        let scale = if scale_factor.is_finite() && scale_factor > 0. {
            scale_factor
        } else {
            self.scale_factor.get()
        };
        let new_size = size(
            px(f32::from(bounds.size.width).max(1.)),
            px(f32::from(bounds.size.height).max(1.)),
        );
        let old_size = self.view_size.get();
        if (f32::from(old_size.width) - f32::from(new_size.width)).abs() >= 1.
            || (f32::from(old_size.height) - f32::from(new_size.height)).abs() >= 1.
            || (self.scale_factor.get() - scale).abs() >= f32::EPSILON
        {
            self.view_size.set(new_size);
            self.scale_factor.set(scale);
            self.resized.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn bounds(&self) -> Bounds<Pixels> {
        self.bounds.get()
    }

    pub(crate) fn view_size(&self) -> Size<Pixels> {
        self.view_size.get()
    }

    pub(crate) fn reported_size(&self) -> Size<Pixels> {
        self.reported_size.get()
    }

    pub(crate) fn scale_factor(&self) -> f32 {
        self.scale_factor.get()
    }

    pub(crate) fn corner_radius(&self) -> f32 {
        self.corner_radius.get()
    }

    pub(crate) fn set_corner_radius(&self, radius: f32) {
        let radius = if radius.is_finite() {
            radius.max(0.)
        } else {
            0.
        };
        if (self.corner_radius.get() - radius).abs() > f32::EPSILON {
            self.corner_radius.set(radius);
            self.dirty.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn set_hidden(&self, hidden: bool) {
        if self.hidden.replace(hidden) != hidden {
            self.hidden_dirty.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn set_focus_target(&self, focused: bool) {
        self.wants_focus.set(focused);
        self.focus_dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_page_got_focus(&self) {
        self.page_got_focus.set(true);
        pump::schedule(0);
    }

    pub(crate) fn take_page_got_focus(&self) -> bool {
        self.page_got_focus.replace(false)
    }

    /// Flushes deferred visibility, focus, resize, and capture-invalidation
    /// calls to `BrowserHost`. Must only run on [`super::pump`] outside GPUI
    /// borrows.
    pub(crate) fn flush_host(&self) {
        let Some(host) = self.host() else {
            return;
        };
        if self.hidden_dirty.replace(false) {
            let hidden = self.hidden.get() || self.closing.get();
            host.was_hidden(hidden as _);
            if !hidden {
                host.invalidate(PaintElementType::VIEW);
            }
        }
        if self.focus_dirty.replace(false) {
            let focus = !self.closing.get() && !self.hidden.get() && self.wants_focus.get();
            host.set_focus(focus as _);
        }
        if self.take_resize_to_send() {
            host.was_resized();
        }
        if self.take_capture_refresh() {
            host.invalidate(PaintElementType::VIEW);
        }
    }

    pub(crate) fn take_resize_to_send(&self) -> bool {
        if !self.resized.get() {
            return false;
        }
        if let Some((_, since)) = self.resize_in_flight.get() {
            if since.elapsed() < Duration::from_millis(500) {
                return false;
            }
        }
        self.resized.set(false);
        let reported = self.view_size.get();
        self.reported_size.set(reported);
        let scale = self.scale_factor.get();
        let device = |dips: Pixels| (f32::from(dips).round() * scale).ceil() as usize;
        self.resize_in_flight.set(Some((
            (device(reported.width), device(reported.height)),
            Instant::now(),
        )));
        true
    }

    pub(crate) fn resize_in_flight(&self) -> bool {
        self.resize_in_flight.get().is_some()
    }

    pub(crate) fn frame_arrived(&self, width: usize, height: usize) {
        self.paint_count
            .set(self.paint_count.get().saturating_add(1));
        self.last_paint_size
            .set(Some((width as u32, height as u32)));
        let Some(((want_width, want_height), _)) = self.resize_in_flight.get() else {
            return;
        };
        if want_width.abs_diff(width) <= 1 && want_height.abs_diff(height) <= 1 {
            self.resize_in_flight.set(None);
            if self.resized.get() {
                pump::schedule(0);
            }
        } else {
            self.capture_refresh_wanted.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn take_capture_refresh(&self) -> bool {
        let now = Instant::now();
        let stale = self.resize_in_flight.get().is_some()
            && self
                .last_capture_refresh
                .get()
                .is_none_or(|last| now.duration_since(last).as_millis() >= 50);
        if self.capture_refresh_wanted.replace(false) || stale {
            self.last_capture_refresh.set(Some(now));
            return true;
        }
        false
    }

    pub(crate) fn put_frame(&self, frame: Arc<RenderImage>) {
        if self.paint_count.get() <= 1 {
            let dims = frame.size(0);
            log::info!(
                "gpui-cef (linux): first OSR frame via CPU on_paint: {}x{}",
                dims.width.0,
                dims.height.0
            );
        }
        self.view.put(frame);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn put_popup_frame(&self, frame: Arc<RenderImage>) {
        self.popup.put(frame);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn set_popup_visible(&self, visible: bool) {
        self.popup_visible.set(visible);
        if !visible {
            self.popup.clear();
        }
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn set_popup_rect(&self, rect: Bounds<Pixels>) {
        self.popup_rect.set(rect);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn with_frame<R>(&self, f: impl FnOnce(Option<&Arc<RenderImage>>) -> R) -> R {
        f(self.view.frame.borrow().as_ref())
    }

    pub(crate) fn with_popup<R>(
        &self,
        f: impl FnOnce(Option<(&Arc<RenderImage>, Bounds<Pixels>)>) -> R,
    ) -> R {
        if !self.popup_visible.get() {
            return f(None);
        }
        let rect = self.popup_rect.get();
        f(self
            .popup
            .frame
            .borrow()
            .as_ref()
            .map(|frame| (frame, rect)))
    }

    pub(crate) fn take_stale_cpu_frames(&self) -> Vec<Arc<RenderImage>> {
        let mut stale = self.view.take_stale();
        stale.extend(self.popup.take_stale());
        stale
    }

    pub(crate) fn paint_count(&self) -> u64 {
        self.paint_count.get()
    }

    pub(crate) fn last_paint_size(&self) -> Option<(u32, u32)> {
        self.last_paint_size.get()
    }

    pub(crate) fn set_backdrop(&self, rgb: u32) {
        self.backdrop.set(rgb);
    }

    pub(crate) fn backdrop(&self) -> u32 {
        self.backdrop.get()
    }

    pub(crate) fn set_cursor(&self, cursor: CursorStyle) {
        if self.cursor.replace(cursor) != cursor {
            self.dirty.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn cursor(&self) -> CursorStyle {
        self.cursor.get()
    }

    pub(crate) fn set_composition(&self, text: &str) {
        let mut slot = self.composition.borrow_mut();
        slot.clear();
        slot.push_str(text);
    }

    pub(crate) fn composition(&self) -> String {
        self.composition.borrow().clone()
    }

    pub(crate) fn set_composition_bounds(&self, bounds: Vec<Bounds<Pixels>>) {
        *self.composition_bounds.borrow_mut() = bounds;
    }

    pub(crate) fn composition_bounds(&self, range: Range<usize>) -> Option<Bounds<Pixels>> {
        let bounds = self.composition_bounds.borrow();
        let slice = bounds.get(range).filter(|slice| !slice.is_empty());
        let slice = match slice {
            Some(slice) => slice,
            None if !bounds.is_empty() => &bounds[..],
            None => return None,
        };
        slice.iter().copied().reduce(|acc, rect| acc.union(&rect))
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
        if changed {
            self.dirty.set(true);
            pump::schedule(0);
        }
    }

    pub(crate) fn note_main_frame_load_start(&self, url: String) {
        self.activity.borrow_mut().reset();
        *self.load_started_url.borrow_mut() = Some(url.clone());
        if !url.is_empty() {
            self.set_url(url);
        }
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn note_main_frame_loaded(&self, url: String, _status_code: i32) {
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
        self.activity.borrow_mut().reset();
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

    pub(crate) fn next_favicon_request(&self) -> u64 {
        let ticket = self.favicon_request.get().wrapping_add(1);
        self.favicon_request.set(ticket);
        ticket
    }

    pub(crate) fn set_favicon(&self, ticket: u64, icon: Option<Arc<RenderImage>>) {
        if ticket != self.favicon_request.get() {
            return;
        }
        *self.favicon.borrow_mut() = icon;
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn favicon(&self) -> Option<Arc<RenderImage>> {
        self.favicon.borrow().clone()
    }

    pub(crate) fn find_result(&self) -> crate::FindResult {
        self.find_result.get()
    }

    pub(crate) fn set_find_result(&self, result: crate::FindResult) {
        self.find_result.set(result);
        self.dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn is_reserved_shortcut(&self, candidate: &Keystroke) -> bool {
        matches_shortcut(&self.reserved_shortcuts.borrow(), candidate)
            || EVERY_PAGE_SHORTCUTS.with(|slot| matches_shortcut(&slot.borrow(), candidate))
            || UNTIL_TYPING_SHORTCUTS.with(|slot| matches_shortcut(&slot.borrow(), candidate))
    }

    pub(crate) fn push_shortcut(&self, keystroke: Keystroke) {
        self.pending_shortcuts.borrow_mut().push(keystroke);
        pump::schedule(0);
    }

    pub(crate) fn take_shortcuts(&self) -> Vec<Keystroke> {
        std::mem::take(&mut *self.pending_shortcuts.borrow_mut())
    }

    pub(crate) fn page_activity(&self) -> crate::PageActivity {
        self.activity.borrow().state()
    }

    pub(crate) fn activity_shim(&self) -> String {
        self.activity.borrow().shim()
    }

    pub(crate) fn push_message(&self, line: &str, source: &str) -> bool {
        self.console_messages
            .set(self.console_messages.get().saturating_add(1));
        if let crate::page_activity::MarkerOutcome::Consumed { changed } =
            self.activity.borrow_mut().handle_console_line(line)
        {
            if changed {
                self.dirty.set(true);
                pump::schedule(0);
            }
            return true;
        }
        let page_url = self.url();
        let Some(payload) =
            crate::trusted_payload(line, source, &page_url, self.message_source.as_deref())
        else {
            if crate::message_payload(line).is_some() {
                log::warn!("gpui-cef (linux): ignored untrusted page message from {source:?}");
            }
            return false;
        };
        if payload == crate::FIRST_PAINT {
            return true;
        }
        self.messages.borrow_mut().push(payload.to_string());
        self.dirty.set(true);
        pump::schedule(0);
        true
    }

    pub(crate) fn push_event(&self, event: crate::WebviewEvent) {
        self.events.borrow_mut().push(event);
        self.dirty.set(true);
        pump::schedule(0);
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
