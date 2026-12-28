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
    time::Instant,
};

use cef::{rc::Rc as _, *};
use gpui::{AnyWindowHandle, Keystroke};
use windows::Win32::{
    Foundation::{HWND, LPARAM, RECT, WPARAM},
    Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, SetWindowRgn, HGDIOBJ},
    UI::{
        Input::KeyboardAndMouse::{GetActiveWindow, GetAsyncKeyState, GetFocus, SetFocus, VK_LBUTTON},
        WindowsAndMessaging::{
            ClipCursor, GetCursorPos, GetForegroundWindow, GetWindowLongPtrW, GetWindowRect, IsChild, IsWindow, PostMessageW, SetParent, SetWindowLongPtrW,
            SetWindowPos, ShowWindow, GWL_STYLE, HWND_TOP, SC_CLOSE, SWP_FRAMECHANGED,
            SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER,
            SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNOACTIVATE, WM_SYSCOMMAND, WS_CLIPCHILDREN,
        },
    },
};

use super::pump;

thread_local! {
    /// Shortcuts reserved across every page (see `Runtime::reserve_shortcuts`).
    static EVERY_PAGE_SHORTCUTS: RefCell<Vec<Keystroke>> = const { RefCell::new(Vec::new()) };
    /// Shortcuts reserved only until the user types into a page field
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

/// Returns true if `candidate` equals `ancestor` or is a Win32 child/descendant
/// of `ancestor`.
pub(crate) fn is_hwnd_or_descendant(ancestor: isize, candidate: isize) -> bool {
    if ancestor == 0 || candidate == 0 {
        return false;
    }
    if ancestor == candidate {
        return true;
    }
    // SAFETY: read-only Win32 window hierarchy check on UI thread handles.
    unsafe { IsChild(HWND(ancestor as *mut c_void), HWND(candidate as *mut c_void)).as_bool() }
}

/// Moves Win32 keyboard focus back from `child_hwnd` (or any descendant such
/// as `Chrome_RenderWidgetHostHWND`) to `parent_hwnd` when `parent_hwnd` is
/// still the thread's active window.
pub(crate) fn reclaim_focus_to_parent(child_hwnd: isize, parent_hwnd: isize) {
    if child_hwnd == 0 || parent_hwnd == 0 {
        return;
    }
    // SAFETY: UI thread Win32 focus inspection/transfer between handles owned
    // by this process. Never steal focus if another window in this thread
    // (such as the command bar popup) is active.
    unsafe {
        let focused = GetFocus();
        if !is_hwnd_or_descendant(child_hwnd, focused.0 as isize) {
            return;
        }
        let parent = HWND(parent_hwnd as *mut c_void);
        if !IsWindow(Some(parent)).as_bool() {
            return;
        }
        let active = GetActiveWindow();
        if active.0.is_null() || active == parent {
            let _ = SetFocus(Some(parent));
        }
    }
}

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

/// Computes the clamped physical corner radius in pixels for a child `HWND` of
/// `width` x `height` physical pixels at `scale_factor`.
pub(crate) fn rounded_corner_radius_px(
    width: i32,
    height: i32,
    corner_radius_dip: f32,
    scale_factor: f32,
) -> i32 {
    if width <= 0 || height <= 0 || !corner_radius_dip.is_finite() || corner_radius_dip <= 0. {
        return 0;
    }
    let scale = if scale_factor.is_finite() && scale_factor > 0. {
        scale_factor
    } else {
        1.
    };
    let max_radius = (width / 2).min(height / 2);
    ((corner_radius_dip * scale).round() as i32).clamp(0, max_radius)
}

/// Shared state between a [`super::Webview`] and its CEF callbacks on the UI thread.
pub(crate) struct Shared {
    browser: RefCell<Option<Browser>>,
    window: Cell<AnyWindowHandle>,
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
    closing: Cell<bool>,
    wants_focus: Cell<bool>,
    focus_dirty: Cell<bool>,
    page_got_focus: Cell<bool>,
    pointer_locked: Cell<bool>,
    pointer_lock_dirty: Cell<bool>,
    /// Per-tab secret authenticating pointer-lock console markers.
    lock_nonce: String,
    lock_policy: RefCell<crate::pointer_lock::LockPolicy>,
    activity: RefCell<crate::page_activity::ActivityTracker>,
    bounds: Cell<Option<PhysicalRect>>,
    corner_radius: Cell<f32>,
    scale_factor: Cell<f32>,
    applied_region: Cell<Option<(i32, i32, i32)>>,
    geometry_dirty: Cell<bool>,
    region_dirty: Cell<bool>,
    visibility_dirty: Cell<bool>,
    reparent_dirty: Cell<bool>,
    pending_url: RefCell<Option<String>>,
    pending_devtools: RefCell<Option<super::devtools::PendingDevTools>>,
    pending_save_as: RefCell<Option<super::context_menu::PendingSaveAs>>,
    message_source: Option<String>,
    reserved_shortcuts: RefCell<Vec<Keystroke>>,
    shortcuts: RefCell<Vec<Keystroke>>,
    messages: RefCell<Vec<String>>,
    events: RefCell<Vec<crate::WebviewEvent>>,
    dirty: Cell<bool>,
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
        window: AnyWindowHandle,
        initial_url: String,
        parent_hwnd: isize,
        hidden: bool,
        corner_radius: f32,
        scale_factor: f32,
        message_source: Option<String>,
        reserved_shortcuts: Vec<Keystroke>,
    ) -> Self {
        Self {
            browser: RefCell::new(None),
            window: Cell::new(window),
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
            closing: Cell::new(false),
            wants_focus: Cell::new(false),
            focus_dirty: Cell::new(false),
            page_got_focus: Cell::new(false),
            pointer_locked: Cell::new(false),
            pointer_lock_dirty: Cell::new(false),
            lock_nonce: crate::pointer_lock::generate_nonce(),
            lock_policy: RefCell::new(Default::default()),
            activity: RefCell::new(crate::page_activity::ActivityTracker::new()),
            bounds: Cell::new(None),
            corner_radius: Cell::new(corner_radius.max(0.)),
            scale_factor: Cell::new(if scale_factor.is_finite() && scale_factor > 0. {
                scale_factor
            } else {
                1.
            }),
            applied_region: Cell::new(None),
            geometry_dirty: Cell::new(false),
            region_dirty: Cell::new(true),
            visibility_dirty: Cell::new(true),
            reparent_dirty: Cell::new(false),
            pending_url: RefCell::new(None),
            pending_devtools: RefCell::new(None),
            pending_save_as: RefCell::new(None),
            message_source,
            reserved_shortcuts: RefCell::new(reserved_shortcuts),
            shortcuts: RefCell::new(Vec::new()),
            messages: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            dirty: Cell::new(false),
        }
    }

    pub(crate) fn window(&self) -> AnyWindowHandle {
        self.window.get()
    }

    pub(crate) fn set_window(&self, window: AnyWindowHandle) {
        self.window.set(window);
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.get()
    }

    pub(crate) fn begin_close(&self) {
        self.closing.set(true);
        self.hidden.set(true);
        self.wants_focus.set(false);
        self.focus_dirty.set(true);
        self.visibility_dirty.set(true);
        self.pointer_lock_dirty.set(true);
    }

    pub(crate) fn close_gracefully(&self) {
        if let Some(host) = self.host() {
            host.close_browser(0);
            pump::schedule(0);
        } else {
            self.push_event(crate::WebviewEvent::CloseRequested);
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
        self.applied_region.set(None);
        self.geometry_dirty.set(true);
        self.region_dirty.set(true);
        self.visibility_dirty.set(true);
        if self.wants_focus.get() && !self.hidden.get() && !self.closing.get() {
            self.focus_dirty.set(true);
        }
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

    pub(crate) fn force_close(&self) {
        self.begin_close();
        let child = self.child_hwnd.get();
        if child != 0 {
            reclaim_focus_to_parent(child, self.parent_hwnd.get());
            // SAFETY: `child` is a live CEF child HWND on this UI thread.
            unsafe {
                if IsWindow(Some(HWND(child as *mut c_void))).as_bool() {
                    let _ = ShowWindow(HWND(child as *mut c_void), SW_HIDE);
                }
            }
        }
        if let Some(host) = self.host() {
            super::devtools::close(&host);
            host.close_browser(1);
            pump::schedule(0);
        }
    }

    pub(crate) fn request_show_dev_tools(&self) {
        *self.pending_devtools.borrow_mut() = Some(super::devtools::PendingDevTools::Open);
        pump::schedule(0);
    }

    pub(crate) fn request_inspect_at(&self, x: i32, y: i32) {
        *self.pending_devtools.borrow_mut() =
            Some(super::devtools::PendingDevTools::InspectAt(x, y));
        pump::schedule(0);
    }

    pub(crate) fn close_dev_tools(&self) {
        *self.pending_devtools.borrow_mut() = None;
        if let Some(host) = self.host() {
            super::devtools::close(&host);
        }
    }

    pub(crate) fn has_dev_tools(&self) -> bool {
        self.host().is_some_and(|host| super::devtools::is_open(&host))
    }

    pub(crate) fn request_save_as_download(&self, pending: super::context_menu::PendingSaveAs) {
        *self.pending_save_as.borrow_mut() = Some(pending);
    }

    pub(crate) fn take_save_as_download(
        &self,
        original_url: &str,
        final_url: &str,
    ) -> Option<super::context_menu::PendingSaveAs> {
        let mut slot = self.pending_save_as.borrow_mut();
        let matches = slot.as_ref().is_some_and(|pending| {
            let wanted = match pending {
                super::context_menu::PendingSaveAs::PromptDialog(url)
                | super::context_menu::PendingSaveAs::ToPath { url, .. } => url.as_str(),
            };
            wanted == original_url || wanted == final_url
        });
        matches.then(|| slot.take()).flatten()
    }

    /// Records a GPUI focus change for this webview and schedules the pump to
    /// update CEF / Win32 focus outside GPUI's `Window`/`App` borrows.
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

    pub(crate) fn is_reserved_shortcut(&self, candidate: &Keystroke) -> bool {
        matches_shortcut(&self.reserved_shortcuts.borrow(), candidate)
            || EVERY_PAGE_SHORTCUTS.with(|slot| matches_shortcut(&slot.borrow(), candidate))
            || UNTIL_TYPING_SHORTCUTS.with(|slot| matches_shortcut(&slot.borrow(), candidate))
    }

    pub(crate) fn push_shortcut(&self, keystroke: Keystroke) {
        self.shortcuts.borrow_mut().push(keystroke);
        pump::schedule(0);
    }

    pub(crate) fn take_shortcuts(&self) -> Vec<Keystroke> {
        std::mem::take(&mut *self.shortcuts.borrow_mut())
    }

    /// Records the latest laid-out physical rect and DPI scale factor from
    /// GPUI's `prepaint`, scheduling the Windows CEF pump to apply
    /// `SetWindowPos` and `SetWindowRgn` outside GPUI's `Window`/`App` borrows.
    pub(crate) fn set_bounds(&self, rect: PhysicalRect, scale_factor: f32) {
        let scale = if scale_factor.is_finite() && scale_factor > 0. {
            scale_factor
        } else {
            self.scale_factor.get()
        };
        let bounds_changed = self.bounds.get() != Some(rect);
        let scale_changed = (self.scale_factor.get() - scale).abs() > f32::EPSILON;
        if !bounds_changed && !scale_changed {
            return;
        }
        if bounds_changed {
            self.bounds.set(Some(rect));
            self.geometry_dirty.set(true);
        }
        if scale_changed {
            self.scale_factor.set(scale);
        }
        self.region_dirty.set(true);
        pump::schedule(0);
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
        if (self.corner_radius.get() - radius).abs() <= f32::EPSILON {
            return;
        }
        self.corner_radius.set(radius);
        self.region_dirty.set(true);
        pump::schedule(0);
    }

    pub(crate) fn scale_factor(&self) -> f32 {
        self.scale_factor.get()
    }

    pub(crate) fn corner_radius_px(&self) -> i32 {
        let Some(rect) = self.bounds.get() else {
            return 0;
        };
        rounded_corner_radius_px(
            rect.width.max(1),
            rect.height.max(1),
            self.corner_radius.get(),
            self.scale_factor.get(),
        )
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
        self.region_dirty.set(true);
        pump::schedule(0);
    }

    /// Applies any queued Win32 parent/geometry/region/visibility updates. Must
    /// only be called from the pump outside GPUI's `Window`/`App` borrows so
    /// Win32 synchronous messages cannot re-enter GPUI's `WndProc` mid-borrow.
    pub(crate) fn flush_native(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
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
        if self.region_dirty.replace(false) {
            self.apply_region();
        }
        if self.visibility_dirty.replace(false) {
            self.apply_visibility();
        }
        if self.focus_dirty.replace(false) {
            self.apply_focus();
        }
        if self.pointer_lock_dirty.replace(false) {
            self.apply_pointer_lock();
        }
        if !self.closing.get() {
            if let Some(request) = self.pending_devtools.borrow_mut().take() {
                if let Some(host) = self.host() {
                    let inspect = match request {
                        super::devtools::PendingDevTools::Open => None,
                        super::devtools::PendingDevTools::InspectAt(x, y) => Some((x, y)),
                    };
                    super::devtools::open(&host, &self.url(), inspect);
                }
            }
        }
    }

    /// Whether this tab may hold a pointer lock right now: focused, visible,
    /// open, and its window is the foreground window.
    fn lock_eligible(&self) -> bool {
        let child = self.child_hwnd.get();
        let parent = self.parent_hwnd.get();
        // SAFETY: read-only UI-thread query.
        let foreground = unsafe { GetForegroundWindow() }.0 as isize;
        child != 0
            && self.wants_focus.get()
            && !self.hidden.get()
            && !self.closing.get()
            && parent != 0
            && foreground == parent
    }

    /// Records user activation delivered to this browser (key down).
    pub(crate) fn note_user_activation(&self) {
        self.lock_policy.borrow_mut().note_activation(Instant::now());
    }

    /// Host-side release, independent of page state.
    pub(crate) fn release_pointer_lock(&self) {
        self.pointer_locked.set(false);
        if self.lock_policy.borrow().is_locked() {
            self.lock_policy.borrow_mut().release();
            self.pointer_lock_dirty.set(true);
            pump::schedule(0);
        }
    }

    /// Whether the left button is down with the cursor over this view; mouse
    /// input goes straight to the CEF child window, so it is sampled here.
    fn mouse_activation_now(&self) -> bool {
        let child = self.child_hwnd.get();
        if child == 0 {
            return false;
        }
        // SAFETY: UI-thread Win32 queries on the live CEF child HWND.
        unsafe {
            if (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16) == 0 {
                return false;
            }
            let mut rect = RECT::default();
            let mut pt = Default::default();
            GetWindowRect(HWND(child as *mut c_void), &mut rect).is_ok()
                && GetCursorPos(&mut pt).is_ok()
                && pt.x >= rect.left
                && pt.x < rect.right
                && pt.y >= rect.top
                && pt.y < rect.bottom
        }
    }

    /// Confines the OS cursor to the view while the page holds an authenticated,
    /// user-activated pointer lock. The host drops it on focus loss, hide, tab
    /// switch, close, navigation or after the time cap, whatever the page says.
    fn apply_pointer_lock(&self) {
        let eligible = self.lock_eligible();
        let was_locked = self.lock_policy.borrow().is_locked();
        let expired = self
            .lock_policy
            .borrow_mut()
            .must_release(Instant::now(), eligible);
        let active = was_locked && !expired && self.pointer_locked.get();
        // SAFETY: UI-thread Win32 calls on the live CEF child HWND.
        unsafe {
            if active {
                let mut rect = RECT::default();
                if GetWindowRect(HWND(self.child_hwnd.get() as *mut c_void), &mut rect).is_ok() {
                    let _ = ClipCursor(Some(&rect as *const RECT));
                }
            } else {
                let _ = ClipCursor(None);
            }
        }
        if active {
            // Re-check the time cap even if nothing else wakes the pump.
            pump::schedule(1000);
        } else if was_locked {
            self.lock_policy.borrow_mut().release();
            self.pointer_locked.set(false);
            // Best effort: tell the page. Host release above does not depend on it.
            if let Some(frame) = self
                .browser
                .borrow()
                .as_ref()
                .and_then(|browser| browser.main_frame())
            {
                let code = CefString::from("try{document.exitPointerLock()}catch(e){}");
                frame.execute_java_script(Some(&code), None, 0);
            }
        }
    }

    /// Shim source carrying this tab's secret nonce.
    pub(crate) fn pointer_lock_shim(&self) -> String {
        crate::pointer_lock::shim_source(super::input::POINTER_LOCK_SHIM, &self.lock_nonce)
    }

    pub(crate) fn page_activity(&self) -> crate::PageActivity {
        self.activity.borrow().state()
    }

    pub(crate) fn activity_shim(&self) -> String {
        self.activity.borrow().shim()
    }

    fn apply_focus(&self) {
        let child = self.child_hwnd.get();
        if child == 0 {
            return;
        }
        let parent = self.parent_hwnd.get();
        if self.pointer_locked.get() && !self.wants_focus.get() {
            self.pointer_lock_dirty.set(true);
        }
        if self.closing.get() || self.hidden.get() || !self.wants_focus.get() {
            if let Some(host) = self.host() {
                host.set_focus(0);
            }
            reclaim_focus_to_parent(child, parent);
            return;
        }
        // Only focus the CEF child HWND when another window in this thread
        // (such as the floating command bar popup) is not currently active.
        // SAFETY: read-only UI-thread query of the active window handle.
        let active = unsafe { GetActiveWindow() };
        let other_window_active = !active.0.is_null() && active.0 as isize != parent;
        if !other_window_active {
            if let Some(host) = self.host() {
                host.set_focus(1);
            }
        }
    }

    fn apply_region(&self) {
        let child = self.child_hwnd.get();
        let Some(rect) = self.bounds.get() else {
            return;
        };
        if child == 0 {
            return;
        }
        let width = rect.width.max(1);
        let height = rect.height.max(1);
        let radius_px = rounded_corner_radius_px(
            width,
            height,
            self.corner_radius.get(),
            self.scale_factor.get(),
        );
        let target = (width, height, radius_px);
        if self.applied_region.get() == Some(target) {
            return;
        }
        let hwnd = HWND(child as *mut c_void);
        // SAFETY: `hwnd` is the live CEF child HWND on this UI thread.
        // `SetWindowRgn` takes ownership of `hrgn` when it returns non-zero;
        // delete `hrgn` only on failure to avoid a GDI handle leak.
        let ok = unsafe {
            if radius_px <= 0 {
                SetWindowRgn(hwnd, None, true) != 0
            } else {
                let diameter = radius_px.saturating_mul(2);
                // GDI `CreateRoundRectRgn` excludes right/bottom by 1px relative
                // to the window client size, so extend by +1 on width/height.
                let hrgn = CreateRoundRectRgn(
                    0,
                    0,
                    width.saturating_add(1),
                    height.saturating_add(1),
                    diameter,
                    diameter,
                );
                if hrgn.is_invalid() {
                    false
                } else if SetWindowRgn(hwnd, Some(hrgn), true) == 0 {
                    let _ = DeleteObject(HGDIOBJ::from(hrgn));
                    false
                } else {
                    true
                }
            }
        };
        if ok {
            self.applied_region.set(Some(target));
            log::debug!(
                "gpui-cef (win): set_region child_hwnd=0x{:x} size={}x{} radius_px={}",
                child,
                width,
                height,
                radius_px
            );
        } else {
            log::warn!(
                "gpui-cef (win): SetWindowRgn failed child_hwnd=0x{:x} size={}x{} radius_px={}",
                child,
                width,
                height,
                radius_px
            );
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
        if hidden {
            self.pointer_lock_dirty.set(true);
            reclaim_focus_to_parent(child, self.parent_hwnd.get());
        }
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
        if !hidden && self.wants_focus.get() && !self.closing.get() {
            self.focus_dirty.set(true);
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
        self.release_pointer_lock();
        self.activity.borrow_mut().reset();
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
        log::info!(
            "gpui-cef (win): on_address_change child_hwnd=0x{:x} url={url:?}",
            self.child_hwnd.get()
        );
        self.release_pointer_lock();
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
        match crate::pointer_lock::parse_marker(line, &self.lock_nonce) {
            Ok(true) => {
                if self.mouse_activation_now() {
                    self.note_user_activation();
                }
                let granted = self
                    .lock_policy
                    .borrow_mut()
                    .request_lock(Instant::now(), self.lock_eligible());
                if granted {
                    self.pointer_locked.set(true);
                } else {
                    log::warn!("gpui-cef (win): pointer-lock request denied (no recent user activation or tab not focused/visible)");
                }
                self.pointer_lock_dirty.set(true);
                pump::schedule(0);
                return true;
            }
            Ok(false) => {
                self.release_pointer_lock();
                return true;
            }
            Err(crate::pointer_lock::MarkerError::Rejected) => {
                log::warn!("gpui-cef (win): rejected malformed or unauthenticated pointer-lock marker");
                return true;
            }
            Err(crate::pointer_lock::MarkerError::NotMarker) => {}
        }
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
            return false;
        };
        if payload == crate::FIRST_PAINT {
            return true;
        }
        self.messages.borrow_mut().push(payload.to_string());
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

/// CEF's settings for a PDF of the page made as `options` say.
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

/// What to do with a page's request to open a new window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PopupAction {
    /// No user gesture: refuse, as Chrome does.
    Block,
    /// Not a browsable address (`mailto:` and the like): hand to the app.
    External,
    /// Open as a tab.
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

#[cfg(test)]
mod popup_tests {
    use super::*;

    #[test]
    fn popup_action_cases() {
        let fg = PopupAction::Tab(crate::Disposition::ForegroundTab);
        assert_eq!(popup_action("https://a.example/", false, false), PopupAction::Block);
        assert_eq!(popup_action("mailto:a@b.c", true, false), PopupAction::External);
        assert_eq!(popup_action("https://a.example/", true, false), fg);
        assert_eq!(
            popup_action("https://a.example/", true, true),
            PopupAction::Tab(crate::Disposition::BackgroundTab)
        );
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
            if self.shared.is_closing() {
                pump::dispose_browser(self.shared.clone());
            }
        }

        /// `target=_blank` links and `window.open` must not spawn CEF's own
        /// Win32-framed popup window. The popup is always cancelled and the
        /// address is handed to the application as a tab (the same route the
        /// macOS backend uses when it has no view to adopt a popup into).
        ///
        /// Limitation: because no popup browser is created, `window.opener`
        /// is not preserved, so OAuth flows that rely on `postMessage` back
        /// to the opener (scripted `window.open` with features) degrade to a
        /// plain tab. Only the already-registered life-span handler is used.
        fn on_before_popup(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut cef::Frame>,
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
            let url = target_url.map(|url| url.to_string()).unwrap_or_default();
            let background = target_disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB;
            match popup_action(&url, user_gesture != 0, background) {
                PopupAction::Block => {
                    self.shared.push_event(crate::WebviewEvent::PopupBlocked(url));
                }
                PopupAction::External => {
                    self.shared.push_event(crate::WebviewEvent::ExternalUrl {
                        url,
                        frame_url: frame
                            .as_deref()
                            .map(|f| super::context_menu::cef_text(&f.url()))
                            .unwrap_or_default(),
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

        /// The GPUI window owns the top-level HWND; closing a browser closes
        /// only its tab, never the parent window.
        ///
        /// Returning `0` on Windows causes CEF's `CloseHostWindow` to post
        /// `WM_CLOSE` to `GetAncestor(child_hwnd, GA_ROOT)` (the GPUI window),
        /// which would quit the whole app whenever the active tab is closed.
        /// Instead:
        /// - Before the app has dropped the webview (`!is_closing()`), emit
        ///   `WebviewEvent::CloseRequested` and return `1`.
        /// - Once the app is closing the tab (`is_closing()`), queue
        ///   `DestroyWindow(child_hwnd)` on the pump and return `1`; Win32
        ///   sends `WM_DESTROY` to CEF's child HWND alone and CEF fires
        ///   `on_before_close` without touching the GPUI parent window.
        fn do_close(&self, browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            if !self.shared.is_closing() {
                self.shared.push_event(crate::WebviewEvent::CloseRequested);
                return 1;
            }
            let child_hwnd = browser
                .and_then(|browser| browser.host())
                .map(|host| host.window_handle().0 as isize)
                .filter(|&hwnd| hwnd != 0)
                .unwrap_or_else(|| self.shared.child_hwnd());
            if child_hwnd != 0 {
                pump::destroy_hwnd(child_hwnd, self.shared.parent_hwnd());
                1
            } else {
                0
            }
        }

        fn on_before_close(&self, browser: Option<&mut Browser>) {
            if let Some(host) = browser.and_then(|browser| browser.host()) {
                super::devtools::close(&host);
            }
            let child = self.shared.child_hwnd();
            let parent = self.shared.parent_hwnd();
            reclaim_focus_to_parent(child, parent);
            self.shared.set_browser(None);
            pump::note_browser_closed();
        }
    }
}

const EVENTFLAG_SHIFT_DOWN: u32 = 1 << 1;
const EVENTFLAG_CONTROL_DOWN: u32 = 1 << 2;
const EVENTFLAG_ALT_DOWN: u32 = 1 << 3;
const EVENTFLAG_COMMAND_DOWN: u32 = 1 << 7;
const KEY_MODIFIER_MASK: u32 =
    EVENTFLAG_SHIFT_DOWN | EVENTFLAG_CONTROL_DOWN | EVENTFLAG_ALT_DOWN | EVENTFLAG_COMMAND_DOWN;
const VK_F4_CODE: i32 = 0x73;

wrap_keyboard_handler! {
    pub(crate) struct GpuiCefWinKeyboardHandler {
        shared: Rc<Shared>,
    }

    impl KeyboardHandler {
        fn on_pre_key_event(
            &self,
            browser: Option<&mut Browser>,
            event: Option<&KeyEvent>,
            _os_event: Option<&mut cef::sys::MSG>,
            _is_keyboard_shortcut: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let Some(event) = event else { return 0 };
            if event.type_ != KeyEventType::RAWKEYDOWN {
                return 0;
            }
            if super::input::is_plain_escape(event.modifiers, event.windows_key_code) {
                // Host-side release: works even if the page ignores Esc.
                self.shared.release_pointer_lock();
            } else {
                self.shared.note_user_activation();
            }
            // Alloy pages have no browser chrome to exit fullscreen on Esc.
            if super::input::is_plain_escape(event.modifiers, event.windows_key_code) {
                let host = browser.and_then(|browser| browser.host());
                if let Some(host) = host.filter(|host| host.is_fullscreen() != 0) {
                    host.exit_fullscreen(1);
                    return 1;
                }
            }
            // Forward Alt+F4 to the GPUI top-level window so it closes cleanly
            // even while the CEF child HWND has keyboard focus.
            if event.windows_key_code == VK_F4_CODE
                && (event.modifiers & KEY_MODIFIER_MASK) == EVENTFLAG_ALT_DOWN
            {
                let parent = self.shared.parent_hwnd();
                if parent != 0 {
                    // SAFETY: `parent` is the GPUI top-level HWND on this UI thread.
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(parent as *mut c_void)),
                            WM_SYSCOMMAND,
                            WPARAM(SC_CLOSE as usize),
                            LPARAM(0),
                        );
                    }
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
                        typed_into_a_page();
                    }
                    0
                }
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
            self.shared.note_page_got_focus();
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

        fn on_fullscreen_mode_change(
            &self,
            _browser: Option<&mut Browser>,
            fullscreen: ::std::os::raw::c_int,
        ) {
            self.shared
                .push_event(crate::WebviewEvent::Fullscreen(fullscreen != 0));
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
            if let Some(frame) = frame {
                let url = CefStringUtf16::from(&frame.url()).to_string();
                if frame.is_main() != 0 {
                    self.shared.note_main_frame_load_start(url.clone());
                }
                let code = CefString::from(self.shared.pointer_lock_shim().as_str());
                frame.execute_java_script(Some(&code), None, 0);
                if crate::page_activity::should_inject(&url) {
                    let activity = CefString::from(self.shared.activity_shim().as_str());
                    frame.execute_java_script(Some(&activity), None, 0);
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
    keyboard: KeyboardHandler,
    focus: FocusHandler,
    context_menu: ContextMenuHandler,
    download: DownloadHandler,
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

        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(self.handlers.keyboard.clone())
        }

        fn focus_handler(&self) -> Option<FocusHandler> {
            Some(self.handlers.focus.clone())
        }

        fn context_menu_handler(&self) -> Option<ContextMenuHandler> {
            Some(self.handlers.context_menu.clone())
        }

        fn download_handler(&self) -> Option<DownloadHandler> {
            Some(self.handlers.download.clone())
        }
    }
}

impl GpuiCefWinClient {
    pub(crate) fn build(shared: Rc<Shared>) -> Client {
        Self::new(ClientHandlers {
            life_span: GpuiCefWinLifeSpanHandler::new(shared.clone()),
            display: GpuiCefWinDisplayHandler::new(shared.clone()),
            load: GpuiCefWinLoadHandler::new(shared.clone()),
            request: GpuiCefWinRequestHandler::new(shared.clone()),
            keyboard: GpuiCefWinKeyboardHandler::new(shared.clone()),
            focus: GpuiCefWinFocusHandler::new(shared.clone()),
            context_menu: super::context_menu::GpuiCefWinContextMenuHandler::build(shared.clone()),
            download: super::context_menu::GpuiCefWinDownloadHandler::new(shared),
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
