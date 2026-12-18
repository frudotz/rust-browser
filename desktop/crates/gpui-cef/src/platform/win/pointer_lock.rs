//! Win32 + CEF Alloy in-process Pointer Lock emulation for Windows.
//!
//! Confines the OS cursor to the browser child `HWND` via `ClipCursor`, hides
//! the cursor via paired `ShowCursor(false)` / `SetCursor(None)`, intercepts
//! `WM_MOUSEMOVE` on the UI thread via a thread-local `WH_MOUSE` hook to
//! recenter the cursor and inject unbounded relative `(movementX, movementY)`
//! events through `CefBrowserHost::send_mouse_event`, and unconditionally
//! releases confinement/cursor hiding on `Esc`, focus/foreground loss, tab
//! hide, navigation, or shutdown.

use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    rc::{Rc, Weak},
    time::Instant,
};

use cef::{
    Browser, CefString, CefStringList, CefStringUtf16, Frame, ImplBrowser, ImplBrowserHost,
    ImplFrame, MouseButtonType, MouseInputEvent, MouseInputEventType, PointerType,
};
use windows::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::ClientToScreen,
    UI::{
        Input::KeyboardAndMouse::{
            GetActiveWindow, GetAsyncKeyState, GetFocus, GetKeyState, VK_CAPITAL, VK_CONTROL,
            VK_LBUTTON, VK_MBUTTON, VK_MENU, VK_NUMLOCK, VK_RBUTTON, VK_SHIFT, VK_XBUTTON1,
            VK_XBUTTON2,
        },
        WindowsAndMessaging::{
            CallNextHookEx, ClipCursor, GetClientRect, GetCursorPos, GetForegroundWindow,
            GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, LoadCursorW, SetCursor,
            SetCursorPos, SetWindowsHookExW, ShowCursor, UnhookWindowsHookEx, HC_ACTION, HHOOK,
            IDC_ARROW, MOUSEHOOKSTRUCT, WH_MOUSE, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
            WM_MBUTTONDBLCLK, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_NCLBUTTONDOWN,
            WM_NCMBUTTONDOWN, WM_NCRBUTTONDOWN, WM_NCXBUTTONDOWN, WM_RBUTTONDBLCLK, WM_RBUTTONDOWN,
            WM_RBUTTONUP, WM_XBUTTONDBLCLK, WM_XBUTTONDOWN, WM_XBUTTONUP,
        },
    },
};

use super::{
    handlers::{self, Shared},
    pump,
};
use crate::pointer_lock::{
    is_gesture_fresh, parse_control_message, should_inject_shim, ControlCommand, LockTracker,
    MoveAction, PendingRelativeMove, ScreenPoint, ScreenRect, LOCK_ERROR_JS, SHIM_JS, UNLOCK_JS,
};

const VK_ESCAPE_CODE: i32 = 0x1B;

const EVENTFLAG_CAPS_LOCK_ON: u32 = 1 << 0;
const EVENTFLAG_SHIFT_DOWN: u32 = 1 << 1;
const EVENTFLAG_CONTROL_DOWN: u32 = 1 << 2;
const EVENTFLAG_ALT_DOWN: u32 = 1 << 3;
const EVENTFLAG_LEFT_MOUSE_BUTTON: u32 = 1 << 4;
const EVENTFLAG_MIDDLE_MOUSE_BUTTON: u32 = 1 << 5;
const EVENTFLAG_RIGHT_MOUSE_BUTTON: u32 = 1 << 6;
const EVENTFLAG_NUM_LOCK_ON: u32 = 1 << 8;
const EVENTFLAG_BACK_MOUSE_BUTTON: u32 = 1 << 16;
const EVENTFLAG_FORWARD_MOUSE_BUTTON: u32 = 1 << 17;

struct ActiveLock {
    child_hwnd: isize,
    parent_hwnd: isize,
    shared: Weak<Shared>,
    tracker: LockTracker,
    outside_click_seen: bool,
}

thread_local! {
    static MOUSE_HOOK: Cell<Option<HHOOK>> = const { Cell::new(None) };
    static CURSOR_HIDDEN: Cell<bool> = const { Cell::new(false) };
    static LAST_USER_GESTURE: Cell<Option<Instant>> = const { Cell::new(None) };
    static ACTIVE_LOCK: RefCell<Option<ActiveLock>> = const { RefCell::new(None) };
}

/// Installs the UI-thread `WH_MOUSE` hook associated with `ui_thread_hwnd`.
/// Idempotent.
pub(crate) fn install_thread_hook(ui_thread_hwnd: HWND) {
    MOUSE_HOOK.with(|slot| {
        if slot.get().is_some() || ui_thread_hwnd.0.is_null() {
            return;
        }
        // SAFETY: `ui_thread_hwnd` was created on this UI thread; installing a
        // thread-scoped `WH_MOUSE` hook affects only this thread.
        unsafe {
            let tid = GetWindowThreadProcessId(ui_thread_hwnd, None);
            if tid == 0 {
                return;
            }
            match SetWindowsHookExW(WH_MOUSE, Some(mouse_hook_proc), None, tid) {
                Ok(hook) if !hook.is_invalid() => {
                    slot.set(Some(hook));
                }
                Ok(_) => log::warn!("gpui-cef (win): SetWindowsHookExW(WH_MOUSE) returned null"),
                Err(err) => {
                    log::warn!("gpui-cef (win): SetWindowsHookExW(WH_MOUSE) failed: {err}")
                }
            }
        }
    });
}

/// Releases any active pointer lock and unhooks the UI-thread mouse hook.
pub(crate) fn shutdown() {
    release_active(false);
    MOUSE_HOOK.with(|slot| {
        if let Some(hook) = slot.take() {
            // SAFETY: `hook` was installed on this UI thread in `install_thread_hook`.
            unsafe {
                let _ = UnhookWindowsHookEx(hook);
            }
        }
    });
}

/// Records a native keyboard gesture on the UI thread for pointer-lock user
/// activation gating.
pub(crate) fn note_user_key_gesture() {
    LAST_USER_GESTURE.with(|slot| slot.set(Some(Instant::now())));
}

/// Injects [`SHIM_JS`] into `frame` when its URL is a web document.
pub(crate) fn inject_shim_into_frame(frame: &Frame) {
    let url = CefStringUtf16::from(&frame.url()).to_string();
    if should_inject_shim(&url) {
        let script = CefString::from(SHIM_JS);
        frame.execute_java_script(Some(&script), None, 0);
    }
}

/// Injects [`SHIM_JS`] into `browser`'s main frame if it is a web document.
pub(crate) fn inject_shim_into_main_frame(browser: &Browser) {
    if let Some(frame) = browser.main_frame() {
        inject_shim_into_frame(&frame);
    }
}

/// Handles an internal `__gpui_cef_pl__:` console control line if `line` is
/// one, returning `true` when consumed so it is neither logged nor emitted as
/// `WebviewEvent::Message`.
pub(crate) fn handle_console_control(shared: &Rc<Shared>, line: &str) -> bool {
    let Some(cmd) = parse_control_message(line) else {
        return false;
    };
    match cmd {
        ControlCommand::Lock => {
            if !engage(shared) {
                notify_js_all_frames(shared.browser().as_ref(), LOCK_ERROR_JS);
            }
        }
        ControlCommand::Unlock => {
            release_for_shared(shared, false);
        }
    }
    true
}

/// Returns true if `shared` currently owns the active Win32 pointer lock.
pub(crate) fn is_locked_for(shared: &Shared) -> bool {
    let child = shared.child_hwnd();
    child != 0
        && ACTIVE_LOCK.with(|slot| {
            slot.try_borrow()
                .ok()
                .and_then(|guard| guard.as_ref().map(|lock| lock.child_hwnd == child))
                .unwrap_or(false)
        })
}

/// Releases pointer lock if owned by `shared`, returning `true` if a lock was
/// active and released. When `notify_js` is true, dispatches
/// `pointerlockchange` across `shared`'s frames.
pub(crate) fn release_for_shared(shared: &Shared, notify_js: bool) -> bool {
    let child = shared.child_hwnd();
    let matched = ACTIVE_LOCK.with(|slot| {
        let Ok(mut guard) = slot.try_borrow_mut() else {
            return false;
        };
        let matches = guard
            .as_ref()
            .is_some_and(|lock| child != 0 && lock.child_hwnd == child);
        if matches {
            *guard = None;
        }
        matches
    });
    if !matched {
        return false;
    }
    unclip_and_restore_cursor();
    if notify_js {
        notify_js_all_frames(shared.browser().as_ref(), UNLOCK_JS);
    }
    true
}

fn release_active(notify_js: bool) -> bool {
    let prev = ACTIVE_LOCK.with(|slot| {
        slot.try_borrow_mut()
            .ok()
            .and_then(|mut guard| guard.take())
    });
    let Some(prev) = prev else {
        return false;
    };
    unclip_and_restore_cursor();
    if notify_js {
        if let Some(shared) = prev.shared.upgrade() {
            notify_js_all_frames(shared.browser().as_ref(), UNLOCK_JS);
        }
    }
    true
}

fn engage(shared: &Rc<Shared>) -> bool {
    if shared.is_closing() || shared.is_hidden() {
        return false;
    }
    let child_hwnd = shared.child_hwnd();
    let parent_hwnd = shared.parent_hwnd();
    if child_hwnd == 0 || parent_hwnd == 0 {
        return false;
    }
    install_thread_hook(HWND(parent_hwnd as *mut c_void));

    let already_locked_here = is_locked_for(shared);
    let gesture_ok = already_locked_here
        || LAST_USER_GESTURE.with(|slot| is_gesture_fresh(slot.get(), Instant::now()));
    if !gesture_ok {
        log::warn!(
            "gpui-cef (win): rejecting pointer lock without recent user gesture child_hwnd=0x{:x}",
            child_hwnd
        );
        return false;
    }

    if !windows_are_lockable(child_hwnd, parent_hwnd) {
        return false;
    }
    let Some(view_rect) = child_screen_rect(child_hwnd) else {
        return false;
    };
    let cursor = current_cursor_point();
    let any_btn = any_mouse_button_down();
    let Some((tracker, clip_rect, initial_warp)) = LockTracker::enter(
        view_rect,
        shared.corner_radius_px(),
        shared.scale_factor(),
        cursor,
        any_btn,
    ) else {
        return false;
    };

    // Release any previous owner if different before taking over OS clip state.
    if !already_locked_here {
        release_active(true);
    }

    if !apply_clip_rect(clip_rect) {
        return false;
    }
    hide_cursor();
    if let Some(pt) = initial_warp {
        // SAFETY: UI-thread cursor positioning inside validated `clip_rect`.
        unsafe {
            let _ = SetCursorPos(pt.x, pt.y);
        }
    }

    shared.mark_focused_from_page();
    if let Some(host) = shared.host() {
        host.set_focus(1);
    }

    ACTIVE_LOCK.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = Some(ActiveLock {
                child_hwnd,
                parent_hwnd,
                shared: Rc::downgrade(shared),
                tracker,
                outside_click_seen: false,
            });
        }
    });
    log::info!(
        "gpui-cef (win): engaged pointer lock child_hwnd=0x{:x} clip=({},{}..{},{})",
        child_hwnd,
        clip_rect.left,
        clip_rect.top,
        clip_rect.right,
        clip_rect.bottom
    );
    true
}

/// Validates active lock liveness/focus/geometry and flushes any accumulated
/// relative mouse deltas into CEF outside `WH_MOUSE`.
pub(crate) fn poll_and_flush() {
    let snapshot = ACTIVE_LOCK.with(|slot| {
        let Ok(guard) = slot.try_borrow() else {
            return None;
        };
        let lock = guard.as_ref()?;
        Some((
            lock.child_hwnd,
            lock.parent_hwnd,
            lock.shared.clone(),
            lock.outside_click_seen,
        ))
    });
    let Some((child_hwnd, parent_hwnd, weak_shared, outside_click_seen)) = snapshot else {
        return;
    };

    let Some(shared) = weak_shared.upgrade() else {
        release_active(false);
        return;
    };

    // Release immediately on outside click, tab hide/close, GPUI focus loss,
    // window deactivation/minimization, Esc press, or child focus loss.
    let focused_hwnd =
        // SAFETY: read-only UI-thread focus query.
        unsafe { GetFocus().0 as isize };
    let child_has_focus = handlers::is_hwnd_or_descendant(child_hwnd, focused_hwnd);
    let focus_left_child = focused_hwnd != 0 && focused_hwnd != parent_hwnd && !child_has_focus;
    // When `child_hwnd` has keyboard focus, `KeyboardHandler::on_pre_key_event`
    // handles `Esc` so a single `Esc` releases pointer lock before exiting
    // fullscreen; only poll `VK_ESCAPE` here as a fallback when `parent_hwnd`
    // holds Win32 focus.
    let escape_fallback = !child_has_focus
        // SAFETY: read-only Win32 key state query.
        && unsafe { (GetAsyncKeyState(VK_ESCAPE_CODE) as u16 & 0x8000) != 0 };

    if outside_click_seen
        || shared.is_closing()
        || shared.is_hidden()
        || !shared.wants_focus()
        || shared.child_hwnd() != child_hwnd
        || !windows_are_lockable(child_hwnd, parent_hwnd)
        || focus_left_child
        || escape_fallback
    {
        release_active(true);
        return;
    }

    let Some(view_rect) = child_screen_rect(child_hwnd) else {
        release_active(true);
        return;
    };
    let radius_px = shared.corner_radius_px();
    let scale = shared.scale_factor();

    let mut geom_action = None;
    let mut pending_move: Option<PendingRelativeMove> = None;
    let mut invalid_geom = false;

    ACTIVE_LOCK.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            if let Some(lock) = guard.as_mut() {
                match lock.tracker.update_geometry(view_rect, radius_px, scale) {
                    Some(update) => {
                        geom_action = Some(update);
                        pending_move = lock.tracker.take_pending_delta();
                    }
                    None => invalid_geom = true,
                }
            }
        }
    });

    if invalid_geom {
        release_active(true);
        return;
    }

    hide_cursor();
    if let Some(update) = geom_action {
        if let Some(new_clip) = update.clip_rect {
            let _ = apply_clip_rect(new_clip);
        }
        if let Some(pt) = update.warp_to {
            // SAFETY: UI-thread cursor positioning inside `ClipCursor` bounds.
            let warped = unsafe { SetCursorPos(pt.x, pt.y).is_ok() };
            ACTIVE_LOCK.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut() {
                    if let Some(lock) = guard.as_mut() {
                        let observed = current_cursor_point().unwrap_or(pt);
                        lock.tracker.note_warp_result(observed, warped);
                    }
                }
            });
        }
    }

    if let Some(delta) = pending_move {
        send_relative_mouse_move(&shared, delta);
    }
}

fn send_relative_mouse_move(shared: &Shared, delta: PendingRelativeMove) {
    let Some(host) = shared.host() else {
        return;
    };
    let (modifiers, button, any_button) = current_cef_modifiers_and_button();
    let event = MouseInputEvent {
        type_: MouseInputEventType::MOVE,
        modifiers,
        timestamp: 0,
        x: delta.dip.x,
        y: delta.dip.y,
        screen_x: delta.dip.screen_x,
        screen_y: delta.dip.screen_y,
        button,
        click_count: 0,
        pointer_type: PointerType::MOUSE,
        pointer_id: i32::MAX,
        pressure: if any_button { 0.5 } else { 0.0 },
        tilt_x: 0.0,
        tilt_y: 0.0,
        tangential_pressure: 0.0,
        twist: 0,
        movement_x: delta.movement_x,
        movement_y: delta.movement_y,
        is_raw_movement_event: 1,
        device_id: -1,
        menu_source_type: 0,
        ..Default::default()
    };
    host.send_mouse_event(Some(&event));
}

fn notify_js_all_frames(browser: Option<&Browser>, script: &str) {
    let Some(browser) = browser else {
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

fn windows_are_lockable(child_hwnd: isize, parent_hwnd: isize) -> bool {
    let child = HWND(child_hwnd as *mut c_void);
    let parent = HWND(parent_hwnd as *mut c_void);
    // SAFETY: read-only Win32 window state queries on UI thread handles.
    unsafe {
        if !IsWindow(Some(child)).as_bool()
            || !IsWindow(Some(parent)).as_bool()
            || !IsWindowVisible(child).as_bool()
            || IsIconic(parent).as_bool()
        {
            return false;
        }
        let fg = GetForegroundWindow().0 as isize;
        if fg == 0 {
            GetActiveWindow().0 as isize == parent_hwnd
        } else {
            fg == parent_hwnd || handlers::is_hwnd_or_descendant(parent_hwnd, fg)
        }
    }
}

fn child_screen_rect(child_hwnd: isize) -> Option<ScreenRect> {
    let child = HWND(child_hwnd as *mut c_void);
    // SAFETY: read-only Win32 geometry queries on a live child HWND.
    unsafe {
        let mut client = RECT::default();
        GetClientRect(child, &mut client).ok()?;
        let width = client.right - client.left;
        let height = client.bottom - client.top;
        if width <= 0 || height <= 0 {
            return None;
        }
        let mut origin = POINT { x: 0, y: 0 };
        if !ClientToScreen(child, &mut origin).as_bool() {
            return None;
        }
        Some(ScreenRect {
            left: origin.x,
            top: origin.y,
            right: origin.x.saturating_add(width),
            bottom: origin.y.saturating_add(height),
        })
    }
}

fn current_cursor_point() -> Option<ScreenPoint> {
    let mut pt = POINT::default();
    // SAFETY: Win32 cursor query into stack POINT.
    unsafe { GetCursorPos(&mut pt).ok()? };
    Some(ScreenPoint { x: pt.x, y: pt.y })
}

fn apply_clip_rect(rect: ScreenRect) -> bool {
    let win_rect = RECT {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    };
    // SAFETY: `win_rect` is a valid non-empty screen rectangle for `ClipCursor`.
    unsafe { ClipCursor(Some(&win_rect)).is_ok() }
}

fn hide_cursor() {
    let already_hidden = CURSOR_HIDDEN.with(|slot| slot.replace(true));
    // SAFETY: strictly paired `ShowCursor(false)` / `ShowCursor(true)` on the
    // UI thread so the thread cursor display counter is always balanced.
    unsafe {
        if !already_hidden {
            let _ = ShowCursor(false);
        }
        let _ = SetCursor(None);
    }
}

fn unclip_and_restore_cursor() {
    let was_hidden = CURSOR_HIDDEN.with(|slot| slot.replace(false));
    // SAFETY: releases process `ClipCursor` confinement and balances the paired
    // `ShowCursor(false)` call on this UI thread.
    unsafe {
        let _ = ClipCursor(None);
        if was_hidden {
            let _ = ShowCursor(true);
            if let Ok(arrow) = LoadCursorW(None, IDC_ARROW) {
                let _ = SetCursor(Some(arrow));
            }
        }
    }
}

fn vk_down(vk: i32) -> bool {
    // SAFETY: read-only Win32 async key state query.
    unsafe { (GetAsyncKeyState(vk) as u16 & 0x8000) != 0 }
}

fn vk_toggled(vk: i32) -> bool {
    // SAFETY: read-only Win32 toggle key state query.
    unsafe { (GetKeyState(vk) & 1) != 0 }
}

fn any_mouse_button_down() -> bool {
    vk_down(i32::from(VK_LBUTTON.0))
        || vk_down(i32::from(VK_RBUTTON.0))
        || vk_down(i32::from(VK_MBUTTON.0))
        || vk_down(i32::from(VK_XBUTTON1.0))
        || vk_down(i32::from(VK_XBUTTON2.0))
}

fn any_other_mouse_button_down(releasing_msg: u32) -> bool {
    let l = releasing_msg != WM_LBUTTONUP && vk_down(i32::from(VK_LBUTTON.0));
    let r = releasing_msg != WM_RBUTTONUP && vk_down(i32::from(VK_RBUTTON.0));
    let m = releasing_msg != WM_MBUTTONUP && vk_down(i32::from(VK_MBUTTON.0));
    let x = releasing_msg != WM_XBUTTONUP
        && (vk_down(i32::from(VK_XBUTTON1.0)) || vk_down(i32::from(VK_XBUTTON2.0)));
    l || r || m || x
}

fn current_cef_modifiers_and_button() -> (u32, MouseButtonType, bool) {
    let mut flags = 0u32;
    if vk_down(i32::from(VK_SHIFT.0)) {
        flags |= EVENTFLAG_SHIFT_DOWN;
    }
    if vk_down(i32::from(VK_CONTROL.0)) {
        flags |= EVENTFLAG_CONTROL_DOWN;
    }
    if vk_down(i32::from(VK_MENU.0)) {
        flags |= EVENTFLAG_ALT_DOWN;
    }
    if vk_toggled(i32::from(VK_CAPITAL.0)) {
        flags |= EVENTFLAG_CAPS_LOCK_ON;
    }
    if vk_toggled(i32::from(VK_NUMLOCK.0)) {
        flags |= EVENTFLAG_NUM_LOCK_ON;
    }

    let mut primary_button = MouseButtonType::NONE;
    let mut any_button = false;
    if vk_down(i32::from(VK_LBUTTON.0)) {
        flags |= EVENTFLAG_LEFT_MOUSE_BUTTON;
        primary_button = MouseButtonType::LEFT;
        any_button = true;
    }
    if vk_down(i32::from(VK_RBUTTON.0)) {
        flags |= EVENTFLAG_RIGHT_MOUSE_BUTTON;
        if primary_button == MouseButtonType::NONE {
            primary_button = MouseButtonType::RIGHT;
        }
        any_button = true;
    }
    if vk_down(i32::from(VK_MBUTTON.0)) {
        flags |= EVENTFLAG_MIDDLE_MOUSE_BUTTON;
        if primary_button == MouseButtonType::NONE {
            primary_button = MouseButtonType::MIDDLE;
        }
        any_button = true;
    }
    if vk_down(i32::from(VK_XBUTTON1.0)) {
        flags |= EVENTFLAG_BACK_MOUSE_BUTTON;
        if primary_button == MouseButtonType::NONE {
            primary_button = MouseButtonType::BACK;
        }
        any_button = true;
    }
    if vk_down(i32::from(VK_XBUTTON2.0)) {
        flags |= EVENTFLAG_FORWARD_MOUSE_BUTTON;
        if primary_button == MouseButtonType::NONE {
            primary_button = MouseButtonType::FORWARD;
        }
        any_button = true;
    }

    (flags, primary_button, any_button)
}

unsafe extern "system" fn mouse_hook_proc(ncode: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hook = MOUSE_HOOK.with(|slot| slot.get());
    if ncode < 0 || ncode != HC_ACTION as i32 || lparam.0 == 0 {
        return unsafe { CallNextHookEx(hook, ncode, wparam, lparam) };
    }

    let msg = wparam.0 as u32;
    let info = unsafe { &*(lparam.0 as *const MOUSEHOOKSTRUCT) };

    if matches!(
        msg,
        WM_LBUTTONDOWN
            | WM_RBUTTONDOWN
            | WM_MBUTTONDOWN
            | WM_XBUTTONDOWN
            | WM_LBUTTONDBLCLK
            | WM_RBUTTONDBLCLK
            | WM_MBUTTONDBLCLK
            | WM_XBUTTONDBLCLK
    ) {
        LAST_USER_GESTURE.with(|slot| slot.set(Some(Instant::now())));
    }

    let pt = ScreenPoint {
        x: info.pt.x,
        y: info.pt.y,
    };
    let target_hwnd = info.hwnd.0 as isize;

    enum HookDecision {
        PassThrough,
        SwallowMove(MoveAction),
        ButtonHandled {
            has_delta: bool,
            warp_to: Option<ScreenPoint>,
        },
        OutsideClick,
    }

    let decision = ACTIVE_LOCK.with(|slot| {
        let Ok(mut guard) = slot.try_borrow_mut() else {
            return HookDecision::PassThrough;
        };
        let Some(lock) = guard.as_mut() else {
            return HookDecision::PassThrough;
        };

        let in_locked_child = handlers::is_hwnd_or_descendant(lock.child_hwnd, target_hwnd);
        if !in_locked_child {
            if matches!(
                msg,
                WM_LBUTTONDOWN
                    | WM_RBUTTONDOWN
                    | WM_MBUTTONDOWN
                    | WM_XBUTTONDOWN
                    | WM_NCLBUTTONDOWN
                    | WM_NCRBUTTONDOWN
                    | WM_NCMBUTTONDOWN
                    | WM_NCXBUTTONDOWN
            ) {
                lock.outside_click_seen = true;
                return HookDecision::OutsideClick;
            }
            return HookDecision::PassThrough;
        }

        match msg {
            WM_MOUSEMOVE => HookDecision::SwallowMove(lock.tracker.on_mouse_move(pt)),
            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN
            | WM_LBUTTONDBLCLK | WM_RBUTTONDBLCLK | WM_MBUTTONDBLCLK | WM_XBUTTONDBLCLK => {
                let has_delta = lock.tracker.on_mouse_button_down(pt);
                HookDecision::ButtonHandled {
                    has_delta,
                    warp_to: None,
                }
            }
            WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP | WM_XBUTTONUP => {
                let any_other = any_other_mouse_button_down(msg);
                let (has_delta, warp_to) = lock.tracker.on_mouse_button_up(pt, any_other);
                HookDecision::ButtonHandled { has_delta, warp_to }
            }
            _ => HookDecision::PassThrough,
        }
    });

    match decision {
        HookDecision::PassThrough => unsafe { CallNextHookEx(hook, ncode, wparam, lparam) },
        HookDecision::OutsideClick => {
            pump::schedule(0);
            unsafe { CallNextHookEx(hook, ncode, wparam, lparam) }
        }
        HookDecision::SwallowMove(MoveAction::SwallowWarpEcho) => {
            unsafe {
                let _ = SetCursor(None);
            }
            LRESULT(1)
        }
        HookDecision::SwallowMove(MoveAction::Accumulated { warp_to }) => {
            let warped = unsafe {
                let _ = SetCursor(None);
                SetCursorPos(warp_to.x, warp_to.y).is_ok()
            };
            ACTIVE_LOCK.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut() {
                    if let Some(lock) = guard.as_mut() {
                        lock.tracker.note_warp_result(pt, warped);
                    }
                }
            });
            pump::schedule(0);
            LRESULT(1)
        }
        HookDecision::ButtonHandled { has_delta, warp_to } => {
            unsafe {
                let _ = SetCursor(None);
            }
            if let Some(warp_to) = warp_to {
                let warped = unsafe { SetCursorPos(warp_to.x, warp_to.y).is_ok() };
                ACTIVE_LOCK.with(|slot| {
                    if let Ok(mut guard) = slot.try_borrow_mut() {
                        if let Some(lock) = guard.as_mut() {
                            lock.tracker.note_warp_result(pt, warped);
                        }
                    }
                });
            }
            if has_delta {
                pump::schedule(0);
            }
            unsafe { CallNextHookEx(hook, ncode, wparam, lparam) }
        }
    }
}
