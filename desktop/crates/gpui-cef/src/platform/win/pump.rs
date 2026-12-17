//! Windows CEF external message pump.
//!
//! Drives `cef::do_message_loop_work()` from a dedicated `HWND_MESSAGE` window
//! on the main UI thread using `SetTimer` (so CEF keeps ticking during Windows
//! modal resize/move loops like `WM_ENTERSIZEMOVE`) plus `PostMessageW` for
//! immediate wakeups requested by `on_schedule_message_pump_work` from any
//! thread.

use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

use gpui::{AppContext as _, AsyncApp, WeakEntity};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, IsWindow, KillTimer, PostMessageW,
            RegisterClassW, SetParent, SetTimer, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE,
            WM_TIMER, WNDCLASSW, HWND_MESSAGE,
        },
    },
};

use super::{
    handlers::{self, Shared},
    Webview,
};

/// Regular pump cadence (~60 Hz) while active.
const TICK_INTERVAL_MS: u32 = 16;
/// Upper bound on delayed work requested by CEF (matching CEF's `kMaxTimerDelay`).
const MAX_DELAY_MS: u32 = 33;
/// Timer id for the periodic 60 Hz heartbeat.
const TIMER_PERIODIC: usize = 1;
/// Timer id for one-shot work scheduled by CEF's `on_schedule_message_pump_work`.
const TIMER_SCHEDULED: usize = 2;
/// Custom message posted from any thread to wake the pump on the UI thread.
const WM_APP_SCHEDULE: u32 = WM_APP + 1;
/// How long shutdown waits for open browsers to close before calling `cef::shutdown()`.
const QUIT_TIMEOUT: Duration = Duration::from_secs(3);

/// Message-only window handle, published once for cross-thread `PostMessageW`.
static PUMP_HWND: AtomicIsize = AtomicIsize::new(0);
/// Coalesces immediate (`delay_ms == 0`) `WM_APP_SCHEDULE` posts so bursts from
/// CEF's IO/Browser threads cannot flood the Win32 thread message queue.
static IMMEDIATE_SCHEDULED: AtomicBool = AtomicBool::new(false);
/// Total `cef::do_message_loop_work()` ticks executed by the pump.
static PUMP_TICKS: AtomicU64 = AtomicU64::new(0);
/// Total `pump::schedule` / `on_schedule_message_pump_work` calls observed.
static SCHEDULE_CALLS: AtomicU64 = AtomicU64::new(0);
/// Number of currently open CEF browsers (incremented in `on_after_created`,
/// decremented in `on_before_close`).
static OPEN_BROWSERS: AtomicUsize = AtomicUsize::new(0);
/// Set once `cef::shutdown()` has run so it is never called twice.
static SHUT_DOWN: AtomicBool = AtomicBool::new(false);
/// Process-wide runtime events queued from CEF callbacks (may be cross-thread).
static RUNTIME_EVENTS: Mutex<Vec<crate::RuntimeEvent>> = Mutex::new(Vec::new());

/// Snapshot of Windows CEF pump liveness counters for smoke diagnostics.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PumpStats {
    pub(crate) pump_hwnd: isize,
    pub(crate) pump_ticks: u64,
    pub(crate) schedule_calls: u64,
    pub(crate) open_browsers: usize,
}

pub(crate) fn stats() -> PumpStats {
    PumpStats {
        pump_hwnd: PUMP_HWND.load(Ordering::Acquire),
        pump_ticks: PUMP_TICKS.load(Ordering::Acquire),
        schedule_calls: SCHEDULE_CALLS.load(Ordering::Acquire),
        open_browsers: OPEN_BROWSERS.load(Ordering::Acquire),
    }
}

pub(crate) type RuntimeListener = Box<dyn FnMut(crate::RuntimeEvent)>;

struct RegisteredView {
    id: u64,
    shared: Rc<Shared>,
    webview: WeakEntity<Webview>,
    cx: AsyncApp,
}

struct Pump {
    hwnd: HWND,
    next_id: Cell<u64>,
    views: RefCell<Vec<RegisteredView>>,
}

impl Drop for Pump {
    fn drop(&mut self) {
        PUMP_HWND.store(0, Ordering::Release);
        // SAFETY: `self.hwnd` was created on this UI thread in `Pump::start`.
        unsafe {
            let _ = KillTimer(Some(self.hwnd), TIMER_PERIODIC);
            let _ = KillTimer(Some(self.hwnd), TIMER_SCHEDULED);
            let _ = DestroyWindow(self.hwnd);
        }
    }
}

thread_local! {
    static PUMP: RefCell<Option<Pump>> = const { RefCell::new(None) };
    static RUNTIME_LISTENER: RefCell<Option<RuntimeListener>> = const { RefCell::new(None) };
    static IN_WORK: Cell<bool> = const { Cell::new(false) };
    static CLASS_REGISTERED: Cell<bool> = const { Cell::new(false) };
    static PENDING_DISPOSALS: RefCell<Vec<Rc<Shared>>> = const { RefCell::new(Vec::new()) };
    static PENDING_DESTROYS: RefCell<Vec<(isize, isize)>> = const { RefCell::new(Vec::new()) };
}

/// Queues a closing browser to be hidden and force-closed on the pump outside
/// GPUI's `Window`/`App` borrows.
pub(crate) fn dispose_browser(shared: Rc<Shared>) {
    PENDING_DISPOSALS.with(|slot| slot.borrow_mut().push(shared));
    schedule(0);
}

/// Queues a CEF child `HWND` to be destroyed on the pump after `do_close`
/// returns `1`, so CEF tears down the tab browser (`WM_DESTROY` ->
/// `on_before_close`) without posting `WM_CLOSE` to GPUI's top-level window.
pub(crate) fn destroy_hwnd(child_hwnd: isize, parent_hwnd: isize) {
    if child_hwnd == 0 {
        return;
    }
    PENDING_DESTROYS.with(|slot| slot.borrow_mut().push((child_hwnd, parent_hwnd)));
    schedule(0);
}

/// Reparents a closing CEF child `HWND` to the hidden `HWND_MESSAGE` pump
/// window (which swallows `WM_CLOSE`) so `CefBrowserPlatformDelegateNativeWin::CloseHostWindow`
/// (`PostMessage(GetAncestor(child, GA_ROOT), WM_CLOSE, 0, 0)`) can never close
/// GPUI's top-level window when a `RuntimeStyle::CHROME` tab closes.
pub(crate) fn park_closing_hwnd(child_hwnd: isize) {
    if child_hwnd == 0 {
        return;
    }
    let child = HWND(child_hwnd as *mut c_void);
    let sink_raw = PUMP_HWND.load(Ordering::Acquire);
    // SAFETY: UI-thread Win32 reparenting of a closing child HWND owned by this
    // process onto our hidden message-only sink window.
    unsafe {
        if !IsWindow(Some(child)).as_bool() {
            return;
        }
        let sink = if sink_raw != 0 {
            let candidate = HWND(sink_raw as *mut c_void);
            if IsWindow(Some(candidate)).as_bool() {
                candidate
            } else {
                HWND_MESSAGE
            }
        } else {
            HWND_MESSAGE
        };
        if SetParent(child, Some(sink)).is_err() && sink != HWND_MESSAGE {
            let _ = SetParent(child, Some(HWND_MESSAGE));
        }
    }
}

fn flush_disposals() {
    let disposals = PENDING_DISPOSALS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    for shared in disposals {
        shared.force_close();
    }
}

fn flush_destroys() {
    let destroys = PENDING_DESTROYS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    for (child_hwnd, parent_hwnd) in destroys {
        handlers::reclaim_focus_to_parent(child_hwnd, parent_hwnd);
        let hwnd = HWND(child_hwnd as *mut c_void);
        // SAFETY: `child_hwnd` is a CEF child window created on this UI thread;
        // destroying it sends `WM_DESTROY` only to the child, triggering CEF's
        // `on_before_close` without closing the parent GPUI window.
        unsafe {
            if IsWindow(Some(hwnd)).as_bool() {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
}

pub(crate) struct Registration {
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let id = self.id;
        PUMP.with(|slot| {
            if let Ok(slot) = slot.try_borrow() {
                if let Some(pump) = slot.as_ref() {
                    if let Ok(mut views) = pump.views.try_borrow_mut() {
                        views.retain(|view| view.id != id);
                    }
                }
            }
        });
    }
}

pub(crate) fn note_browser_opened() {
    OPEN_BROWSERS.fetch_add(1, Ordering::AcqRel);
}

pub(crate) fn note_browser_closed() {
    let _ = OPEN_BROWSERS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        Some(n.saturating_sub(1))
    });
}

pub(crate) fn ensure_running() {
    PUMP.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            match Pump::start() {
                Ok(pump) => *slot = Some(pump),
                Err(err) => log::error!("failed to start Windows CEF message pump: {err}"),
            }
        }
    });
}

pub(crate) fn register(
    shared: Rc<Shared>,
    webview: WeakEntity<Webview>,
    cx: AsyncApp,
) -> Registration {
    ensure_running();
    PUMP.with(|slot| {
        let slot = slot.borrow();
        let Some(pump) = slot.as_ref() else {
            return Registration { id: 0 };
        };
        let id = pump.next_id.get().wrapping_add(1).max(1);
        pump.next_id.set(id);
        pump.views.borrow_mut().push(RegisteredView {
            id,
            shared,
            webview,
            cx,
        });
        Registration { id }
    })
}

/// Requests a pump tick after `delay_ms` milliseconds. Safe to call from any thread.
pub(crate) fn schedule(delay_ms: i64) {
    SCHEDULE_CALLS.fetch_add(1, Ordering::Relaxed);
    if is_shut_down() {
        return;
    }
    let raw = PUMP_HWND.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    let delay = delay_ms.clamp(0, i64::from(MAX_DELAY_MS)) as usize;
    if delay == 0 && IMMEDIATE_SCHEDULED.swap(true, Ordering::AcqRel) {
        return;
    }
    let hwnd = HWND(raw as *mut c_void);
    // SAFETY: `PostMessageW` is thread-safe and `hwnd` is either valid or
    // already destroyed (in which case Win32 simply returns an error we ignore).
    unsafe {
        if PostMessageW(Some(hwnd), WM_APP_SCHEDULE, WPARAM(delay), LPARAM(0)).is_err()
            && delay == 0
        {
            IMMEDIATE_SCHEDULED.store(false, Ordering::Release);
        }
    }
}

pub(crate) fn post(event: crate::RuntimeEvent) {
    RUNTIME_EVENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(event);
    schedule(0);
}

pub(crate) fn set_runtime_listener(listener: RuntimeListener) {
    RUNTIME_LISTENER.with(|slot| *slot.borrow_mut() = Some(listener));
}

pub(crate) fn is_shut_down() -> bool {
    SHUT_DOWN.load(Ordering::Acquire)
}

/// Closes any remaining CEF browsers, drains CEF briefly, shuts CEF down, and
/// tears down the message-only pump window. Idempotent.
pub(crate) fn shutdown() {
    if SHUT_DOWN.swap(true, Ordering::AcqRel) {
        return;
    }

    // Ask every registered webview's browser to close cleanly.
    let shared_list: Vec<Rc<Shared>> = PUMP.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|pump| {
                pump.views
                    .borrow()
                    .iter()
                    .map(|view| view.shared.clone())
                    .collect()
            })
            .unwrap_or_default()
    });
    for shared in &shared_list {
        shared.force_close();
    }
    flush_disposals();

    // Pump CEF briefly so `do_close` -> `DestroyWindow(child)` -> `on_before_close`
    // callbacks complete before `cef::shutdown()`.
    let deadline = Instant::now() + QUIT_TIMEOUT;
    while OPEN_BROWSERS.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
        flush_disposals();
        cef::do_message_loop_work();
        flush_destroys();
        std::thread::sleep(Duration::from_millis(10));
    }

    // Release any browser references that did not finish closing before timeout
    // so no CEF RefPtr is dropped after `cef::shutdown()`.
    let remaining_disposals =
        PENDING_DISPOSALS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    for shared in shared_list.into_iter().chain(remaining_disposals) {
        shared.set_browser(None);
    }
    flush_destroys();

    // Destroy the pump window before `cef::shutdown()`.
    PUMP.with(|slot| {
        slot.borrow_mut().take();
    });

    log::info!("shutting CEF down (Windows)");
    cef::shutdown();
}

impl Pump {
    fn start() -> Result<Self, String> {
        let class_name: Vec<u16> = "OrbitGpuiCefMessagePump\0".encode_utf16().collect();
        // SAFETY: Win32 module handle, class registration, message-only window
        // creation, and timer setup all run on the main UI thread.
        unsafe {
            let hmodule = GetModuleHandleW(PCWSTR::null())
                .map_err(|err| format!("GetModuleHandleW failed: {err}"))?;
            let hinstance = HINSTANCE(hmodule.0);

            CLASS_REGISTERED.with(|registered| {
                if !registered.get() {
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(wnd_proc),
                        hInstance: hinstance,
                        lpszClassName: PCWSTR(class_name.as_ptr()),
                        ..Default::default()
                    };
                    let _ = RegisterClassW(&wc);
                    registered.set(true);
                }
            });

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR::null(),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(hinstance),
                None,
            )
            .map_err(|err| format!("CreateWindowExW(HWND_MESSAGE) failed: {err}"))?;

            if SetTimer(Some(hwnd), TIMER_PERIODIC, TICK_INTERVAL_MS, None) == 0 {
                let _ = DestroyWindow(hwnd);
                return Err("SetTimer failed for Windows CEF pump".into());
            }

            PUMP_HWND.store(hwnd.0 as isize, Ordering::Release);
            log::info!("started Windows CEF message pump (hwnd=0x{:x})", hwnd.0 as isize);
            Ok(Self {
                hwnd,
                next_id: Cell::new(0),
                views: RefCell::new(Vec::new()),
            })
        }
    }
}

fn do_pump_tick() {
    if is_shut_down() || IN_WORK.replace(true) {
        return;
    }

    PUMP_TICKS.fetch_add(1, Ordering::Relaxed);
    crate::guard("Windows CEF message loop tick", || {
        flush_disposals();
        flush_native_views();
        cef::do_message_loop_work();
        flush_destroys();
        flush_native_views();
        drain_runtime_events();
        drain_webview_updates();
        flush_disposals();
        flush_native_views();
    });

    IN_WORK.set(false);
}

fn flush_native_views() {
    let views: Vec<Rc<Shared>> = PUMP.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|pump| {
                pump.views
                    .borrow()
                    .iter()
                    .map(|view| view.shared.clone())
                    .collect()
            })
            .unwrap_or_default()
    });
    for shared in views {
        shared.flush_native();
    }
}

fn drain_runtime_events() {
    let events: Vec<crate::RuntimeEvent> = {
        let mut queue = RUNTIME_EVENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *queue)
    };
    if events.is_empty() {
        return;
    }
    RUNTIME_LISTENER.with(|slot| {
        if let Some(listener) = slot.borrow_mut().as_mut() {
            for event in events {
                listener(event);
            }
        }
    });
}

fn drain_webview_updates() {
    let snapshot: Vec<(Rc<Shared>, WeakEntity<Webview>, AsyncApp)> = PUMP.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|pump| {
                pump.views
                    .borrow()
                    .iter()
                    .map(|view| (view.shared.clone(), view.webview.clone(), view.cx.clone()))
                    .collect()
            })
            .unwrap_or_default()
    });

    for (shared, webview, mut cx) in snapshot {
        let page_got_focus = shared.take_page_got_focus();
        let shortcuts = shared.take_shortcuts();
        if page_got_focus || !shortcuts.is_empty() {
            let target = shared.window();
            let webview_ref = webview.clone();
            let _ = cx.update_window(target, |_, window, cx| {
                if page_got_focus {
                    if let Some(view) = webview_ref.upgrade() {
                        let focus = view.read(cx).focus_handle.clone();
                        if !focus.is_focused(window) {
                            window.focus(&focus, cx);
                        }
                    }
                }
                for keystroke in shortcuts {
                    window.dispatch_keystroke(keystroke, cx);
                }
            });
        }

        let messages = shared.take_messages();
        let events = shared.take_events();
        let dirty = shared.take_dirty();
        if messages.is_empty() && events.is_empty() && !dirty {
            continue;
        }
        let _ = webview.update(&mut cx, |_, cx| {
            for message in messages {
                cx.emit(crate::WebviewEvent::Message(message));
            }
            for event in events {
                cx.emit(event);
            }
            if dirty {
                cx.notify();
            }
        });
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER => {
            if wparam.0 == TIMER_SCHEDULED {
                let _ = KillTimer(Some(hwnd), TIMER_SCHEDULED);
            }
            do_pump_tick();
            LRESULT(0)
        }
        WM_APP_SCHEDULE => {
            let delay_ms = wparam.0.min(MAX_DELAY_MS as usize) as u32;
            if delay_ms == 0 {
                IMMEDIATE_SCHEDULED.store(false, Ordering::Release);
                do_pump_tick();
            } else {
                let _ = SetTimer(Some(hwnd), TIMER_SCHEDULED, delay_ms, None);
            }
            LRESULT(0)
        }
        WM_CLOSE => LRESULT(0),
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
