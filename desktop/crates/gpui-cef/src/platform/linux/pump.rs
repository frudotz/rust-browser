//! Linux CEF external message pump.
//!
//! Drives `cef::do_message_loop_work()` on GPUI's main `calloop` thread while
//! no GPUI `App` or `Window` borrows are held:
//! - Periodic pacing runs on `gpui_linux`'s dedicated `"Timer"` `calloop`
//!   thread (`BackgroundExecutor::timer`: 8ms during active resize catch-up,
//!   16ms while active, 33ms when idle).
//! - Immediate and pulled-forward wakeups from `on_schedule_message_pump_work`
//!   on any CEF thread wake a `std::task::Waker` registered on GPUI's
//!   `ForegroundExecutor`, which pings `gpui_linux`'s main `calloop` `eventfd`
//!   directly.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Mutex as StdMutex,
    },
    task::{Poll, Waker},
    time::{Duration, Instant},
};

use gpui::{App, AppContext as _, AsyncApp, WeakEntity};
use parking_lot::Mutex;

use super::{shared::Shared, Webview};

/// Active 60 Hz cadence.
const ACTIVE_INTERVAL: Duration = Duration::from_millis(16);
/// Faster cadence while CEF owes a frame at a newly resized viewport.
const CATCH_UP_INTERVAL: Duration = Duration::from_millis(8);
/// Idle safety-net cadence (matching CEF's `kMaxTimerDelay` = 33ms / ~30 Hz).
const IDLE_INTERVAL: Duration = Duration::from_millis(33);
/// How long after work was last scheduled to stay at [`ACTIVE_INTERVAL`].
const IDLE_AFTER: Duration = Duration::from_secs(1);
/// Maximum time [`shutdown`] waits for browsers to finish closing before `cef::shutdown()`.
const QUIT_TIMEOUT: Duration = Duration::from_secs(3);

static PUMP_TICKS: AtomicU64 = AtomicU64::new(0);
static SCHEDULE_CALLS: AtomicU64 = AtomicU64::new(0);
static OPEN_BROWSERS: AtomicUsize = AtomicUsize::new(0);
static SHUT_DOWN: AtomicBool = AtomicBool::new(false);
static RUNTIME_EVENTS: StdMutex<Vec<crate::RuntimeEvent>> = StdMutex::new(Vec::new());

struct WakeSignal {
    immediate: bool,
    rearmed: bool,
    next_due: Option<Instant>,
    last_work: Option<Instant>,
    waker: Option<Waker>,
}

static SIGNAL: Mutex<WakeSignal> = Mutex::new(WakeSignal {
    immediate: false,
    rearmed: false,
    next_due: None,
    last_work: None,
    waker: None,
});

/// Snapshot of Linux CEF pump counters for smoke diagnostics.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PumpStats {
    pub(crate) pump_ticks: u64,
    pub(crate) schedule_calls: u64,
    pub(crate) open_browsers: usize,
}

pub(crate) fn stats() -> PumpStats {
    PumpStats {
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

#[derive(Default)]
struct Pump {
    started: Cell<bool>,
    next_id: Cell<u64>,
    views: RefCell<Vec<RegisteredView>>,
}

thread_local! {
    static PUMP: RefCell<Pump> = RefCell::new(Pump::default());
    static RUNTIME_LISTENER: RefCell<Option<RuntimeListener>> = const { RefCell::new(None) };
    static IN_WORK: Cell<bool> = const { Cell::new(false) };
    static PENDING_DISPOSALS: RefCell<Vec<Rc<Shared>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct Registration {
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let id = self.id;
        PUMP.with(|slot| {
            if let Ok(pump) = slot.try_borrow() {
                if let Ok(mut views) = pump.views.try_borrow_mut() {
                    views.retain(|view| view.id != id);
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

pub(crate) fn dispose_browser(shared: Rc<Shared>) {
    PENDING_DISPOSALS.with(|slot| slot.borrow_mut().push(shared));
    schedule(0);
}

/// Starts the persistent main-thread pump loop on GPUI's foreground executor.
pub(crate) fn start(cx: &mut App) {
    let already_started = PUMP.with(|slot| slot.borrow().started.replace(true));
    if already_started {
        return;
    }
    cx.spawn(async move |cx| {
        run_loop(cx).await;
    })
    .detach();
}

pub(crate) fn register(
    shared: Rc<Shared>,
    webview: WeakEntity<Webview>,
    cx: AsyncApp,
) -> Registration {
    PUMP.with(|slot| {
        let pump = slot.borrow();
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

/// Requests a pump tick in `delay_ms` milliseconds. Safe to call from any thread.
pub(crate) fn schedule(delay_ms: i64) {
    SCHEDULE_CALLS.fetch_add(1, Ordering::Relaxed);
    if is_shut_down() {
        return;
    }
    let clamped_ms = delay_ms.clamp(0, IDLE_INTERVAL.as_millis() as i64) as u64;
    let now = Instant::now();
    let mut signal = SIGNAL.lock();
    if clamped_ms <= ACTIVE_INTERVAL.as_millis() as u64 {
        signal.last_work = Some(now);
    }
    if clamped_ms == 0 {
        signal.immediate = true;
        if let Some(waker) = signal.waker.take() {
            drop(signal);
            waker.wake();
        }
    } else {
        let wanted = now + Duration::from_millis(clamped_ms);
        if signal.next_due.is_none_or(|due| wanted < due) {
            signal.next_due = Some(wanted);
            signal.rearmed = true;
            if let Some(waker) = signal.waker.take() {
                drop(signal);
                waker.wake();
            }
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

/// Closes all remaining browsers, drains CEF briefly, and invokes `cef::shutdown()`.
pub(crate) fn shutdown() {
    if SHUT_DOWN.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(waker) = SIGNAL.lock().waker.take() {
        waker.wake();
    }

    let shared_list: Vec<Rc<Shared>> = PUMP.with(|slot| {
        slot.borrow()
            .views
            .borrow()
            .iter()
            .map(|view| view.shared.clone())
            .collect()
    });
    for shared in &shared_list {
        shared.force_close();
    }
    flush_disposals();

    let deadline = Instant::now() + QUIT_TIMEOUT;
    while OPEN_BROWSERS.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
        flush_disposals();
        cef::do_message_loop_work();
        std::thread::sleep(Duration::from_millis(10));
    }

    let remaining_disposals =
        PENDING_DISPOSALS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    for shared in shared_list.into_iter().chain(remaining_disposals) {
        shared.set_browser(None);
    }
    PUMP.with(|slot| {
        slot.borrow().views.borrow_mut().clear();
    });

    log::info!("shutting CEF down (Linux)");
    cef::shutdown();
}

async fn run_loop(cx: &mut AsyncApp) {
    while !is_shut_down() {
        do_pump_tick();
        if is_shut_down() {
            break;
        }
        let wait = next_wait_duration();
        if !wait.is_zero() {
            let mut timer = std::pin::pin!(cx.background_executor().timer(wait));
            std::future::poll_fn(|task_cx| {
                if is_shut_down() {
                    return Poll::Ready(());
                }
                {
                    let now = Instant::now();
                    let mut signal = SIGNAL.lock();
                    let due_now = signal.next_due.is_some_and(|due| now >= due);
                    if signal.immediate || signal.rearmed || due_now {
                        signal.immediate = false;
                        signal.rearmed = false;
                        if due_now {
                            signal.next_due = None;
                        }
                        signal.waker = None;
                        return Poll::Ready(());
                    }
                    signal.waker = Some(task_cx.waker().clone());
                }
                match Future::poll(timer.as_mut(), task_cx) {
                    Poll::Ready(()) => {
                        let mut signal = SIGNAL.lock();
                        signal.waker = None;
                        if signal.next_due.is_some_and(|due| Instant::now() >= due) {
                            signal.next_due = None;
                        }
                        Poll::Ready(())
                    }
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;
        }
    }
}

fn next_wait_duration() -> Duration {
    let catching_up = PUMP.with(|slot| {
        slot.borrow()
            .views
            .borrow()
            .iter()
            .any(|view| view.shared.resize_in_flight())
    });
    let now = Instant::now();
    let mut signal = SIGNAL.lock();
    if signal.immediate {
        signal.immediate = false;
        return Duration::ZERO;
    }
    if let Some(due) = signal.next_due {
        if now >= due {
            signal.next_due = None;
            return Duration::ZERO;
        }
    }
    let regular = if catching_up {
        CATCH_UP_INTERVAL
    } else if signal
        .last_work
        .is_some_and(|last| now.saturating_duration_since(last) < IDLE_AFTER)
    {
        ACTIVE_INTERVAL
    } else {
        IDLE_INTERVAL
    };
    match signal.next_due {
        Some(due) => regular.min(due.saturating_duration_since(now)),
        None => regular,
    }
}

fn flush_disposals() {
    let disposals = PENDING_DISPOSALS.with(|slot| std::mem::take(&mut *slot.borrow_mut()));
    for shared in disposals {
        shared.force_close();
    }
}

fn flush_hosts() {
    let views: Vec<Rc<Shared>> = PUMP.with(|slot| {
        slot.borrow()
            .views
            .borrow()
            .iter()
            .map(|view| view.shared.clone())
            .collect()
    });
    for shared in views {
        shared.flush_host();
    }
}

fn do_pump_tick() {
    if is_shut_down() || IN_WORK.replace(true) {
        return;
    }
    PUMP_TICKS.fetch_add(1, Ordering::Relaxed);
    crate::guard("Linux CEF message loop tick", || {
        flush_disposals();
        flush_hosts();
        cef::do_message_loop_work();
        flush_hosts();
        drain_runtime_events();
        drain_webview_updates();
        flush_disposals();
        flush_hosts();
    });
    IN_WORK.set(false);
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
    let listener = RUNTIME_LISTENER.with(|slot| slot.borrow_mut().take());
    if let Some(mut listener) = listener {
        for event in events {
            crate::guard("Linux browser runtime event", || listener(event));
        }
        RUNTIME_LISTENER.with(|slot| {
            slot.borrow_mut().get_or_insert(listener);
        });
    }
}

fn drain_webview_updates() {
    let snapshot: Vec<(Rc<Shared>, WeakEntity<Webview>, AsyncApp)> = PUMP.with(|slot| {
        slot.borrow()
            .views
            .borrow()
            .iter()
            .map(|view| (view.shared.clone(), view.webview.clone(), view.cx.clone()))
            .collect()
    });

    for (shared, webview, mut cx) in snapshot {
        let page_got_focus = shared.take_page_got_focus();
        let shortcuts = shared.take_shortcuts();
        if page_got_focus || !shortcuts.is_empty() {
            if let Some(target) = shared.window() {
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
        }

        let stale = shared.take_stale_cpu_frames();
        let messages = shared.take_messages();
        let events = shared.take_events();
        let dirty = shared.take_dirty();
        if stale.is_empty() && messages.is_empty() && events.is_empty() && !dirty {
            continue;
        }
        let _ = webview.update(&mut cx, |_, cx| {
            for frame in stale {
                cx.drop_image(frame, None);
            }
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
