//! Swiping back and forward over a page.
//!
//! Two fingers: Chromium's own history swiper should handle these. CEF gives
//! windowed Alloy browsers Chrome's `WebContentsViewDelegate`, whose
//! `ChromeRenderWidgetHostViewMacDelegate` owns a `HistorySwiper` and draws
//! Chrome's arrow. It only acts when macOS says swipes come from scrolls
//! (`isSwipeTrackingFromScrollEventsEnabled`, "Swipe between pages" set to two
//! fingers), when the page left the scroll unused and reported an overscroll,
//! and when the touches reached Chromium's view. This module only watches
//! those: run with `RUST_LOG=swipe=debug` to see, for each trackpad scroll,
//! the views it lands on, whether Chromium's view has the delegate, and how
//! far it went.
//!
//! Three fingers ("Swipe between pages" set to three fingers, or two or three):
//! AppKit sends a swipe event, which Chromium's view leaves to its
//! superviews. gpui's view only reads swipes that have an ended phase, which
//! some mice send for their side buttons, and drops a trackpad's, which has
//! none. Chrome handles these in its window controller. Here they are taken before AppKit dispatches them: over a
//! Chromium page, they go back or forward in that page.

use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

use objc2::{
    msg_send,
    runtime::{AnyClass, AnyObject, Bool},
};
use objc2_foundation::NSPoint;

use super::shared::Shared;

/// `NSEventType` values.
const SCROLL_WHEEL: usize = 22;
const BEGIN_GESTURE: usize = 19;
const END_GESTURE: usize = 20;
const SWIPE: usize = 31;

/// `NSEventPhase` bits.
const PHASE_BEGAN: usize = 1;
const PHASE_CHANGED: usize = 4;
const PHASE_ENDED: usize = 8;
const PHASE_CANCELLED: usize = 16;
const PHASE_MAY_BEGIN: usize = 32;

/// How far a three-finger swipe's `deltaX` has to be from zero, as in Chrome.
const SWIPE_DELTA: f64 = 0.5;

/// The class of Chromium's view of a page.
const CHROMIUM_VIEW: &str = "RenderWidgetHostViewCocoa";

thread_local! {
    /// Every windowed Chromium page, to find the one under the pointer.
    static PAGES: RefCell<Vec<Weak<Shared>>> = const { RefCell::new(Vec::new()) };
    /// The trackpad scroll under way, for the log: changed events and how
    /// far they went.
    static SCROLL: Cell<(u32, f64, f64)> = const { Cell::new((0, 0., 0.)) };
}

/// Lets a swipe over `shared`'s page find it.
pub(crate) fn register(shared: &Rc<Shared>) {
    PAGES.with_borrow_mut(|pages| {
        pages.retain(|page| page.strong_count() > 0);
        pages.push(Rc::downgrade(shared));
    });
}

/// Looks at an event before AppKit dispatches it. `true` means it was used
/// here and AppKit should not see it.
///
/// # Safety
///
/// `event` is null or a live `NSEvent`, on the main thread.
pub(crate) unsafe fn before_dispatch(event: *mut AnyObject) -> bool {
    // SAFETY: the caller's.
    let Some(event) = (unsafe { event.as_ref() }) else {
        return false;
    };
    // SAFETY: plain NSEvent messages on the main thread.
    let kind: usize = unsafe { msg_send![event, type] };
    let logging = log::log_enabled!(target: "swipe", log::Level::Debug);
    match kind {
        SWIPE => three_finger_swipe(event),
        SCROLL_WHEEL if logging => {
            trace_scroll(event);
            false
        }
        BEGIN_GESTURE | END_GESTURE if logging => {
            let name = if kind == BEGIN_GESTURE {
                "begins"
            } else {
                "ends"
            };
            log::debug!(target: "swipe", "trackpad gesture {name}");
            false
        }
        _ => false,
    }
}

/// A three-finger swipe: back for a positive `deltaX`, forward for a
/// negative one, as Chrome and Firefox read it.
fn three_finger_swipe(event: &AnyObject) -> bool {
    // SAFETY: as in `before_dispatch`.
    let (phase, delta): (usize, f64) =
        unsafe { (msg_send![event, phase], msg_send![event, deltaX]) };
    // A trackpad's swipe comes as one event with no phase. Some mice send
    // their back and forward buttons as swipes with phases: only the end
    // counts, as gpui reads them.
    if phase != 0 && phase & PHASE_ENDED == 0 {
        return false;
    }
    let forward = if delta > SWIPE_DELTA {
        false
    } else if delta < -SWIPE_DELTA {
        true
    } else {
        return false;
    };
    let views = views_under(event);
    let Some(page) = page_among(&views) else {
        log::debug!(target: "swipe", "three-finger swipe over no page: {}", names(&views));
        return false;
    };
    let went = page.navigate_history(forward);
    log::debug!(
        target: "swipe",
        "three-finger swipe {}: {}",
        if forward { "forward" } else { "back" },
        if went { "went" } else { "nowhere to go" },
    );
    went
}

/// Logs a trackpad scroll as it begins and ends. A mouse wheel has no
/// phases and is left out.
fn trace_scroll(event: &AnyObject) {
    // SAFETY: as in `before_dispatch`.
    let (phase, momentum, dx, dy): (usize, usize, f64, f64) = unsafe {
        (
            msg_send![event, phase],
            msg_send![event, momentumPhase],
            msg_send![event, scrollingDeltaX],
            msg_send![event, scrollingDeltaY],
        )
    };
    if phase & (PHASE_BEGAN | PHASE_MAY_BEGIN) != 0 {
        SCROLL.set((0, 0., 0.));
        let views = views_under(event);
        let page = page_among(&views);
        log::debug!(
            target: "swipe",
            "scroll {} over {}; swipe between pages with two fingers: {}; Chromium's delegate: {}; can go back: {}, forward: {}",
            if phase & PHASE_BEGAN != 0 { "begins" } else { "may begin" },
            names(&views),
            swipes_from_scrolls(),
            chromium_delegate(&views),
            page.as_ref().is_some_and(|page| page.can_navigate(false)),
            page.as_ref().is_some_and(|page| page.can_navigate(true)),
        );
    } else if phase & PHASE_CHANGED != 0 {
        let (count, x, y) = SCROLL.get();
        SCROLL.set((count + 1, x + dx, y + dy));
    } else if phase & (PHASE_ENDED | PHASE_CANCELLED) != 0 {
        let (count, x, y) = SCROLL.get();
        log::debug!(
            target: "swipe",
            "scroll {} after {count} moves, {x:.0} across and {y:.0} down",
            if phase & PHASE_ENDED != 0 { "ends" } else { "is cancelled" },
        );
    } else if momentum & PHASE_BEGAN != 0 {
        log::debug!(target: "swipe", "momentum begins");
    }
}

/// The view the event lands on, then each of its superviews.
fn views_under(event: &AnyObject) -> Vec<*mut AnyObject> {
    let mut views = Vec::new();
    // SAFETY: plain AppKit messages on the main thread; every object is
    // checked for nil before use and only kept for this event.
    unsafe {
        let window: *mut AnyObject = msg_send![event, window];
        let Some(window) = window.as_ref() else {
            return views;
        };
        let content: *mut AnyObject = msg_send![window, contentView];
        let Some(content) = content.as_ref() else {
            return views;
        };
        let at: NSPoint = msg_send![event, locationInWindow];
        // `hitTest:` takes a point in the superview's coordinates.
        let above: *mut AnyObject = msg_send![content, superview];
        let point: NSPoint = match above.as_ref() {
            Some(above) => {
                msg_send![above, convertPoint: at, fromView: std::ptr::null_mut::<AnyObject>()]
            }
            None => at,
        };
        let mut view: *mut AnyObject = msg_send![content, hitTest: point];
        while let Some(current) = view.as_ref() {
            views.push(view);
            view = msg_send![current, superview];
        }
    }
    views
}

/// The registered page whose view is one of `views`.
fn page_among(views: &[*mut AnyObject]) -> Option<Rc<Shared>> {
    PAGES.with_borrow(|pages| {
        pages.iter().filter_map(Weak::upgrade).find(|page| {
            page.native_page_ptr()
                .is_some_and(|ptr| views.contains(&ptr.cast()))
        })
    })
}

fn class_name(view: *mut AnyObject) -> String {
    // SAFETY: `view` came from `views_under`, alive for this event.
    match unsafe { view.as_ref() } {
        Some(view) => view.class().name().to_string_lossy().into_owned(),
        None => "nothing".into(),
    }
}

/// The classes of the first few views, innermost first.
fn names(views: &[*mut AnyObject]) -> String {
    if views.is_empty() {
        return "nothing".into();
    }
    views
        .iter()
        .take(5)
        .map(|view| class_name(*view))
        .collect::<Vec<_>>()
        .join(" < ")
}

/// What Chromium's view among `views` hands scroll events to for swiping:
/// `ChromeRenderWidgetHostViewMacDelegate` if the history swiper is there.
fn chromium_delegate(views: &[*mut AnyObject]) -> String {
    let Some(view) = views
        .iter()
        .copied()
        .find(|view| class_name(*view) == CHROMIUM_VIEW)
    else {
        return "no Chromium view under the pointer".into();
    };
    // SAFETY: `_responderDelegate` is an object pointer in Chromium's view,
    // read without retaining it, on the main thread while the view lives.
    unsafe {
        let class: *const AnyClass = object_getClass(view);
        if class.is_null() {
            return "unknown".into();
        }
        let ivar = class_getInstanceVariable(class, c"_responderDelegate".as_ptr());
        if ivar.is_null() {
            return "no _responderDelegate in this Chromium".into();
        }
        let delegate = object_getIvar(view, ivar);
        if delegate.is_null() {
            "none".into()
        } else {
            class_name(delegate)
        }
    }
}

/// Whether macOS makes page swipes out of two-finger scrolls.
fn swipes_from_scrolls() -> bool {
    let Some(class) = AnyClass::get(c"NSEvent") else {
        return false;
    };
    // SAFETY: a class property of NSEvent.
    let enabled: Bool = unsafe { msg_send![class, isSwipeTrackingFromScrollEventsEnabled] };
    enabled.as_bool()
}

/// An `Ivar` of the Objective-C runtime.
#[repr(C)]
struct Ivar {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn object_getClass(object: *mut AnyObject) -> *const AnyClass;
    fn class_getInstanceVariable(
        class: *const AnyClass,
        name: *const std::ffi::c_char,
    ) -> *const Ivar;
    fn object_getIvar(object: *mut AnyObject, ivar: *const Ivar) -> *mut AnyObject;
}
