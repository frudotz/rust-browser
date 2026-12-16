//! The windowed backend: CEF renders into its own `NSView`, a subview of
//! gpui's, exactly as Chrome renders a tab. Chromium's compositor presents to
//! the screen itself, in step with the display, and handles scrolling, input
//! and IME natively, with none of the capture-and-copy of off-screen
//! rendering.
//!
//! What gpui gives up: it cannot draw over the page, because the page is a
//! native view above gpui's Metal layer.
//!
//! Every AppKit call here runs from the pump (see `Shared::apply_native`),
//! never from inside gpui's layout or paint: Chromium can spin the run loop
//! inside view changes, and gpui re-entered from there panics.

use std::{cell::RefCell, ffi::c_void};

use gpui::{Bounds, Pixels, Size, Window};
use objc2::{
    msg_send,
    runtime::{AnyClass, AnyObject, Bool, ClassBuilder, Sel},
    sel, Encoding, RefEncode,
};
use objc2_foundation::{NSPoint, NSRect, NSSize};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

/// `NSViewWidthSizable | NSViewHeightSizable`: keeps the view's margins to its
/// superview fixed, so AppKit resizes it along with a window being dragged,
/// in the same pass, with no lag behind the window edge.
const STRETCH_WITH_SUPERVIEW: u64 = 2 | 16;

/// `NSTrackingMouseMoved | NSTrackingActiveAlways | NSTrackingInVisibleRect`: always,
/// not only while the window is key, since a floating panel over it (the
/// peeking sidebar) can take key status.
const TRACK_MOUSE_MOVES: u64 = 0x02 | 0x80 | 0x200;

/// Hands a mouse event to the view the blocker lies in, which is gpui's.
/// A plain `NSView` is said to pass on what it does not handle, but clicks
/// on one over the page never reached gpui.
macro_rules! pass_to_gpui {
    ($name:ident, $selector:ident) => {
        extern "C-unwind" fn $name(this: &AnyObject, _: Sel, event: *mut AnyObject) {
            log::debug!(target: "input", concat!("blocker ", stringify!($selector)));
            // SAFETY: AppKit calls this on the main thread with a live event,
            // and gpui's view answers every one of these.
            unsafe {
                let above: *mut AnyObject = msg_send![this, superview];
                if let Some(above) = above.as_ref() {
                    let _: () = msg_send![above, $selector: event];
                }
            }
        }
    };
}

pass_to_gpui!(pass_mouse_down, mouseDown);
pass_to_gpui!(pass_mouse_up, mouseUp);
pass_to_gpui!(pass_mouse_dragged, mouseDragged);
pass_to_gpui!(pass_right_mouse_down, rightMouseDown);
pass_to_gpui!(pass_right_mouse_up, rightMouseUp);
pass_to_gpui!(pass_right_mouse_dragged, rightMouseDragged);
pass_to_gpui!(pass_other_mouse_down, otherMouseDown);
pass_to_gpui!(pass_other_mouse_up, otherMouseUp);
pass_to_gpui!(pass_other_mouse_dragged, otherMouseDragged);
pass_to_gpui!(pass_scroll_wheel, scrollWheel);

/// The first click on a window behind others counts too, as in gpui's view.
extern "C-unwind" fn blocker_accepts_first_mouse(
    _: &AnyObject,
    _: Sel,
    _event: *mut AnyObject,
) -> Bool {
    Bool::YES
}

/// A press on the blocker is a press on the sidebar, never a window drag,
/// which is what AppKit makes of one on a view that draws nothing.
extern "C-unwind" fn blocker_moves_window(_: &AnyObject, _: Sel) -> Bool {
    Bool::NO
}

/// gpui's own `performKeyEquivalent:`, from before [`leave_plain_keys_to_the_page`].
static ORIGINAL_KEY_EQUIVALENT: std::sync::OnceLock<
    unsafe extern "C-unwind" fn(*mut AnyObject, Sel, *mut AnyObject) -> Bool,
> = std::sync::OnceLock::new();

/// `NSEventModifierFlagControl | NSEventModifierFlagCommand`.
const SHORTCUT_MODIFIERS: usize = 1 << 18 | 1 << 20;

/// gpui's view is asked about a key before the view that has the keyboard
/// gets it: with a page there, it says no to any key that is no shortcut,
/// and AppKit goes on to give the page its key down.
extern "C-unwind" fn key_equivalent(this: *mut AnyObject, sel: Sel, event: *mut AnyObject) -> Bool {
    // SAFETY: AppKit calls this on the main thread with gpui's view and a
    // live event; the first responder is asked what it is before it is
    // treated as a view.
    unsafe {
        let plain = event.as_ref().is_some_and(|event| {
            let flags: usize = msg_send![event, modifierFlags];
            flags & SHORTCUT_MODIFIERS == 0
        });
        let in_a_page = || -> Option<bool> {
            let window: *mut AnyObject = msg_send![this.as_ref()?, window];
            let responder: *mut AnyObject = msg_send![window.as_ref()?, firstResponder];
            if responder == this {
                return Some(false);
            }
            let is_view: Bool =
                msg_send![responder.as_ref()?, isKindOfClass: AnyClass::get(c"NSView")?];
            if !is_view.as_bool() {
                return Some(false);
            }
            let inside: Bool = msg_send![&*responder, isDescendantOf: this];
            Some(inside.as_bool())
        };
        if plain && in_a_page() == Some(true) {
            return Bool::NO;
        }
        match ORIGINAL_KEY_EQUIVALENT.get() {
            Some(original) => original(this, sel, event),
            None => Bool::NO,
        }
    }
}

/// Keeps gpui's view (`host`, and every other of its class) from taking
/// keys meant for a page that has the keyboard.
///
/// AppKit offers some keys to the window's views as key equivalents before
/// the first responder gets them as a key down: the arrows, Home, End, Page
/// Up and Down and forward Delete among them, with nothing held. gpui's view
/// answers for all of them, and hands one it has no binding for to its own
/// text input context. With a page as first responder that context is not
/// the one in use, and what came of it was the key's character, one of
/// AppKit's own for function keys that shows as nothing, typed into the
/// page, and the key down never sent: an arrow put a blank in the text
/// instead of moving the caret. Shortcuts, with Command or Control, still go
/// to gpui first, as before.
fn leave_plain_keys_to_the_page(host: &AnyObject) {
    use objc2::ffi::{class_getInstanceMethod, method_getImplementation, method_setImplementation};
    if ORIGINAL_KEY_EQUIVALENT.get().is_some() {
        return;
    }
    // SAFETY: plain runtime calls on the main thread; the replacement has
    // the signature of the method it replaces, which is called through it.
    unsafe {
        let class: &AnyClass = msg_send![host, class];
        let method = class_getInstanceMethod(class, sel!(performKeyEquivalent:));
        if method.is_null() {
            return;
        }
        let Some(original) = method_getImplementation(method) else {
            return;
        };
        let original = std::mem::transmute::<
            unsafe extern "C-unwind" fn(),
            unsafe extern "C-unwind" fn(*mut AnyObject, Sel, *mut AnyObject) -> Bool,
        >(original);
        if ORIGINAL_KEY_EQUIVALENT.set(original).is_ok() {
            let replacement = std::mem::transmute::<*const c_void, unsafe extern "C-unwind" fn()>(
                key_equivalent as *const c_void,
            );
            method_setImplementation(method.cast_mut(), replacement);
        }
    }
}

/// The class of the view over the hole: it takes the mouse off the page
/// beneath and gives it to gpui.
fn blocker_class() -> Option<&'static AnyClass> {
    static CLASS: std::sync::OnceLock<Option<&'static AnyClass>> = std::sync::OnceLock::new();
    *CLASS.get_or_init(|| {
        let mut builder = ClassBuilder::new(c"OrbitHoleBlocker", AnyClass::get(c"NSView")?)?;
        // SAFETY: the signatures match what AppKit calls these with.
        unsafe {
            builder.add_method(
                sel!(mouseDown:),
                pass_mouse_down as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(mouseUp:),
                pass_mouse_up as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(mouseDragged:),
                pass_mouse_dragged as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(rightMouseDown:),
                pass_right_mouse_down as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(rightMouseUp:),
                pass_right_mouse_up as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(rightMouseDragged:),
                pass_right_mouse_dragged as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(otherMouseDown:),
                pass_other_mouse_down as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(otherMouseUp:),
                pass_other_mouse_up as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(otherMouseDragged:),
                pass_other_mouse_dragged as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(scrollWheel:),
                pass_scroll_wheel as extern "C-unwind" fn(_, _, _),
            );
            builder.add_method(
                sel!(acceptsFirstMouse:),
                blocker_accepts_first_mouse as extern "C-unwind" fn(_, _, _) -> _,
            );
            builder.add_method(
                sel!(mouseDownCanMoveWindow),
                blocker_moves_window as extern "C-unwind" fn(_, _) -> _,
            );
        }
        Some(builder.register())
    })
}

/// Core Graphics' path type, for the overlay hole (see `set_overlay_hole`).
#[repr(C)]
struct CGPath {
    _private: [u8; 0],
}

// SAFETY: matches how Objective-C encodes a `CGPathRef`.
unsafe impl RefEncode for CGPath {
    const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("CGPath", &[]));
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPathCreateMutable() -> *mut CGPath;
    fn CGPathAddRect(path: *mut CGPath, transform: *const c_void, rect: NSRect);
    fn CGPathAddRoundedRect(
        path: *mut CGPath,
        transform: *const c_void,
        rect: NSRect,
        corner_width: f64,
        corner_height: f64,
    );
    fn CGPathRelease(path: *mut CGPath);
}

thread_local! {
    /// gpui views already given a tracking area (see `track_mouse_for_gpui`).
    static TRACKED_PARENTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// CEF's view of a windowed browser that has no [`NativeView`] around it:
/// one that could not be wrapped, or whose wrapper was already taken away
/// and is still waiting for the pump. Held, so it is still there when the
/// pump takes it out of its window.
pub(crate) struct LooseView(*mut AnyObject);

impl LooseView {
    /// Holds CEF's view, from `BrowserHost::window_handle`.
    pub(crate) fn hold(page: *mut c_void) -> Option<Self> {
        let page: *mut AnyObject = page.cast();
        // SAFETY: CEF's view is alive while its browser is, which is asking
        // to be closed. A retain runs no Chromium code.
        unsafe {
            let page_ref = page.as_ref()?;
            let _: *mut AnyObject = msg_send![page_ref, retain];
        }
        Some(Self(page))
    }

    /// Takes the view out of its window, as [`NativeView::dispose`] does, and
    /// lets go of it. Taking it out twice does nothing more.
    pub(crate) fn dispose(self) {
        // SAFETY: held since `hold`, so still alive; this is that hold's
        // release.
        unsafe {
            let _: () = msg_send![&*self.0, removeFromSuperview];
            let _: () = msg_send![self.0, release];
        }
    }
}

/// gpui's content view, which CEF's view is added to.
pub(crate) fn parent_view(window: &Window) -> Option<*mut c_void> {
    match HasWindowHandle::window_handle(window).ok()?.as_raw() {
        RawWindowHandle::AppKit(handle) => Some(handle.ns_view.as_ptr()),
        _ => None,
    }
}

/// CEF's view, as returned by `BrowserHost::window_handle`, inside a clip
/// view of ours that sits in gpui's view where CEF put it.
///
/// The clip is what follows gpui's layout. It rounds the page's corners and
/// cuts off whatever of CEF's view runs past it, so the page's space can
/// animate (the sidebar sliding) while CEF's view keeps one size: moving and
/// resizing a plain layer is cheap, while every new size of CEF's view sends
/// Chromium through a relayout that trails a frame or two behind.
#[derive(Clone, Copy)]
pub(crate) struct NativeView {
    page: *mut AnyObject,
    clip: *mut AnyObject,
    /// gpui's content view, which the clip is in.
    host: *mut AnyObject,
    /// Masks a hole out of the clip, where gpui draws over the page: the
    /// page around the hole (`hole_outside`) stays, and inside it
    /// (`hole_inside`) the page only shows through faintly.
    hole_mask: *mut AnyObject,
    hole_outside: *mut AnyObject,
    hole_inside: *mut AnyObject,
    /// A plain view over the hole, above the page, so clicks and scrolls
    /// there pass up to gpui's view instead of reaching the page. An
    /// `NSView` hands mouse events it does not handle to its superview.
    hole_blocker: *mut AnyObject,
}

impl NativeView {
    /// Moves CEF's view into a new clip view, rounded to `corner_radius`, in
    /// its place in gpui's view.
    pub(crate) fn wrap(page: *mut c_void, corner_radius: f32) -> Option<Self> {
        let page: *mut AnyObject = page.cast();
        // SAFETY: CEF's view is a live NSView in gpui's view; these are plain
        // NSView/CALayer messages on the main thread. The clip is never
        // released: gpui's view keeps it, hidden once its tab closes.
        unsafe {
            let page_ref = page.as_ref()?;
            let host: *mut AnyObject = msg_send![page_ref, superview];
            let host_ref = host.as_ref()?;
            leave_plain_keys_to_the_page(host_ref);
            let class = objc2::runtime::AnyClass::get(c"NSView")?;
            let frame: NSRect = msg_send![page_ref, frame];
            let clip: *mut AnyObject = msg_send![class, alloc];
            let clip: *mut AnyObject = msg_send![clip, initWithFrame: frame];
            let clip_ref = clip.as_ref()?;
            let _: () = msg_send![clip_ref, setWantsLayer: Bool::YES];
            let layer: *mut AnyObject = msg_send![clip_ref, layer];
            if let Some(layer) = layer.as_ref() {
                let _: () = msg_send![layer, setCornerRadius: corner_radius as f64];
                let _: () = msg_send![layer, setMasksToBounds: Bool::YES];
            }
            let _: () = msg_send![clip_ref, setAutoresizingMask: STRETCH_WITH_SUPERVIEW];
            // NSWindowAbove: 1. Then adding CEF's view to the clip takes it
            // out of gpui's view; AppKit keeps it alive across the move.
            let _: () = msg_send![host_ref, addSubview: clip_ref, positioned: 1_isize, relativeTo: page_ref];
            let _: () = msg_send![clip_ref, addSubview: page_ref];
            let _: () =
                msg_send![page_ref, setFrame: NSRect::new(NSPoint::new(0., 0.), frame.size)];
            let _: () = msg_send![page_ref, setAutoresizingMask: STRETCH_WITH_SUPERVIEW];
            let shape = AnyClass::get(c"CAShapeLayer")?;
            let hole_mask: *mut AnyObject = msg_send![AnyClass::get(c"CALayer")?, new];
            let hole_outside: *mut AnyObject = msg_send![shape, new];
            let hole_inside: *mut AnyObject = msg_send![shape, new];
            let even_odd: *mut AnyObject = msg_send![
                AnyClass::get(c"NSString")?,
                stringWithUTF8String: c"even-odd".as_ptr()
            ];
            let _: () = msg_send![&*hole_outside, setFillRule: even_odd];
            let _: () = msg_send![&*hole_mask, addSublayer: hole_outside];
            let _: () = msg_send![&*hole_mask, addSublayer: hole_inside];
            let hole_blocker: *mut AnyObject = msg_send![blocker_class()?, alloc];
            let hole_blocker: *mut AnyObject = msg_send![hole_blocker, initWithFrame: NSRect::ZERO];
            let _: () = msg_send![&*hole_blocker, setHidden: Bool::YES];
            let _: () = msg_send![host_ref, addSubview: hole_blocker, positioned: 1_isize, relativeTo: clip_ref];
            let view = Self {
                page,
                clip,
                host,
                hole_mask,
                hole_outside,
                hole_inside,
                hole_blocker,
            };
            view.track_mouse_for_gpui();
            Some(view)
        }
    }

    fn page(&self) -> &AnyObject {
        // SAFETY: CEF keeps its view alive for the life of the browser, and the
        // browser outlives the `Shared` that holds this.
        unsafe { &*self.page }
    }

    fn clip(&self) -> &AnyObject {
        // SAFETY: never released, see `wrap`.
        unsafe { &*self.clip }
    }

    fn host(&self) -> &AnyObject {
        // SAFETY: gpui's view lives as long as its window, which outlives the
        // browsers in it.
        unsafe { &*self.host }
    }

    /// CEF's own view of the page, to recognise it among the views under
    /// the pointer.
    pub(crate) fn page_ptr(&self) -> *mut c_void {
        self.page.cast()
    }

    /// The gpui view the page is in, to compare with `parent_view`.
    pub(crate) fn host_ptr(&self) -> *mut c_void {
        self.host.cast()
    }

    /// Moves the page, clip and all, into another window's gpui view (from
    /// `parent_view`). Its frame is the caller's to set again: the new view's
    /// coordinates differ.
    pub(crate) fn move_to(&mut self, host: *mut c_void) {
        let host: *mut AnyObject = host.cast();
        if host == self.host {
            return;
        }
        // SAFETY: as above, and `host` is a live gpui view (see
        // `parent_view`). We own a reference to the clip and the blocker
        // (see `wrap`), so taking them out of their superview frees nothing;
        // the clip keeps CEF's view.
        unsafe {
            let Some(host_ref) = host.as_ref() else {
                return;
            };
            let _: () = msg_send![self.clip(), removeFromSuperview];
            let _: () = msg_send![&*self.hole_blocker, removeFromSuperview];
            let _: () = msg_send![host_ref, addSubview: self.clip()];
            let _: () = msg_send![host_ref, addSubview: self.hole_blocker, positioned: 1_isize, relativeTo: self.clip];
        }
        self.host = host;
        self.track_mouse_for_gpui();
    }

    pub(crate) fn set_corner_radius(&self, radius: f32) {
        // SAFETY: as above. The clip's layer backs a view, so changing it does
        // not set off an implicit animation.
        unsafe {
            let layer: *mut AnyObject = msg_send![self.clip(), layer];
            if let Some(layer) = layer.as_ref() {
                let _: () = msg_send![layer, setCornerRadius: radius as f64];
            }
        }
    }

    /// Makes sure gpui hears about the mouse moving over the page.
    ///
    /// gpui shows the page's cursor (see the `on_cursor_change` handler), and
    /// to know the mouse is over the page it needs mouse moves. A normal
    /// window sends those to whichever view has the keyboard, which is the
    /// page's own view while someone is using the page, so gpui would never
    /// hear of them and would keep showing whatever cursor it last had. A
    /// tracking area on gpui's view delivers them to gpui wherever the mouse
    /// is in the window.
    fn track_mouse_for_gpui(&self) {
        // SAFETY: as above; NSTrackingArea is retained by the view it is
        // added to.
        unsafe {
            let parent = self.host();
            let key = parent as *const AnyObject as usize;
            let already = TRACKED_PARENTS.with(|tracked| {
                let mut tracked = tracked.borrow_mut();
                let already = tracked.contains(&key);
                if !already {
                    tracked.push(key);
                }
                already
            });
            if already {
                return;
            }
            let Some(class) = objc2::runtime::AnyClass::get(c"NSTrackingArea") else {
                return;
            };
            let area: *mut AnyObject = msg_send![class, alloc];
            let area: *mut AnyObject = msg_send![
                area,
                initWithRect: NSRect::new(NSPoint::new(0., 0.), NSSize::new(0., 0.)),
                options: TRACK_MOUSE_MOVES,
                owner: parent,
                userInfo: std::ptr::null_mut::<AnyObject>(),
            ];
            if let Some(area) = area.as_ref() {
                let _: () = msg_send![parent, addTrackingArea: area];
                // The view retains it now; drop the reference from alloc.
                let _: () = msg_send![area, release];
            }
        }
    }

    /// Places the page at `bounds`, given in gpui's window coordinates (top
    /// left origin; AppKit's are bottom-left). With `held`, CEF's view keeps
    /// at least that size, its top left corner pinned, and the clip cuts off
    /// the rest. Each of `holes`, a rounded rect in window coordinates, is
    /// cut out of the page so gpui can draw there, over it; the page still
    /// shows through them at the first one's opacity.
    pub(crate) fn set_frame(
        &self,
        bounds: Bounds<Pixels>,
        held: Option<Size<Pixels>>,
        holes: &[(Bounds<Pixels>, f32, f32)],
    ) {
        // SAFETY: as above.
        unsafe {
            let parent: NSRect = msg_send![self.host(), bounds];
            let x = f32::from(bounds.origin.x) as f64;
            let y = f32::from(bounds.origin.y) as f64;
            let width = f32::from(bounds.size.width) as f64;
            let height = f32::from(bounds.size.height) as f64;
            let clip_frame = NSRect::new(
                NSPoint::new(x, parent.size.height - y - height),
                NSSize::new(width, height),
            );
            let (page_width, page_height) = match held {
                Some(held) => (
                    width.max(f32::from(held.width) as f64),
                    height.max(f32::from(held.height) as f64),
                ),
                None => (width, height),
            };
            let page_frame = NSRect::new(
                NSPoint::new(0., height - page_height),
                NSSize::new(page_width, page_height),
            );
            // While held, CEF's view must not stretch with the clip: that
            // would be a new size for Chromium every frame after all.
            let mask = if held.is_some() {
                0
            } else {
                STRETCH_WITH_SUPERVIEW
            };
            let _: () = msg_send![self.page(), setAutoresizingMask: mask];
            let current: NSRect = msg_send![self.clip(), frame];
            if current != clip_frame {
                let _: () = msg_send![self.clip(), setFrame: clip_frame];
            }
            let current: NSRect = msg_send![self.page(), frame];
            if current != page_frame {
                let _: () = msg_send![self.page(), setFrame: page_frame];
            }
            self.set_holes(clip_frame, parent.size.height, holes);
        }
    }

    /// Cuts `holes` (window coordinates, top left origin) out of the clip,
    /// whose frame in gpui's view is `clip_frame`, and puts the blocker over
    /// all of them. None, or none on the page, takes them away.
    unsafe fn set_holes(
        &self,
        clip_frame: NSRect,
        parent_height: f64,
        holes: &[(Bounds<Pixels>, f32, f32)],
    ) {
        let overlaps = |frame: &NSRect| {
            frame.size.width > 0.
                && frame.size.height > 0.
                && frame.origin.x < clip_frame.origin.x + clip_frame.size.width
                && frame.origin.x + frame.size.width > clip_frame.origin.x
        };
        let page_opacity = holes.first().map_or(0., |hole| hole.2);
        let holes: Vec<(NSRect, f64)> = holes
            .iter()
            .map(|(bounds, radius, _)| {
                let width = f32::from(bounds.size.width) as f64;
                let height = f32::from(bounds.size.height) as f64;
                let frame = NSRect::new(
                    NSPoint::new(
                        f32::from(bounds.origin.x) as f64,
                        parent_height - f32::from(bounds.origin.y) as f64 - height,
                    ),
                    NSSize::new(width, height),
                );
                // Core Graphics will not have a corner wider than its side.
                (
                    frame,
                    (*radius as f64).min(width / 2.).min(height / 2.).max(0.),
                )
            })
            .filter(|(frame, _)| overlaps(frame))
            .collect();
        // What the blocker covers: all of them, in one frame.
        let around = holes.iter().map(|(frame, _)| *frame).reduce(|a, b| {
            let left = a.origin.x.min(b.origin.x);
            let bottom = a.origin.y.min(b.origin.y);
            let right = (a.origin.x + a.size.width).max(b.origin.x + b.size.width);
            let top = (a.origin.y + a.size.height).max(b.origin.y + b.size.height);
            NSRect::new(
                NSPoint::new(left, bottom),
                NSSize::new(right - left, top - bottom),
            )
        });
        let clip_layer: *mut AnyObject = msg_send![self.clip(), layer];
        let Some(clip_layer) = clip_layer.as_ref() else {
            return;
        };
        let mask = &*self.hole_mask;
        let blocker = &*self.hole_blocker;
        let Some(transaction) = AnyClass::get(c"CATransaction") else {
            return;
        };
        // Layer changes animate by default; the holes have to follow gpui's
        // frame exactly.
        let _: () = msg_send![transaction, begin];
        let _: () = msg_send![transaction, setDisableActions: Bool::YES];
        match around {
            Some(around) => {
                let bounds = NSRect::new(NSPoint::new(0., 0.), clip_frame.size);
                let outside = CGPathCreateMutable();
                CGPathAddRect(outside, std::ptr::null(), bounds);
                let inside = CGPathCreateMutable();
                for (frame, radius) in &holes {
                    let local = NSRect::new(
                        NSPoint::new(
                            frame.origin.x - clip_frame.origin.x,
                            frame.origin.y - clip_frame.origin.y,
                        ),
                        frame.size,
                    );
                    CGPathAddRoundedRect(outside, std::ptr::null(), local, *radius, *radius);
                    CGPathAddRoundedRect(inside, std::ptr::null(), local, *radius, *radius);
                }
                let _: () = msg_send![mask, setFrame: bounds];
                let _: () = msg_send![&*self.hole_outside, setFrame: bounds];
                let _: () = msg_send![&*self.hole_outside, setPath: outside as *const CGPath];
                let _: () = msg_send![&*self.hole_inside, setFrame: bounds];
                let _: () = msg_send![&*self.hole_inside, setPath: inside as *const CGPath];
                let _: () = msg_send![&*self.hole_inside, setOpacity: page_opacity];
                CGPathRelease(outside);
                CGPathRelease(inside);
                let current: *mut AnyObject = msg_send![clip_layer, mask];
                if current != self.hole_mask {
                    let _: () = msg_send![clip_layer, setMask: mask];
                }
                let _: () = msg_send![blocker, setFrame: around];
                let hidden: Bool = msg_send![self.page(), isHidden];
                let _: () = msg_send![blocker, setHidden: hidden];
            }
            None => {
                let current: *mut AnyObject = msg_send![clip_layer, mask];
                if !current.is_null() {
                    let _: () = msg_send![clip_layer, setMask: std::ptr::null_mut::<AnyObject>()];
                }
                let _: () = msg_send![blocker, setHidden: Bool::YES];
            }
        }
        let _: () = msg_send![transaction, commit];
        // RUST_LOG=input=debug: what is in gpui's view, bottom to top, and
        // what a click in the middle of the hole would land on.
        if let Some(frame) =
            around.filter(|_| log::log_enabled!(target: "input", log::Level::Debug))
        {
            let subviews: *mut AnyObject = msg_send![self.host(), subviews];
            let count: usize = msg_send![&*subviews, count];
            let name = |view: *mut AnyObject| -> String {
                if view.is_null() {
                    return "nothing".into();
                }
                let tag = if view == self.hole_blocker {
                    "blocker "
                } else if view == self.clip {
                    "clip "
                } else if view == self.host {
                    "host "
                } else {
                    ""
                };
                let class: &AnyClass = msg_send![&*view, class];
                format!("{tag}{}", class.name().to_string_lossy())
            };
            let mut views = String::new();
            for index in 0..count {
                let view: *mut AnyObject = msg_send![&*subviews, objectAtIndex: index];
                let at: NSRect = msg_send![&*view, frame];
                let hidden: Bool = msg_send![&*view, isHidden];
                views += &format!(
                    " [{} {:.0},{:.0} {:.0}x{:.0}{}]",
                    name(view),
                    at.origin.x,
                    at.origin.y,
                    at.size.width,
                    at.size.height,
                    if hidden.as_bool() { " hidden" } else { "" },
                );
            }
            let middle = NSPoint::new(
                frame.origin.x + frame.size.width / 2.,
                frame.origin.y + frame.size.height / 2.,
            );
            let above: *mut AnyObject = msg_send![self.host(), superview];
            let point: NSPoint = msg_send![self.host(), convertPoint: middle, toView: above];
            let hit: *mut AnyObject = msg_send![self.host(), hitTest: point];
            log::debug!(target: "input", "hole at {:.0}: a click lands on {}; views:{views}", frame.origin.x, name(hit));
        }
    }

    /// Takes the page out of the window, and with it our last hold on CEF's
    /// view. CEF finishes closing the browser when that goes.
    pub(crate) fn dispose(self) {
        // SAFETY: as above. This consumes the only copy left (`Shared` gave
        // it up), so nothing touches these again. `wrap` owns one reference
        // each to the clip and the blocker.
        unsafe {
            let window: *mut AnyObject = msg_send![self.page(), window];
            let _: () = msg_send![self.page(), removeFromSuperview];
            self.reclaim_keyboard(window);
            let _: () = msg_send![self.clip(), removeFromSuperview];
            let _: () = msg_send![&*self.hole_blocker, removeFromSuperview];
            let _: () = msg_send![self.clip, release];
            let _: () = msg_send![self.hole_blocker, release];
        }
    }

    /// Keeps the page out of sight (`true`) without hiding its view, or
    /// shows it again. Unlike hiding, the page lays out, loads and paints as
    /// usual underneath: this is for the moment before a new page has
    /// anything of its own to show.
    pub(crate) fn set_veiled(&self, veiled: bool) {
        let alpha: f64 = if veiled { 0. } else { 1. };
        // SAFETY: as above.
        unsafe {
            let _: () = msg_send![self.clip(), setAlphaValue: alpha];
        }
    }

    pub(crate) fn set_hidden(&self, hidden: bool) {
        // SAFETY: as above. Hiding the clip too keeps an empty clip from
        // taking clicks meant for gpui.
        unsafe {
            let _: () = msg_send![self.page(), setHidden: Bool::new(hidden)];
            let _: () = msg_send![self.clip(), setHidden: Bool::new(hidden)];
            if hidden {
                let _: () = msg_send![&*self.hole_blocker, setHidden: Bool::YES];
                let window: *mut AnyObject = msg_send![self.page(), window];
                self.reclaim_keyboard(window);
            } else {
                // A hole cut while the page was hidden left its blocker
                // hidden too, and nothing cuts it again while the sidebar
                // stays where it is. Without the blocker the page takes the
                // clicks and scrolls meant for the sidebar floating over it.
                let clip_layer: *mut AnyObject = msg_send![self.clip(), layer];
                if let Some(clip_layer) = clip_layer.as_ref() {
                    let mask: *mut AnyObject = msg_send![clip_layer, mask];
                    if !mask.is_null() {
                        let _: () = msg_send![&*self.hole_blocker, setHidden: Bool::NO];
                    }
                }
            }
        }
    }

    /// When the page goes while it has the keyboard, AppKit leaves the window
    /// itself as first responder. Keys then reach gpui's view only as key
    /// equivalents, each more than once, and gpui does not recognize the
    /// repeats, so everything typed comes out double.
    fn reclaim_keyboard(&self, window: *mut AnyObject) {
        if window.is_null() {
            return;
        }
        // SAFETY: as above. `window` came from AppKit just now.
        unsafe {
            let responder: *mut AnyObject = msg_send![window, firstResponder];
            if responder == window {
                let _: Bool = msg_send![window, makeFirstResponder: self.host];
            }
        }
    }

    /// Whether the page has the keyboard: AppKit's first responder is the
    /// page's view or one inside it, which is where Chromium takes keys.
    pub(crate) fn has_keyboard(&self) -> bool {
        let view = self.page();
        // SAFETY: as above. The first responder is asked what it is before
        // it is treated as a view.
        unsafe {
            let window: *mut AnyObject = msg_send![view, window];
            let Some(window) = window.as_ref() else {
                return false;
            };
            let responder: *mut AnyObject = msg_send![window, firstResponder];
            let (Some(responder), Some(view_class)) =
                (responder.as_ref(), AnyClass::get(c"NSView"))
            else {
                return false;
            };
            let is_view: Bool = msg_send![responder, isKindOfClass: view_class];
            if !is_view.as_bool() {
                return false;
            }
            let inside: Bool = msg_send![responder, isDescendantOf: self.page];
            inside.as_bool()
        }
    }

    /// Gives the keyboard to the page (`true`) or back to gpui's view.
    pub(crate) fn take_keyboard(&self, page: bool) {
        let view = self.page();
        // SAFETY: as above.
        unsafe {
            let window: *mut AnyObject = msg_send![view, window];
            let Some(window) = window.as_ref() else {
                return;
            };
            let responder: *mut AnyObject = if page { self.page } else { self.host };
            let _: Bool = msg_send![window, makeFirstResponder: responder];
        }
    }
}
