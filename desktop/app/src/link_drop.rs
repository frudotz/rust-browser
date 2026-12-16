//! Links dragged onto the sidebar. gpui only listens for files, so links get
//! a view of their own, laid over the sidebar and listening for nothing else.
//!
//! The view has no use for the mouse: an `NSView` hands what it does not
//! handle to its superview, which is gpui's, as the page's overlay blocker
//! relies on too.

/// The drop area of one window.
pub use platform::LinkDropArea;

#[cfg(target_os = "macos")]
mod platform {
    use std::{cell::RefCell, collections::HashMap, ffi::CStr, sync::OnceLock};

    use gpui::Window;
    use objc2::{
        ffi::NSUInteger,
        msg_send,
        runtime::{AnyClass, AnyObject, Bool, ClassBuilder, Sel},
        sel,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    const URL_TYPE: &CStr = c"public.url";
    /// `NSDragOperationCopy`.
    const DRAG_COPY: NSUInteger = 1;
    /// `NSViewHeightSizable`.
    const FOLLOW_HEIGHT: NSUInteger = 16;

    type Handler = Box<dyn Fn(String)>;

    thread_local! {
        /// What to do with a link, by the view it landed on.
        static HANDLERS: RefCell<HashMap<usize, Handler>> = RefCell::new(HashMap::new());
    }

    extern "C-unwind" fn dragging_entered(
        _this: &AnyObject,
        _: Sel,
        _info: *mut AnyObject,
    ) -> NSUInteger {
        DRAG_COPY
    }

    extern "C-unwind" fn perform_drag(this: &AnyObject, _: Sel, info: *mut AnyObject) -> Bool {
        let url = dragged_url(info);
        let key = this as *const AnyObject as usize;
        if let Some(url) = url {
            HANDLERS.with(|handlers| {
                if let Some(handler) = handlers.borrow().get(&key) {
                    handler(url);
                }
            });
        }
        Bool::YES
    }

    /// Without this the first click on a window behind others would stop
    /// here, instead of reaching gpui as it does everywhere else.
    extern "C-unwind" fn accepts_first_mouse(
        _this: &AnyObject,
        _: Sel,
        _event: *mut AnyObject,
    ) -> Bool {
        Bool::YES
    }

    fn dragged_url(info: *mut AnyObject) -> Option<String> {
        // SAFETY: `info` is the dragging info AppKit passed in, alive for
        // this call, and each result is checked for nil.
        unsafe {
            let pasteboard: *mut AnyObject = msg_send![info.as_ref()?, draggingPasteboard];
            let kind = ns_string(URL_TYPE)?;
            let url: *mut AnyObject = msg_send![pasteboard.as_ref()?, stringForType: kind];
            let url: *const std::ffi::c_char = msg_send![url.as_ref()?, UTF8String];
            (!url.is_null()).then(|| CStr::from_ptr(url).to_string_lossy().into_owned())
        }
    }

    unsafe fn ns_string(text: &CStr) -> Option<*mut AnyObject> {
        let string: *mut AnyObject =
            msg_send![AnyClass::get(c"NSString")?, stringWithUTF8String: text.as_ptr()];
        (!string.is_null()).then_some(string)
    }

    fn view_class() -> Option<&'static AnyClass> {
        static CLASS: OnceLock<Option<&'static AnyClass>> = OnceLock::new();
        *CLASS.get_or_init(|| {
            let superclass = AnyClass::get(c"NSView")?;
            let mut builder = ClassBuilder::new(c"OrbitLinkDropView", superclass)?;
            // SAFETY: the signatures match what AppKit calls these with.
            unsafe {
                builder.add_method(
                    sel!(draggingEntered:),
                    dragging_entered as extern "C-unwind" fn(_, _, _) -> _,
                );
                builder.add_method(
                    sel!(performDragOperation:),
                    perform_drag as extern "C-unwind" fn(_, _, _) -> _,
                );
                builder.add_method(
                    sel!(acceptsFirstMouse:),
                    accepts_first_mouse as extern "C-unwind" fn(_, _, _) -> _,
                );
            }
            Some(builder.register())
        })
    }

    pub struct LinkDropArea {
        view: *mut AnyObject,
        width: f32,
    }

    impl LinkDropArea {
        /// Adds the view to `window`, at no width. `on_link` hears what is
        /// dropped, unchecked, while AppKit is in the middle of the drag.
        pub fn new(window: &Window, on_link: impl Fn(String) + 'static) -> Option<Self> {
            let handle = HasWindowHandle::window_handle(window).ok()?;
            let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
                return None;
            };
            // SAFETY: AppKit messages on the main thread. gpui's view is
            // alive, as `window` is. `alloc` leaves us a reference, which
            // `drop` gives back.
            unsafe {
                let host = handle.ns_view.as_ptr() as *const AnyObject;
                let view: *mut AnyObject = msg_send![view_class()?, alloc];
                let view: *mut AnyObject = msg_send![view, initWithFrame: NSRect::ZERO];
                let view_ref = view.as_ref()?;
                let kind = ns_string(URL_TYPE)?;
                let types: *mut AnyObject =
                    msg_send![AnyClass::get(c"NSArray")?, arrayWithObject: kind];
                let _: () = msg_send![view_ref, registerForDraggedTypes: types];
                let _: () = msg_send![view_ref, setAutoresizingMask: FOLLOW_HEIGHT];
                let _: () = msg_send![view_ref, setHidden: Bool::YES];
                let _: () = msg_send![&*host, addSubview: view_ref];
                HANDLERS.with(|handlers| {
                    handlers
                        .borrow_mut()
                        .insert(view as usize, Box::new(on_link));
                });
                Some(Self { view, width: 0. })
            }
        }

        /// Covers the leftmost `width` of the window, or nothing at zero.
        pub fn set_width(&mut self, width: f32) {
            if self.width == width {
                return;
            }
            self.width = width;
            // SAFETY: as above; we hold a reference to the view.
            unsafe {
                let view = &*self.view;
                let host: *mut AnyObject = msg_send![view, superview];
                let Some(host) = host.as_ref() else {
                    return;
                };
                let bounds: NSRect = msg_send![host, bounds];
                let frame = NSRect::new(
                    NSPoint::new(0., 0.),
                    NSSize::new(width as f64, bounds.size.height),
                );
                let _: () = msg_send![view, setFrame: frame];
                let _: () = msg_send![view, setHidden: Bool::new(width <= 0.)];
            }
        }
    }

    impl Drop for LinkDropArea {
        fn drop(&mut self) {
            HANDLERS.with(|handlers| handlers.borrow_mut().remove(&(self.view as usize)));
            // SAFETY: the reference `new` kept.
            unsafe {
                let _: () = msg_send![&*self.view, removeFromSuperview];
                let _: () = msg_send![self.view, release];
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use gpui::Window;

    pub struct LinkDropArea;

    impl LinkDropArea {
        pub fn new(_window: &Window, _on_link: impl Fn(String) + 'static) -> Option<Self> {
            Some(Self)
        }

        pub fn set_width(&mut self, _width: f32) {}
    }
}
