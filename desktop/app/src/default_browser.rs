//! Being the Mac's default browser.

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::CString;

    use objc2::{class, msg_send, runtime::AnyObject};

    #[link(name = "CoreServices", kind = "framework")]
    extern "C" {
        fn LSCopyDefaultHandlerForURLScheme(scheme: *const AnyObject) -> *mut AnyObject;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(object: *const std::ffi::c_void);
    }

    const SCHEMES: [&str; 2] = ["http", "https"];

    /// An NSString, which is also a CFString.
    fn string(text: &str) -> *mut AnyObject {
        let Ok(text) = CString::new(text) else {
            return std::ptr::null_mut();
        };
        // SAFETY: a class method with a NUL-terminated string that outlives it.
        unsafe { msg_send![class!(NSString), stringWithUTF8String: text.as_ptr()] }
    }

    fn bundle_id() -> *mut AnyObject {
        // SAFETY: plain getters on the main bundle.
        unsafe {
            let bundle: *mut AnyObject = msg_send![class!(NSBundle), mainBundle];
            match bundle.as_ref() {
                Some(bundle) => msg_send![bundle, bundleIdentifier],
                None => std::ptr::null_mut(),
            }
        }
    }

    pub fn is_default() -> bool {
        let ours = bundle_id();
        if ours.is_null() {
            return false;
        }
        SCHEMES.iter().all(|scheme| {
            // SAFETY: the strings are valid for the call, and what the Copy
            // function returns is ours to release.
            unsafe {
                let handler = LSCopyDefaultHandlerForURLScheme(string(scheme));
                let Some(handler) = handler.as_ref() else {
                    return false;
                };
                // Bundle ids are not case sensitive.
                let order: i64 = msg_send![handler, caseInsensitiveCompare: ours];
                CFRelease(std::ptr::from_ref(handler).cast());
                order == 0
            }
        })
    }
}

#[cfg(target_os = "macos")]
pub use native::is_default;

#[cfg(not(target_os = "macos"))]
pub fn is_default() -> bool {
    false
}
