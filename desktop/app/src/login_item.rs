//! Opening Orbit when the user logs in, through macOS's own list of login items
//! (`SMAppService.mainAppService`, macOS 13 and later). The user can change it
//! in System Settings too, so Orbit asks macOS each time and keeps no copy.
//!
//! This only works from a signed app in /Applications. An unsigned or moved
//! build is refused, and the error is shown to the user.

#[cfg(target_os = "macos")]
mod native {
    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject},
    };

    /// `SMAppServiceStatusEnabled`.
    const ENABLED: isize = 1;

    #[link(name = "ServiceManagement", kind = "framework")]
    extern "C" {}

    fn service() -> Option<&'static AnyObject> {
        // SAFETY: a class getter. The class is missing before macOS 13, and
        // `AnyClass::get` then gives None instead of crashing.
        unsafe {
            let class = AnyClass::get(c"SMAppService")?;
            let service: *mut AnyObject = msg_send![class, mainAppService];
            service.as_ref()
        }
    }

    pub fn is_on() -> bool {
        // SAFETY: a plain getter returning an NSInteger.
        service().is_some_and(|service| {
            let status: isize = unsafe { msg_send![service, status] };
            status == ENABLED
        })
    }

    pub fn set(on: bool) -> Result<(), String> {
        let service = service().ok_or("Needs macOS 13 or later.")?;
        let mut error: *mut AnyObject = std::ptr::null_mut();
        // SAFETY: both take an NSError out-pointer that lives for the call.
        let done: bool = unsafe {
            if on {
                msg_send![service, registerAndReturnError: &mut error]
            } else {
                msg_send![service, unregisterAndReturnError: &mut error]
            }
        };
        if done {
            return Ok(());
        }
        // SAFETY: an NSError's description is an NSString.
        let message = unsafe {
            error.as_ref().and_then(|error| {
                let text: *mut AnyObject = msg_send![error, localizedDescription];
                let utf8: *const std::ffi::c_char = msg_send![text.as_ref()?, UTF8String];
                Some(
                    std::ffi::CStr::from_ptr(utf8)
                        .to_string_lossy()
                        .into_owned(),
                )
            })
        };
        Err(message.unwrap_or_else(|| "macOS refused.".into()))
    }
}

#[cfg(target_os = "macos")]
pub use native::{is_on, set};

#[cfg(not(target_os = "macos"))]
pub fn is_on() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn set(_on: bool) -> Result<(), String> {
    Err("launch at login is unsupported on this platform".into())
}
