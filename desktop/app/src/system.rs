//! What Orbit asks of macOS itself.

use gpui::App;

/// Asks macOS to send web links to Orbit. macOS shows its own confirmation,
/// so it can take a moment, and is not done from the main thread.
pub fn make_default_browser(cx: &App) {
    cx.background_executor()
        .spawn(async {
            for scheme in [c"http", c"https"] {
                if let Err(error) = platform::set_default_handler(scheme) {
                    log::error!(
                        "could not make {} the default browser: {error}",
                        crate::brand::SHORT_NAME
                    );
                }
            }
        })
        .detach();
}

/// The name of the app that opens `url`, if one does.
pub fn app_for_url(url: &str) -> Option<String> {
    platform::app_for_url(url)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{
        ffi::{c_char, c_void, CStr, CString},
        ptr,
    };

    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject},
    };

    const UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFBundleGetMainBundle() -> *const c_void;
        fn CFBundleGetIdentifier(bundle: *const c_void) -> *const c_void;
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFRelease(value: *const c_void);
    }

    #[link(name = "CoreServices", kind = "framework")]
    extern "C" {
        fn LSSetDefaultHandlerForURLScheme(scheme: *const c_void, handler: *const c_void) -> i32;
    }

    pub fn set_default_handler(scheme: &CStr) -> Result<(), String> {
        // SAFETY: the bundle and its identifier belong to the process and are
        // not released here; the scheme is ours and released once used.
        // Outside a bundle there is no identifier, and macOS has nothing to
        // register, so that stops here.
        unsafe {
            let identifier = CFBundleGetIdentifier(CFBundleGetMainBundle());
            if identifier.is_null() {
                return Err("missing bundle identifier".into());
            }
            let scheme = CFStringCreateWithCString(ptr::null(), scheme.as_ptr(), UTF8);
            if scheme.is_null() {
                return Err("failed to create CFString".into());
            }
            let status = LSSetDefaultHandlerForURLScheme(scheme, identifier);
            CFRelease(scheme);
            if status == 0 {
                Ok(())
            } else {
                Err(format!("status {status}"))
            }
        }
    }

    pub fn app_for_url(url: &str) -> Option<String> {
        let url = CString::new(url).ok()?;
        // SAFETY: AppKit and Foundation class messages on the main thread;
        // each result is checked for nil, and the strings are autoreleased
        // by the run loop's pool.
        unsafe {
            let text: *mut AnyObject = msg_send![
                AnyClass::get(c"NSString")?,
                stringWithUTF8String: url.as_ptr()
            ];
            let url: *mut AnyObject =
                msg_send![AnyClass::get(c"NSURL")?, URLWithString: text.as_ref()?];
            let workspace: *mut AnyObject =
                msg_send![AnyClass::get(c"NSWorkspace")?, sharedWorkspace];
            let app: *mut AnyObject =
                msg_send![workspace.as_ref()?, URLForApplicationToOpenURL: url.as_ref()?];
            let path: *mut AnyObject = msg_send![app.as_ref()?, path];
            let files: *mut AnyObject = msg_send![AnyClass::get(c"NSFileManager")?, defaultManager];
            let name: *mut AnyObject =
                msg_send![files.as_ref()?, displayNameAtPath: path.as_ref()?];
            let name: *const c_char = msg_send![name.as_ref()?, UTF8String];
            let name = CStr::from_ptr(name).to_string_lossy();
            Some(name.trim_end_matches(".app").to_string())
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::ffi::CStr;

    pub fn set_default_handler(_scheme: &CStr) -> Result<(), String> {
        Err("setting default browser is unsupported on this platform".into())
    }

    pub fn app_for_url(_url: &str) -> Option<String> {
        None
    }
}
