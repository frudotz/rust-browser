//! Updates, through Sparkle. xtask puts the framework into a signed release
//! along with the feed and public key in its Info.plist, so a dev build has
//! neither and the updater stays off. Sparkle checks the feed's signature and
//! the update's EdDSA signature itself; docs/release.md has the settings.
//!
//! The framework is loaded at runtime rather than linked, so the binary is the
//! same with or without it.
//!
//! Sparkle cannot replace an app running from a disk image or a translocated
//! copy, and says nothing when it fails to, so there the updater stays off
//! too, and Check for Updates says why and offers the move (see
//! `move_to_applications`).

use std::cell::Cell;

use base64::Engine;
use gpui::{actions, App, PromptLevel};

actions!(orbit_browser, [CheckForUpdates]);

thread_local! {
    /// Why updates are off, or None when Sparkle is running. Only the main
    /// thread starts it and asks.
    static OFF: Cell<Option<&'static str>> = const { Cell::new(Some("Updates have not started.")) };
}

/// Whether what the bundle says is enough to turn the updater on. Sparkle
/// would refuse an update signed by nothing, but it should not run half
/// configured either.
fn check_config(feed: Option<&str>, key: Option<&str>) -> Result<(), &'static str> {
    let (Some(feed), Some(key)) = (feed, key) else {
        return Err(concat!(
            "This copy of ",
            crate::brand::short_name!(),
            " was built without updates, so it does not update itself. A release from the \
             website does."
        ));
    };
    if !feed.starts_with("https://") {
        return Err("The update feed is not https.");
    }
    let key = base64::engine::general_purpose::STANDARD.decode(key);
    if key.map(|key| key.len()) != Ok(32) {
        return Err("The update key is not an EdDSA public key.");
    }
    Ok(())
}

/// Whether the app is somewhere Sparkle can replace it.
fn where_it_can_update(
    misplaced: Option<crate::move_to_applications::Misplaced>,
) -> Result<(), &'static str> {
    match misplaced {
        Some(misplaced) => Err(misplaced.update_reason()),
        None => Ok(()),
    }
}

/// Starts Sparkle if the build carries it, and says so if it does not.
pub fn start() {
    let feed = platform::info_value(c"SUFeedURL");
    let key = platform::info_value(c"SUPublicEDKey");
    let off = check_config(feed.as_deref(), key.as_deref())
        .and_then(|()| where_it_can_update(crate::move_to_applications::misplaced()))
        .and_then(|()| platform::start())
        .err();
    match off {
        Some(reason) => log::info!("updates are off: {reason}"),
        None => log::info!("updates are on"),
    }
    OFF.set(off);
}

pub fn check_for_updates(_: &CheckForUpdates, cx: &mut App) {
    let Some(reason) = OFF.get() else {
        platform::check_now();
        return;
    };
    let Some(window) = cx.active_window() else {
        return;
    };
    // Where moving is all it would take, that is offered too.
    let can_move = crate::move_to_applications::misplaced()
        .is_some_and(|misplaced| misplaced.update_reason() == reason);
    let buttons: &[&str] = if can_move {
        &["Not Now", "Move to Applications"]
    } else {
        &["OK"]
    };
    let answer = window.update(cx, |_, window, cx| {
        window.prompt(
            PromptLevel::Info,
            "Updates are off",
            Some(reason),
            buttons,
            cx,
        )
    });
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => {
            log::warn!("could not say why updates are off: {error}");
            return;
        }
    };
    if !can_move {
        drop(answer);
        return;
    }
    cx.spawn(async move |cx| {
        if answer.await == Ok(1) {
            cx.update(crate::move_to_applications::start);
        }
    })
    .detach();
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{cell::Cell, ffi::CStr, ptr};

    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject, Bool},
    };

    thread_local! {
        /// The controller lives as long as the app.
        static CONTROLLER: Cell<*mut AnyObject> = const { Cell::new(ptr::null_mut()) };
    }

    fn main_bundle() -> Option<*mut AnyObject> {
        // SAFETY: a class message with no arguments, on the main thread.
        let bundle: *mut AnyObject = unsafe { msg_send![AnyClass::get(c"NSBundle")?, mainBundle] };
        (!bundle.is_null()).then_some(bundle)
    }

    fn ns_string(text: &CStr) -> Option<*mut AnyObject> {
        // SAFETY: `text` is a valid C string for the length of the call.
        let string: *mut AnyObject =
            unsafe { msg_send![AnyClass::get(c"NSString")?, stringWithUTF8String: text.as_ptr()] };
        (!string.is_null()).then_some(string)
    }

    /// A string from the main bundle's Info.plist.
    pub fn info_value(key: &CStr) -> Option<String> {
        let key = ns_string(key)?;
        let bundle = main_bundle()?;
        // SAFETY: `key` and `bundle` were checked above, and xtask writes
        // these keys as strings, which UTF8String is valid on.
        unsafe {
            let value: *mut AnyObject = msg_send![bundle, objectForInfoDictionaryKey: key];
            let value = value.as_ref()?;
            let text: *const std::ffi::c_char = msg_send![value, UTF8String];
            (!text.is_null()).then(|| CStr::from_ptr(text).to_string_lossy().into_owned())
        }
    }

    pub fn start() -> Result<(), &'static str> {
        const MISSING: &str = "Sparkle is not in this build.";
        let bundle = main_bundle().ok_or(MISSING)?;
        let name = ns_string(c"Sparkle.framework").ok_or(MISSING)?;
        // SAFETY: all receivers were checked, the controller is created on
        // the main thread as Sparkle requires, and gpui has finished launching
        // by now. The nil delegates are allowed by its header.
        unsafe {
            let frameworks: *mut AnyObject = msg_send![bundle, privateFrameworksPath];
            let frameworks = frameworks.as_ref().ok_or(MISSING)?;
            let path: *mut AnyObject = msg_send![frameworks, stringByAppendingPathComponent: name];
            let sparkle: *mut AnyObject = msg_send![
                AnyClass::get(c"NSBundle").ok_or(MISSING)?,
                bundleWithPath: path
            ];
            let sparkle = sparkle.as_ref().ok_or(MISSING)?;
            let loaded: Bool = msg_send![sparkle, load];
            if !loaded.as_bool() {
                return Err("Sparkle could not be loaded.");
            }
            let class = AnyClass::get(c"SPUStandardUpdaterController")
                .ok_or("Sparkle could not be loaded.")?;
            let controller: *mut AnyObject = msg_send![class, alloc];
            let none: *mut AnyObject = ptr::null_mut();
            let controller: *mut AnyObject = msg_send![
                controller,
                initWithStartingUpdater: Bool::YES,
                updaterDelegate: none,
                userDriverDelegate: none
            ];
            if controller.is_null() {
                return Err("Sparkle did not start.");
            }
            CONTROLLER.set(controller);
        }
        Ok(())
    }

    pub fn check_now() {
        let controller = CONTROLLER.get();
        // SAFETY: set once by `start` and never released, and only the main
        // thread reaches this.
        if let Some(controller) = unsafe { controller.as_ref() } {
            let sender: *mut AnyObject = ptr::null_mut();
            let _: () = unsafe { msg_send![controller, checkForUpdates: sender] };
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn info_value(_key: &std::ffi::CStr) -> Option<String> {
        None
    }

    pub fn start() -> Result<(), &'static str> {
        Err("Updates only work on macOS.")
    }

    pub fn check_now() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "pfIShU4dEXqPd5ObYNfDBiQWcXozk7estwzTnF9BamQ=";

    #[test]
    fn a_dev_build_with_no_settings_stays_off_and_says_so() {
        let reason = check_config(None, None).unwrap_err();
        assert!(reason.contains("built without updates"), "{reason}");
    }

    #[test]
    fn half_a_configuration_stays_off() {
        assert!(check_config(Some("https://orbit.example/a.xml"), None).is_err());
        assert!(check_config(None, Some(KEY)).is_err());
    }

    #[test]
    fn a_feed_anyone_can_rewrite_is_refused() {
        let reason = check_config(Some("http://orbit.example/a.xml"), Some(KEY)).unwrap_err();
        assert!(reason.contains("https"), "{reason}");
    }

    #[test]
    fn the_key_has_to_be_a_real_public_key() {
        let feed = Some("https://orbit.example/a.xml");
        assert!(check_config(feed, Some("c2hvcnQ=")).is_err());
        assert!(check_config(feed, Some("not base64!")).is_err());
    }

    #[test]
    fn a_disk_image_keeps_updates_off_and_says_why() {
        use crate::move_to_applications::Misplaced;
        let reason = where_it_can_update(Some(Misplaced::DiskImage)).unwrap_err();
        assert!(reason.contains("disk image"), "{reason}");
        assert!(reason.contains("Applications"), "{reason}");
        let reason = where_it_can_update(Some(Misplaced::Translocated)).unwrap_err();
        assert!(reason.contains("Applications"), "{reason}");
        assert_eq!(where_it_can_update(None), Ok(()));
    }

    #[test]
    fn a_full_configuration_goes_ahead() {
        assert_eq!(
            check_config(Some("https://orbit.example/a.xml"), Some(KEY)),
            Ok(())
        );
    }
}
