//! Reporting a crash, when the user chooses to after the next launch.
//!
//! Nothing is sent by itself. Report opens a new mail to us in the user's
//! mail app with the crash report attached, so they see all of it before it
//! goes, and can say what they were doing. Without Mail set up, a `mailto:`
//! link opens whatever handles mail, and the report is shown in the Finder
//! to attach by hand.

use std::path::Path;

use gpui::App;

use crate::brand;

/// Where reports go.
pub const ADDRESS: &str = "hello@browsewithorbit.com";

fn subject() -> String {
    format!(
        "{} {} crash report",
        brand::SHORT_NAME,
        env!("CARGO_PKG_VERSION")
    )
}

fn body(system: &str, attached: bool) -> String {
    let attachment = if attached {
        "The crash report is attached."
    } else {
        "There was no crash report to attach."
    };
    format!(
        "What were you doing when it happened? (Optional)\n\n\n\n\
         ---\n{attachment}\n{} {}\n{system}\n",
        brand::SHORT_NAME,
        env!("CARGO_PKG_VERSION"),
    )
}

/// Starts a report, with `report` attached if there is one.
pub fn compose(report: Option<&Path>, cx: &App) {
    let system = platform::system_description();
    let body = body(&system, report.is_some());
    if platform::compose_in_mail(ADDRESS, &subject(), &body, report) {
        return;
    }
    log::info!("no mail compose service, falling back to mailto");
    cx.open_url(&mailto(ADDRESS, &subject(), &body));
    if let Some(report) = report {
        cx.reveal_path(report);
    }
}

/// "macOS 15.1 (Build 24B83), arm64".
pub fn system_description() -> String {
    platform::system_description()
}

/// Opens a new mail to us in Mail with `attachment` attached, and says
/// whether it could. False when Mail cannot, as when it has no account.
pub fn compose_in_mail(subject: &str, body: &str, attachment: Option<&Path>) -> bool {
    platform::compose_in_mail(ADDRESS, subject, body, attachment)
}

/// A `mailto:` link with its subject and body.
pub fn mailto(address: &str, subject: &str, body: &str) -> String {
    format!(
        "mailto:{address}?subject={}&body={}",
        percent_encode(subject),
        percent_encode(body)
    )
}

/// Everything but the unreserved characters of RFC 3986, as UTF-8 bytes.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{
        ffi::{c_char, CStr, CString},
        os::unix::ffi::OsStrExt as _,
        path::Path,
    };

    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject, Bool},
    };

    /// `NSSharingServiceNameComposeEmail`.
    const COMPOSE_EMAIL: &str = "com.apple.share.Mail.compose";

    fn ns_string(text: &str) -> Option<*mut AnyObject> {
        let text = CString::new(text.replace('\0', "")).ok()?;
        // SAFETY: a class message with a C string that outlives it; the
        // result is autoreleased.
        let string: *mut AnyObject =
            unsafe { msg_send![AnyClass::get(c"NSString")?, stringWithUTF8String: text.as_ptr()] };
        (!string.is_null()).then_some(string)
    }

    fn ns_array(items: &[*mut AnyObject]) -> Option<*mut AnyObject> {
        // SAFETY: `items` are live objects; the array retains them and is
        // autoreleased.
        let array: *mut AnyObject = unsafe {
            msg_send![
                AnyClass::get(c"NSArray")?,
                arrayWithObjects: items.as_ptr(),
                count: items.len()
            ]
        };
        (!array.is_null()).then_some(array)
    }

    /// "macOS 15.1 (Build 24B83), arm64".
    pub fn system_description() -> String {
        let arch = std::env::consts::ARCH;
        let version = || -> Option<String> {
            // SAFETY: Foundation messages on the main thread; the string is
            // read before the pool drains.
            unsafe {
                let info: *mut AnyObject = msg_send![AnyClass::get(c"NSProcessInfo")?, processInfo];
                let text: *mut AnyObject = msg_send![info.as_ref()?, operatingSystemVersionString];
                let text: *const c_char = msg_send![text.as_ref()?, UTF8String];
                (!text.is_null()).then(|| CStr::from_ptr(text).to_string_lossy().into_owned())
            }
        };
        match version() {
            Some(version) => format!("macOS {version}, {arch}"),
            None => format!("macOS, {arch}"),
        }
    }

    /// Opens a new mail in Mail. False when Mail cannot, as when it has no
    /// account.
    pub fn compose_in_mail(
        address: &str,
        subject: &str,
        body: &str,
        report: Option<&Path>,
    ) -> bool {
        let compose = || -> Option<bool> {
            // SAFETY: AppKit messages on the main thread, from a click; every
            // object is checked for nil, and all are autoreleased.
            unsafe {
                let name = ns_string(COMPOSE_EMAIL)?;
                let service: *mut AnyObject =
                    msg_send![AnyClass::get(c"NSSharingService")?, sharingServiceNamed: name];
                let service = service.as_ref()?;

                let mut items = vec![ns_string(body)?];
                if let Some(report) = report {
                    let path = CString::new(report.as_os_str().as_bytes()).ok()?;
                    let path: *mut AnyObject = msg_send![
                        AnyClass::get(c"NSString")?,
                        stringWithUTF8String: path.as_ptr()
                    ];
                    let url: *mut AnyObject =
                        msg_send![AnyClass::get(c"NSURL")?, fileURLWithPath: path.as_ref()?];
                    if url.is_null() {
                        return None;
                    }
                    items.push(url);
                }
                let items = ns_array(&items)?;
                let recipients = ns_array(&[ns_string(address)?])?;

                let _: () = msg_send![service, setRecipients: recipients];
                let _: () = msg_send![service, setSubject: ns_string(subject)?];
                let can: Bool = msg_send![service, canPerformWithItems: items];
                if !can.as_bool() {
                    return Some(false);
                }
                let _: () = msg_send![service, performWithItems: items];
                Some(true)
            }
        };
        compose().unwrap_or(false)
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::path::Path;

    pub fn system_description() -> String {
        std::env::consts::OS.to_string()
    }

    pub fn compose_in_mail(_: &str, _: &str, _: &str, _: Option<&Path>) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mailto_link_keeps_its_text_whole() {
        let link = mailto("a@b.se", "Orbit 0.1 crash report", "line one\nå & ?=");
        assert_eq!(
            link,
            "mailto:a@b.se?subject=Orbit%200.1%20crash%20report\
             &body=line%20one%0A%C3%A5%20%26%20%3F%3D"
        );
    }

    #[test]
    fn the_body_says_whether_anything_is_attached_and_what_ran() {
        let with = body("macOS 15.1, arm64", true);
        assert!(with.contains("attached"));
        assert!(with.contains(env!("CARGO_PKG_VERSION")));
        assert!(with.contains("macOS 15.1, arm64"));
        assert!(body("macOS", false).contains("no crash report"));
    }
}
