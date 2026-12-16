//! The one place that decides whether development hooks work.
//!
//! `ORBIT_DEV_*`, `ORBIT_DEBUG_PORT` and the rest let whoever starts the
//! process drive it: open a DevTools port, install an extension, grant a page
//! the camera. In a signed release that would hand anyone who can launch the
//! app its Keychain-protected profile, since the Keychain trusts the
//! signature, not who launched it. So a signed release ignores them, along
//! with the Chromium switches on its own command line (see
//! `RuntimeOptions::ignore_command_line`). Dev and ad-hoc builds keep them:
//! the smoke test and day-to-day work depend on them.
//!
//! `RUST_LOG` is not a hook and stays on. `GPUI_CEF_LOG` is one: it says
//! where CEF writes its log, which in a signed release would let whoever
//! launches the app have it write wherever they like.

use std::{env::VarError, ffi::OsString};

/// Set by `xtask release --signed`, and only there.
const SIGNED_RELEASE: bool = option_env!("ORBIT_SIGNED_RELEASE").is_some();

/// What a signed release ignores in its environment, for the warning that it
/// did. Everything [`var`] and [`var_os`] are asked for is one of these.
const HOOK_PREFIXES: &[&str] = &["ORBIT_DEV_", "GPUI_CEF_"];
const HOOKS: &[&str] = &[
    "ORBIT_DEBUG_PORT",
    "ORBIT_DOWNLOAD_DIR",
    "ORBIT_OSR",
    "ORBIT_CPU_FRAMES",
];

/// Whether this build honours development hooks: dev and ad-hoc builds do, a
/// signed release does not.
pub fn hooks_allowed() -> bool {
    allowed_in(SIGNED_RELEASE)
}

fn allowed_in(signed_release: bool) -> bool {
    !signed_release
}

/// `std::env::var` for a development hook: as if it were not set in a
/// signed release.
pub fn var(name: &str) -> Result<String, VarError> {
    gated(hooks_allowed(), || std::env::var(name)).unwrap_or(Err(VarError::NotPresent))
}

/// `std::env::var_os` for a development hook. See [`var`].
pub fn var_os(name: &str) -> Option<OsString> {
    gated(hooks_allowed(), || std::env::var_os(name)).flatten()
}

/// Reads with `read` only where hooks are allowed, so a signed release does
/// not even look.
fn gated<T>(allowed: bool, read: impl FnOnce() -> T) -> Option<T> {
    allowed.then(read)
}

/// Says in the log that a signed release ignored hooks someone set, so a
/// developer running one is not left wondering.
pub fn warn_if_ignored() {
    if hooks_allowed() {
        return;
    }
    let ignored = ignored(std::env::vars_os().filter_map(|(name, _)| name.into_string().ok()));
    if !ignored.is_empty() {
        log::warn!(
            "a signed release ignores development settings: {}",
            ignored.join(", ")
        );
    }
}

fn is_hook(name: &str) -> bool {
    HOOKS.contains(&name) || HOOK_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn ignored(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut ignored: Vec<String> = names.filter(|name| is_hook(name)).collect();
    ignored.sort();
    ignored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_signed_release_refuses_hooks() {
        assert!(allowed_in(false));
        assert!(!allowed_in(true));
    }

    #[test]
    fn a_refused_hook_is_never_read() {
        let mut read = false;
        assert_eq!(gated(false, || read = true), None);
        assert!(!read);
        assert_eq!(gated(true, || 9229), Some(9229));
    }

    #[test]
    fn this_test_build_is_not_a_signed_release() {
        // The smoke test and `cargo test` both rely on this.
        assert!(hooks_allowed());
    }

    #[test]
    fn hooks_are_told_from_what_is_not_one() {
        for name in [
            "ORBIT_DEV_CALL",
            "ORBIT_DEBUG_PORT",
            "ORBIT_DOWNLOAD_DIR",
            "GPUI_CEF_NO_SANDBOX",
            "GPUI_CEF_FAKE_MEDIA",
            "GPUI_CEF_INPUT_TRACE",
            "GPUI_CEF_LOG",
        ] {
            assert!(is_hook(name), "{name}");
        }
        for name in ["RUST_LOG", "HOME", "ORBIT_DEBUG_PORTS_X"] {
            assert!(!is_hook(name), "{name}");
        }
        let names = ["RUST_LOG", "ORBIT_DEV_CALL", "ORBIT_DEBUG_PORT", "HOME"];
        assert_eq!(
            ignored(names.iter().map(|name| name.to_string())),
            ["ORBIT_DEBUG_PORT", "ORBIT_DEV_CALL"]
        );
    }
}
