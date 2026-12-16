//! Keeping one panic from ending the browser.
//!
//! Everything the application does about a page happens from the pump, which
//! the run loop calls through `extern "C"`: a panic cannot unwind out of it,
//! so the process aborts. [`guard`] catches one instead, and the event that
//! caused it is dropped. The application's panic hook has already run by
//! then, so the panic is still on record for the person to report.
//!
//! gpui cannot always carry on after a panic. One that went through gpui's
//! own update of an entity or window leaves it never running its effects
//! again: windows stop redrawing and nothing answers, a browser that looks
//! alive and cannot even be quit. So once a panic has been caught, the pump
//! checks that gpui still works, and ends the process, as the panic would
//! have, if it does not.

use std::{
    any::Any,
    cell::Cell,
    panic::{catch_unwind, AssertUnwindSafe},
};

thread_local! {
    /// A panic was caught since the pump last looked.
    static CAUGHT: Cell<bool> = const { Cell::new(false) };
}

/// Runs `part`, and if it panics, says so in the log and comes back with
/// `None` instead. `what` names what was being done, for the log.
///
/// The panic's own message is only logged at debug: it can quote whatever
/// the code had in hand, an address or a piece of a page, and the log kept
/// by default is one people send in, which must not name what they browsed.
/// `what` is logged as it is, so it has to be fixed words.
///
/// Best around the whole of one event's handling, inside the closure gpui
/// calls, and with nothing of gpui's on the stack between here and the code
/// that might panic: a panic caught here then leaves gpui as it was.
pub fn guard<R>(what: &str, part: impl FnOnce() -> R) -> Option<R> {
    match catch_unwind(AssertUnwindSafe(part)) {
        Ok(done) => Some(done),
        Err(panic) => {
            log::error!("{what} panicked, and was dropped");
            log::debug!("the panic in {what} said: {}", message(&*panic));
            CAUGHT.with(|caught| caught.set(true));
            None
        }
    }
}

/// Whether a panic was caught since this was last asked, on this thread.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn take_caught() -> bool {
    CAUGHT.with(|caught| caught.replace(false))
}

fn message(panic: &(dyn Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("(not a string)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_does_not_panic_comes_back() {
        assert_eq!(guard("adding", || 2 + 2), Some(4));
        assert!(!take_caught());
    }

    #[test]
    fn a_panic_is_caught_and_noted_once() {
        // The test's own panic message shows on stderr: the hook is the
        // process's, and tests run side by side.
        let caught = guard("indexing", || {
            let empty: Vec<u8> = Vec::new();
            empty[3]
        });
        assert_eq!(caught, None);
        assert!(take_caught());
        assert!(!take_caught());
    }

    #[test]
    fn the_panic_s_message_is_read_either_way() {
        assert_eq!(message(&"static"), "static");
        assert_eq!(message(&String::from("owned")), "owned");
        assert_eq!(message(&7), "(not a string)");
    }
}
