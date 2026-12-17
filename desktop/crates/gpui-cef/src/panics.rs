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
    cell::{Cell, RefCell},
    panic::{catch_unwind, AssertUnwindSafe, PanicHookInfo},
    sync::Once,
};

thread_local! {
    /// A panic was caught since the pump last looked.
    static CAUGHT: Cell<bool> = const { Cell::new(false) };
    /// The message and location of the panic caught since the pump last
    /// looked, recorded by the panic hook before `guard` returns.
    static CAUGHT_PANIC: RefCell<Option<PanicRecord>> = const { RefCell::new(None) };
    /// The most recent panic seen by the panic hook on this thread.
    static LAST_PANIC: RefCell<Option<PanicRecord>> = const { RefCell::new(None) };
}

/// What a caught panic said and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PanicRecord {
    pub(crate) message: String,
    pub(crate) location: String,
}

impl PanicRecord {
    pub(crate) fn describe(&self) -> String {
        let location = if self.location.is_empty() {
            "unknown location"
        } else {
            &self.location
        };
        format!("{}: {}", location, self.message)
    }
}

/// Wraps the process's panic hook once so caught panics can report their
/// message and source location. The previous hook still runs unchanged.
fn ensure_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            record_panic(info);
            previous(info);
        }));
    });
}

fn record_panic(info: &PanicHookInfo<'_>) {
    let record = PanicRecord {
        message: payload_message(info.payload()),
        location: info
            .location()
            .map_or_else(|| "unknown".into(), ToString::to_string),
    };
    LAST_PANIC.with(|last| *last.borrow_mut() = Some(record));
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
    ensure_hook();
    match catch_unwind(AssertUnwindSafe(part)) {
        Ok(done) => Some(done),
        Err(panic) => {
            let record = LAST_PANIC
                .with(|last| last.borrow_mut().take())
                .unwrap_or_else(|| PanicRecord {
                    message: message(&*panic).to_string(),
                    location: "unknown".into(),
                });
            log::error!("{what} panicked, and was dropped");
            log::debug!("the panic in {what} said: {}", record.describe());
            CAUGHT.with(|caught| caught.set(true));
            CAUGHT_PANIC.with(|caught| *caught.borrow_mut() = Some(record));
            None
        }
    }
}

/// Whether a panic was caught since this was last asked, on this thread.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn take_caught() -> bool {
    CAUGHT.with(|caught| caught.replace(false))
}

/// The message and location of the panic caught since the pump last looked.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn take_panic() -> Option<PanicRecord> {
    CAUGHT_PANIC.with(|caught| caught.borrow_mut().take())
}

fn payload_message(panic: &(dyn Any + Send)) -> String {
    message(panic).to_string()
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

    #[test]
    fn a_formatted_panic_names_its_location_and_message() {
        let record = PanicRecord {
            message: "already borrowed".into(),
            location: "shared.rs:419:13".into(),
        };
        assert_eq!(record.describe(), "shared.rs:419:13: already borrowed");

        let unknown = PanicRecord {
            message: "boom".into(),
            location: String::new(),
        };
        assert_eq!(unknown.describe(), "unknown location: boom");
    }

    #[test]
    fn a_caught_panic_remembers_its_message_and_location() {
        let caught = guard("testing", || panic!("test panic"));
        assert_eq!(caught, None);
        assert!(take_caught());
        let record = take_panic().expect("a caught panic should be recorded");
        assert_eq!(record.message, "test panic");
        assert!(record.location.contains("panics.rs"), "{record:?}");
        assert!(take_panic().is_none());
    }
}
