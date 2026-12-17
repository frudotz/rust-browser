//! Leaving a trace when the browser itself goes down: a panic writes a log
//! under `~/Library/Logs/Orbit Browser/` ([`crate::brand::logs_dir`]), and the
//! next launch says so.
//!
//! A native crash, in CEF say, never reaches the panic hook. macOS writes its
//! own report for those, and all that shows here is that the last run did not
//! get as far as quitting.

use std::{
    backtrace::Backtrace,
    fs,
    panic::PanicHookInfo,
    path::{Path, PathBuf},
};

use serde_json::Value;

/// Holds the name of a log nobody has been told about yet.
const UNREPORTED: &str = "unreported";

/// What macOS names the browser's own crash reports by: the executable's
/// name, then the time. The helpers' have names of their own, and their
/// crashes are a tab's, not the browser's.
const SYSTEM_REPORT_PREFIX: &str = "orbit-browser-";
/// How old a system report can be and still be about the last run.
const SYSTEM_REPORT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3 * 86_400);

fn library_dir(folder: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library").join(folder))
}

fn logs_dir() -> Option<PathBuf> {
    crate::brand::logs_dir()
}

/// Where macOS keeps its crash reports.
fn system_reports_dir() -> Option<PathBuf> {
    library_dir("Logs/DiagnosticReports")
}

/// Year, month and day of a day count from the epoch.
pub(crate) fn civil_date(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days, which counts in 400-year eras from
    // a March 1st so that leap days fall at the end of the year.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `(date, time of day)` in UTC, as digits only, to name a file with.
fn stamp(unix: u64) -> (String, String) {
    let (year, month, day) = civil_date((unix / 86_400) as i64);
    let seconds = unix % 86_400;
    (
        format!("{year:04}{month:02}{day:02}"),
        format!(
            "{:02}{:02}{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        ),
    )
}

fn log_name(unix: u64) -> String {
    let (date, time) = stamp(unix);
    format!("panic-{date}-{time}.log")
}

/// What goes in the log.
fn report(when: u64, thread: &str, location: &str, message: &str, backtrace: &str) -> String {
    let (date, time) = stamp(when);
    format!(
        "{name} {version} panicked\n\
         Time: {date}-{time} UTC\n\
         Thread: {thread}\n\
         Location: {location}\n\
         Message: {message}\n\n\
         Backtrace:\n{backtrace}\n",
        name = crate::brand::NAME,
        version = env!("CARGO_PKG_VERSION"),
    )
}

fn panic_message(info: &PanicHookInfo) -> String {
    let payload = info.payload();
    payload
        .downcast_ref::<&str>()
        .map(|message| message.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(not a string)".into())
}

fn write_log(dir: &Path, name: &str, report: &str) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join(name), report)?;
    fs::write(dir.join(UNREPORTED), name)
}

/// Writes a log for every panic, before the usual message on stderr. A panic
/// that crosses into AppKit aborts the process, so this may be the last thing
/// that runs.
pub fn install() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let now = crate::session::unix_now();
        let thread = std::thread::current();
        let text = report(
            now,
            thread.name().unwrap_or("unnamed"),
            &info
                .location()
                .map_or_else(|| "unknown".into(), ToString::to_string),
            &panic_message(info),
            &Backtrace::force_capture().to_string(),
        );
        if let Some(dir) = logs_dir() {
            if let Err(error) = write_log(&dir, &log_name(now), &text) {
                eprintln!("could not write a crash log: {error}");
            }
        }
        default_hook(info);
    }));
}

/// A log written since the last launch, if there is one. It is only reported
/// once. The file names itself, so only the name is taken from it.
fn take_unreported(dir: &Path) -> Option<PathBuf> {
    let marker = dir.join(UNREPORTED);
    let name = fs::read_to_string(&marker).ok()?;
    fs::remove_file(&marker).ok();
    let name = Path::new(name.trim()).file_name()?;
    Some(dir.join(name)).filter(|log| log.is_file())
}

/// What the first window says when the last run went badly.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub message: &'static str,
    /// The panic log, or the crash report macOS wrote.
    pub log: PathBuf,
    /// What Send sends, read from `log`. None when it could not be read,
    /// and then only the mail is offered.
    pub summary: Option<Summary>,
}

/// Whether to say anything about the last run. `clean_exit` is what its
/// session file says.
pub fn last_run_notice(clean_exit: bool) -> Option<Notice> {
    let unreported = logs_dir().and_then(|dir| take_unreported(&dir));
    let system_report = || system_reports_dir().and_then(|dir| newest_system_report(&dir));
    notice(unreported, clean_exit, system_report)
}

/// A run that ended without quitting but left no report, after a force
/// quit or a power cut, says nothing: there is nothing to send, and it was
/// most likely not a crash.
fn notice(
    panic_log: Option<PathBuf>,
    clean_exit: bool,
    system_report: impl FnOnce() -> Option<PathBuf>,
) -> Option<Notice> {
    let (log, read): (PathBuf, fn(&str) -> Option<Summary>) = match (panic_log, clean_exit) {
        (Some(log), _) => (log, Summary::from_panic_log),
        (None, false) => (system_report()?, Summary::from_system_report),
        (None, true) => return None,
    };
    let summary = fs::read_to_string(&log).ok().and_then(|text| read(&text));
    // A panic in a run that still quit was caught, and the browser carried
    // on (see `gpui_cef::guard`): it is reported all the same, but it was
    // not a crash.
    let message = match clean_exit {
        true => concat!(crate::brand::short_name!(), " ran into a problem last time"),
        false => concat!(crate::brand::short_name!(), " quit unexpectedly"),
    };
    Some(Notice {
        message,
        log,
        summary,
    })
}

/// How many frames of the crashed thread a report keeps: where it went
/// wrong, without the long tail every thread shares.
const MAX_FRAMES: usize = 16;
/// How much of any one piece of text a report keeps.
const MAX_TEXT: usize = 300;

/// What a crash report sends: where in the browser's code it went wrong,
/// and nothing about what was being browsed. Everything in it comes from the
/// browser's own code and macOS, never from a page: a panic's message is
/// left out, because it can quote whatever the code had in hand (an
/// address, a host, a file name, a piece of a page), and only the kind of
/// panic it was goes, as one of a few fixed words. Addresses and the home
/// folder's name are still taken out of what came as text, in case.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Summary {
    /// `panic`, or macOS's exception type, like `EXC_BAD_ACCESS`.
    pub kind: String,
    /// More of the exception, like `SIGSEGV`, or the panic's file and line.
    pub detail: String,
    /// What kind of panic it was, from [`panic_cause`].
    pub cause: Option<&'static str>,
    /// The crashed thread, innermost first: `image+0xoffset`, with a symbol
    /// where there is one.
    pub frames: Vec<String>,
    /// The images those frames are in, with the UUIDs that find their
    /// symbols: `name uuid`.
    pub images: Vec<String>,
}

impl Summary {
    /// From the log the panic hook writes (see [`report`]).
    fn from_panic_log(text: &str) -> Option<Self> {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|value| scrub(value.trim()))
        };
        let location = source_line(&field("Location: ")?);
        let backtrace = text.split_once("Backtrace:\n").map_or("", |(_, rest)| rest);
        // Rust's backtrace has `N: symbol` lines, each followed by an
        // `at path:line` one, which names files on the build machine.
        let frames = backtrace
            .lines()
            .filter_map(|line| {
                let (number, symbol) = line.trim().split_once(": ")?;
                number.parse::<u32>().ok()?;
                Some(scrub(symbol))
            })
            .filter(|symbol| !is_panic_machinery(symbol))
            .take(MAX_FRAMES)
            .collect();
        Some(Self {
            kind: "panic".into(),
            detail: location,
            cause: text
                .lines()
                .find_map(|line| line.strip_prefix("Message: "))
                .map(panic_cause),
            frames,
            images: Vec::new(),
        })
    }

    /// From the `.ips` file macOS writes: a line of JSON about the report,
    /// then the report as JSON.
    fn from_system_report(text: &str) -> Option<Self> {
        let (_, body) = text.split_once('\n')?;
        let report: Value = serde_json::from_str(body).ok()?;
        let exception = &report["exception"];
        let kind = exception["type"].as_str()?.to_string();
        let detail = [exception["signal"].as_str(), exception["subtype"].as_str()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let threads = report["threads"].as_array()?;
        let crashed = report["faultingThread"]
            .as_u64()
            .and_then(|index| threads.get(index as usize))
            .or_else(|| threads.iter().find(|thread| thread["triggered"] == true))?;
        let used = report["usedImages"].as_array().cloned().unwrap_or_default();
        let image_name = |index: usize| {
            used.get(index)
                .and_then(|image| image["name"].as_str())
                .unwrap_or("?")
                .to_string()
        };
        let mut images = Vec::new();
        let frames = crashed["frames"]
            .as_array()?
            .iter()
            .take(MAX_FRAMES)
            .map(|frame| {
                let index = frame["imageIndex"].as_u64().unwrap_or(u64::MAX) as usize;
                let offset = frame["imageOffset"].as_u64().unwrap_or(0);
                if let Some(image) = used.get(index) {
                    let entry = format!(
                        "{} {}",
                        image["name"].as_str().unwrap_or("?"),
                        image["uuid"].as_str().unwrap_or("?")
                    );
                    if !images.contains(&entry) {
                        images.push(entry);
                    }
                }
                let symbol = frame["symbol"].as_str().map(scrub);
                match symbol {
                    Some(symbol) => format!("{}+0x{offset:x} {symbol}", image_name(index)),
                    None => format!("{}+0x{offset:x}", image_name(index)),
                }
            })
            .collect();
        Some(Self {
            kind,
            detail: scrub(&detail),
            cause: None,
            frames,
            images,
        })
    }

    /// The event's properties.
    pub fn to_properties(&self) -> serde_json::Map<String, Value> {
        let mut properties = serde_json::Map::new();
        properties.insert("crash_kind".into(), self.kind.clone().into());
        properties.insert("crash_detail".into(), self.detail.clone().into());
        if let Some(cause) = self.cause {
            properties.insert("crash_cause".into(), cause.into());
        }
        properties.insert("crash_frames".into(), self.frames.clone().into());
        properties.insert("crash_images".into(), self.images.clone().into());
        properties
    }

    /// One line for the card about what was sent.
    pub fn headline(&self) -> String {
        match (self.kind.as_str(), self.frames.first()) {
            ("panic", _) => format!("a panic at {}", self.detail),
            (kind, Some(frame)) => {
                let image = frame.split('+').next().unwrap_or(frame);
                format!("{kind} in {image}")
            }
            (kind, None) => kind.to_string(),
        }
    }
}

/// `file:line` of a panic's `file:line:column`: where, and no more.
fn source_line(location: &str) -> String {
    let mut parts = location.rsplitn(3, ':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(column), Some(line), Some(file))
            if [column, line].iter().all(|n| n.parse::<u32>().is_ok()) =>
        {
            format!("{file}:{line}")
        }
        _ => location.to_string(),
    }
}

/// The kind of panic a message tells of, as one of a few fixed words, so
/// nothing the message quotes goes with it. The messages are the standard
/// library's own; anything else, `expect`'s and our own, is `other`.
fn panic_cause(message: &str) -> &'static str {
    let message = message.trim();
    let starts = |prefix: &str| message.starts_with(prefix);
    if starts("called `Option::unwrap()` on a `None` value") {
        "unwrap on None"
    } else if starts("called `Result::unwrap()` on an `Err` value") {
        "unwrap on Err"
    } else if starts("index out of bounds") {
        "index out of bounds"
    } else if starts("byte index") || message.contains("is not a char boundary") {
        "string slice"
    } else if starts("range start index") || starts("range end index") || starts("slice index") {
        "slice range"
    } else if starts("attempt to") {
        "arithmetic overflow"
    } else if message.contains("already borrowed") || message.contains("already mutably borrowed") {
        "RefCell borrow"
    } else if starts("assertion") {
        "assertion"
    } else if starts("internal error: entered unreachable code") {
        "unreachable"
    } else if starts("not yet implemented") || starts("not implemented") {
        "not implemented"
    } else {
        "other"
    }
}

/// The frames every panic starts with, which say nothing about where.
fn is_panic_machinery(symbol: &str) -> bool {
    [
        "std::",
        "core::",
        "rust_begin_unwind",
        "__rust",
        "<alloc::boxed::Box",
    ]
    .iter()
    .any(|prefix| symbol.starts_with(prefix))
        || symbol.contains("crash::install")
}

/// Text from a crash with what could say something about the person taken
/// out: web addresses, and the home folder's name in paths.
fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, word) in text.split(' ').enumerate() {
        if index > 0 {
            out.push(' ');
        }
        if word.contains("://") {
            out.push_str("<address>");
        } else if let Some(rest) = word.find("/Users/").map(|at| &word[at + "/Users/".len()..]) {
            let after_name = rest.find('/').map_or("", |slash| &rest[slash..]);
            out.push('~');
            out.push_str(after_name);
        } else {
            out.push_str(word);
        }
    }
    if out.chars().count() > MAX_TEXT {
        out = out.chars().take(MAX_TEXT).collect::<String>() + "…";
    }
    out
}

/// The newest report macOS wrote about the browser in the last few days.
fn newest_system_report(dir: &Path) -> Option<PathBuf> {
    let now = std::time::SystemTime::now();
    let entries = fs::read_dir(dir).ok()?.filter_map(|entry| {
        let entry = entry.ok()?;
        let modified = entry.metadata().ok()?.modified().ok()?;
        let age = now.duration_since(modified).unwrap_or_default();
        Some((entry.file_name().to_string_lossy().into_owned(), age))
    });
    pick_system_report(entries).map(|name| dir.join(name))
}

/// Of `(file name, age)`, the youngest of the browser's own crash reports
/// that is recent enough.
fn pick_system_report(
    entries: impl IntoIterator<Item = (String, std::time::Duration)>,
) -> Option<String> {
    entries
        .into_iter()
        .filter(|(name, age)| {
            name.starts_with(SYSTEM_REPORT_PREFIX)
                && name.ends_with(".ips")
                && *age <= SYSTEM_REPORT_MAX_AGE
        })
        .min_by_key(|(_, age)| *age)
        .map(|(name, _)| name)
}

/// The one thing left to do when Orbit cannot start: say so and go. There may
/// be no window to say it in, and gpui may not be in a state to open one.
pub fn fail_to_start(detail: &str) -> ! {
    log::error!("could not start: {detail}");
    eprintln!("could not start: {detail}");
    #[cfg(target_os = "macos")]
    {
        let script = concat!(
            "display alert \"",
            crate::brand::name!(),
            " could not start\" message \"Details are in Library/Logs/",
            crate::brand::name!(),
            " in your home folder.\" as critical"
        );
        if let Err(error) = std::process::Command::new("osascript")
            .args(["-e", script])
            .status()
        {
            log::warn!("could not show the startup error: {error}");
        }
    }
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_come_out_right_around_the_awkward_days() {
        assert_eq!(civil_date(0), (1970, 1, 1));
        // 2024 was a leap year.
        assert_eq!(civil_date(19_782), (2024, 2, 29));
        assert_eq!(civil_date(19_783), (2024, 3, 1));
        assert_eq!(civil_date(20_088), (2024, 12, 31));
        assert_eq!(civil_date(20_089), (2025, 1, 1));
    }

    #[test]
    fn a_log_is_named_for_when_it_happened() {
        // 2026-11-01 16:11:05 UTC.
        assert_eq!(log_name(1_793_549_465), "panic-20261101-161105.log");
    }

    #[test]
    fn a_report_says_what_went_wrong_and_where() {
        let text = report(0, "main", "app/src/main.rs:55:6", "boom", "0: main");
        assert!(text.contains(env!("CARGO_PKG_VERSION")));
        assert!(text.contains("Thread: main"));
        assert!(text.contains("Location: app/src/main.rs:55:6"));
        assert!(text.contains("Message: boom"));
        assert!(text.contains("0: main"));
    }

    #[test]
    fn a_panic_is_reported_on_the_next_launch_only() {
        let dir = std::env::temp_dir().join(format!("orbit-crash-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        write_log(&dir, "panic-x.log", "text").unwrap();

        assert_eq!(take_unreported(&dir), Some(dir.join("panic-x.log")));
        assert_eq!(take_unreported(&dir), None);
        assert_eq!(fs::read_to_string(dir.join("panic-x.log")).unwrap(), "text");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_marker_cannot_point_out_of_the_logs_folder() {
        let dir = std::env::temp_dir().join(format!("orbit-crash-up-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(UNREPORTED), "../../etc/hosts").unwrap();
        assert_eq!(take_unreported(&dir), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_clean_exit_with_no_panic_says_nothing() {
        assert_eq!(notice(None, true, || None), None);
    }

    #[test]
    fn a_force_quit_with_no_report_says_nothing() {
        assert_eq!(notice(None, false, || None), None);
    }

    #[test]
    fn a_panic_log_is_what_gets_sent_when_there_is_one() {
        let log = PathBuf::from("/logs/panic.log");
        let shown = notice(Some(log.clone()), false, || Some("/reports/x.ips".into())).unwrap();
        assert_eq!(shown.log, log);
    }

    #[test]
    fn a_panic_that_was_caught_is_not_called_a_crash() {
        let log = PathBuf::from("/logs/panic.log");
        let caught = notice(Some(log.clone()), true, || None).unwrap();
        let crashed = notice(Some(log), false, || None).unwrap();
        assert!(!caught.message.contains("quit"));
        assert!(crashed.message.contains("quit unexpectedly"));
    }

    #[test]
    fn dying_without_a_panic_sends_what_macos_wrote() {
        let report = PathBuf::from("/reports/orbit-browser-2026-11-25-101112.ips");
        let shown = notice(None, false, || Some(report.clone())).unwrap();
        assert_eq!(shown.log, report);
    }

    #[test]
    fn a_panic_is_summed_up_without_the_build_machines_paths() {
        let text = report(
            0,
            "main",
            "app/src/browser.rs:12:5",
            "could not load https://secret.example/inbox?id=1",
            "   0: std::panicking::begin_panic\n             at /rustc/abc/library/std/src/panicking.rs:1\n   \
             1: orbit_browser::browser::BrowserWindow::open\n             at /Users/emil/orbit/app/src/browser.rs:12:5\n",
        );
        let summary = Summary::from_panic_log(&text).unwrap();
        assert_eq!(summary.kind, "panic");
        assert_eq!(summary.detail, "app/src/browser.rs:12");
        assert_eq!(summary.cause, Some("other"));
        assert_eq!(
            summary.frames,
            ["orbit_browser::browser::BrowserWindow::open"]
        );
        assert!(!format!("{summary:?}").contains("emil"));
        assert!(!format!("{summary:?}").contains("secret"));
    }

    #[test]
    fn no_word_of_a_panics_message_is_sent() {
        // What slipped past scrubbing words with `://` in them: a host on
        // its own, a URL printed with Debug, a file name, a user name with a
        // space in it, and the text a bad string slice quotes.
        for message in [
            "could not reach secret.example",
            "Url { scheme: \"https\", host: Some(Domain(\"secret.example\")) }",
            "no such file: Tax return 2026.pdf",
            "open /Users/First Last/Documents/secret.txt",
            "byte index 3 is not a char boundary; it is inside 'é' of `my secret search`",
        ] {
            let text = report(0, "main", "app/src/a.rs:1:2", message, "");
            let summary = Summary::from_panic_log(&text).unwrap();
            let sent = serde_json::Value::Object(summary.to_properties()).to_string();
            for word in ["secret", "Tax", "First", "Last"] {
                assert!(!sent.contains(word), "{message}: {sent}");
            }
        }
    }

    #[test]
    fn a_panic_is_sent_as_where_and_what_kind() {
        let text = report(
            0,
            "main",
            "app/src/tabs.rs:40:17",
            "called `Option::unwrap()` on a `None` value",
            "",
        );
        let properties = Summary::from_panic_log(&text).unwrap().to_properties();
        let mut keys: Vec<_> = properties.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "crash_cause",
                "crash_detail",
                "crash_frames",
                "crash_images",
                "crash_kind"
            ]
        );
        assert_eq!(properties["crash_detail"], "app/src/tabs.rs:40");
        assert_eq!(properties["crash_cause"], "unwrap on None");
    }

    #[test]
    fn panics_are_told_apart_by_the_standard_librarys_words() {
        for (message, cause) in [
            (
                "called `Result::unwrap()` on an `Err` value: Os { code: 2 }",
                "unwrap on Err",
            ),
            (
                "index out of bounds: the len is 3 but the index is 7",
                "index out of bounds",
            ),
            ("byte index 4 is out of bounds of `abc`", "string slice"),
            (
                "range end index 9 out of range for slice of length 2",
                "slice range",
            ),
            ("attempt to subtract with overflow", "arithmetic overflow"),
            ("already borrowed: BorrowMutError", "RefCell borrow"),
            ("RefCell already mutably borrowed", "RefCell borrow"),
            ("assertion `left == right` failed", "assertion"),
            (
                "internal error: entered unreachable code: tab 4",
                "unreachable",
            ),
            ("no window for https://a.test", "other"),
        ] {
            assert_eq!(panic_cause(message), cause, "{message}");
        }
    }

    #[test]
    fn a_location_keeps_its_file_and_line() {
        assert_eq!(source_line("app/src/main.rs:55:6"), "app/src/main.rs:55");
        assert_eq!(source_line("unknown"), "unknown");
    }

    #[test]
    fn a_macos_report_gives_the_crashed_threads_frames_and_their_images() {
        let body = serde_json::json!({
            "exception": { "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV" },
            "faultingThread": 1,
            "threads": [
                { "frames": [ { "imageIndex": 0, "imageOffset": 1 } ] },
                { "triggered": true, "frames": [
                    { "imageIndex": 1, "imageOffset": 4096 },
                    { "imageIndex": 0, "imageOffset": 255, "symbol": "main" }
                ] }
            ],
            "usedImages": [
                { "name": "orbit-browser", "uuid": "AAAA" },
                { "name": "Chromium Embedded Framework", "uuid": "BBBB" }
            ],
            "asi": { "CoreFoundation": ["/Users/emil/Documents/secret.txt"] }
        });
        let text = format!("{{\"app_name\":\"orbit-browser\"}}\n{body}");
        let summary = Summary::from_system_report(&text).unwrap();
        assert_eq!(summary.kind, "EXC_BAD_ACCESS");
        assert_eq!(summary.detail, "SIGSEGV");
        assert_eq!(
            summary.frames,
            [
                "Chromium Embedded Framework+0x1000",
                "orbit-browser+0xff main"
            ]
        );
        assert_eq!(
            summary.images,
            ["Chromium Embedded Framework BBBB", "orbit-browser AAAA"]
        );
        assert_eq!(
            summary.headline(),
            "EXC_BAD_ACCESS in Chromium Embedded Framework"
        );
        assert!(!format!("{summary:?}").contains("secret"));
    }

    #[test]
    fn scrubbing_takes_out_addresses_and_the_home_folders_name() {
        assert_eq!(
            scrub("open /Users/emil/Downloads/a.pdf from https://x.se/a b"),
            "open ~/Downloads/a.pdf from <address> b"
        );
    }

    #[test]
    fn the_newest_recent_report_of_the_browser_itself_is_picked() {
        let hours = |h: u64| std::time::Duration::from_secs(h * 3600);
        let picked = pick_system_report([
            ("orbit-browser-2026-11-24-090000.ips".to_string(), hours(30)),
            ("orbit-browser-2026-11-25-101112.ips".to_string(), hours(2)),
            // A helper's: a tab's crash, not the browser's.
            (
                "orbit-browser Helper (Renderer)-2026-11-25-110000.ips".to_string(),
                hours(1),
            ),
            ("Safari-2026-11-25-120000.ips".to_string(), hours(0)),
            ("orbit-browser-2026-11-25-101112.diag".to_string(), hours(0)),
        ]);
        assert_eq!(
            picked.as_deref(),
            Some("orbit-browser-2026-11-25-101112.ips")
        );
    }

    #[test]
    fn an_old_report_is_not_about_the_last_run() {
        let week = std::time::Duration::from_secs(7 * 86_400);
        assert_eq!(
            pick_system_report([("orbit-browser-x.ips".to_string(), week)]),
            None
        );
    }
}
