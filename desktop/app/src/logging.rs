//! The app's log, kept in a file under `~/Library/Logs/<name>/` so that a
//! beta tester has something to send when something goes wrong (Help › Send
//! Feedback attaches it). Dev builds write it to stderr as well.
//!
//! Testers mail this file to us, so nothing at info level or above may name
//! what someone browsed: no full addresses, page titles or form contents.
//! Those go to `log::debug!`, which the file only has when `RUST_LOG` asks.
//!
//! The file starts over at about 5 MB, keeping the one before beside it, so
//! the log never takes more than about 10 MB.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use crate::brand;

/// How big the log gets before it starts over.
const CAP: u64 = 5 * 1024 * 1024;

/// What is logged when `RUST_LOG` says nothing: the browser's own crates at
/// info, everyone else's only when something is wrong.
const DEFAULT_FILTER: &str = "warn,orbit_browser=info,gpui_cef=info,orbit_agent=info";

/// Whether this is a signed release, which keeps stderr quiet.
const SIGNED_RELEASE: bool = option_env!("ORBIT_SIGNED_RELEASE").is_some();

fn current_in(dir: &Path) -> PathBuf {
    dir.join(concat!(brand::name!(), ".log"))
}

fn previous_in(dir: &Path) -> PathBuf {
    dir.join(concat!(brand::name!(), ".old.log"))
}

/// The log of this run and those before it, if there is a logs folder.
pub fn current_file() -> Option<PathBuf> {
    brand::logs_dir().map(|dir| current_in(&dir))
}

/// The log written before the current one started over, if there is one.
pub fn previous_file() -> Option<PathBuf> {
    brand::logs_dir().map(|dir| previous_in(&dir))
}

/// What there was to say before the log was open, and whether it is open
/// yet. The folders of the old name move before anything makes the new ones,
/// the log's own among them, so that move cannot log as it goes.
static EARLY: Mutex<Option<Vec<(log::Level, String)>>> = Mutex::new(Some(Vec::new()));

/// Logs `message`, now or, before [`init`], as soon as the log is open.
pub fn early(level: log::Level, message: String) {
    let mut early = EARLY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match early.as_mut() {
        Some(waiting) => waiting.push((level, message)),
        None => log::log!(level, "{message}"),
    }
}

/// Starts logging: to the file, and to stderr in a dev build. Without a
/// logs folder it falls back to stderr alone. The first line says what is
/// running, so each launch in the file starts with it.
///
/// This makes the logs folder, so it comes after
/// `brand::move_folders_from_old_name`, which moves nothing to where a
/// folder already is.
pub fn init() {
    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(DEFAULT_FILTER));
    // Microsecond timestamps: frame timing is what the logs are mostly for
    // during development.
    builder.format_timestamp_micros();
    let file = brand::logs_dir().and_then(|dir| match LogFile::open(&dir, CAP, !SIGNED_RELEASE) {
        Ok(file) => Some(file),
        Err(error) => {
            eprintln!("could not open the log in {}: {error}", dir.display());
            None
        }
    });
    if let Some(file) = file {
        builder
            .write_style(env_logger::WriteStyle::Never)
            .target(env_logger::Target::Pipe(Box::new(file)));
    }
    builder.init();
    // In a pool of its own: nothing has made one this early, and asking
    // Foundation for the macOS version leaves objects to release.
    #[cfg(target_os = "macos")]
    let system = objc2::rc::autoreleasepool(|_| system());
    #[cfg(not(target_os = "macos"))]
    let system = system();
    log::info!("{}", launch_line(&system));
    let waiting = EARLY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    for (level, message) in waiting.into_iter().flatten() {
        log::log!(level, "{message}");
    }
}

/// What a launch says first: what is running, and on what.
fn launch_line(system: &str) -> String {
    let (cef, chromium) = gpui_cef::engine_version().unwrap_or(("unknown", "unknown"));
    format!(
        "starting {} {} (CEF {cef}, Chromium {chromium}) on {system}",
        brand::NAME,
        env!("CARGO_PKG_VERSION"),
    )
}

/// The Mac this runs on: "macOS 15.1 (Build 24B83), arm64, Apple M2 Pro".
pub fn system() -> String {
    let mut system = crate::crash_report::system_description();
    if let Some(cpu) = platform::cpu() {
        system.push_str(", ");
        system.push_str(&cpu);
    }
    if platform::under_rosetta() {
        system.push_str(", under Rosetta");
    }
    system
}

/// The log file, written a record at a time. env_logger hands each record
/// over whole, so the file only ever starts over between records.
struct LogFile {
    path: PathBuf,
    previous: PathBuf,
    file: File,
    written: u64,
    cap: u64,
    /// Whether every record goes to stderr too.
    echo: bool,
}

impl LogFile {
    fn open(dir: &Path, cap: u64, echo: bool) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = current_in(dir);
        let file = append(&path)?;
        let written = file.metadata()?.len();
        let mut log = Self {
            path,
            previous: previous_in(dir),
            file,
            written,
            cap,
            echo,
        };
        if log.written >= log.cap {
            log.start_over()?;
        }
        Ok(log)
    }

    /// Keeps the full log as the previous one and starts an empty one. If it
    /// cannot be kept, it is emptied: the cap matters more.
    fn start_over(&mut self) -> io::Result<()> {
        self.file = match fs::rename(&self.path, &self.previous) {
            Ok(()) => append(&self.path)?,
            Err(_) => out_of_the_way(File::create(&self.path)?)?,
        };
        self.written = 0;
        Ok(())
    }
}

fn append(path: &Path) -> io::Result<File> {
    out_of_the_way(OpenOptions::new().create(true).append(true).open(path)?)
}

/// The lowest file descriptor the log may have. Chromium's DevTools pipe is
/// put on 3 and 4 after the log opens (`gpui_cef`'s `devtools_pipe::open`),
/// over whatever is there, and the log is the first file a launch from the
/// Finder opens: left on 3 it would be writing into that pipe.
#[cfg(unix)]
const LOWEST_FD: std::os::fd::RawFd = 10;

/// The same open file, on a descriptor nothing else lays claim to.
#[cfg(unix)]
fn out_of_the_way(file: File) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    if file.as_raw_fd() >= LOWEST_FD {
        return Ok(file);
    }
    // SAFETY: `file` is open, and the descriptor that comes back is new and
    // nobody else's, so the `File` made from it owns it. The old one closes
    // when `file` drops.
    unsafe {
        match libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, LOWEST_FD) {
            -1 => Err(io::Error::last_os_error()),
            fd => Ok(File::from_raw_fd(fd)),
        }
    }
}

#[cfg(not(unix))]
fn out_of_the_way(file: File) -> io::Result<File> {
    Ok(file)
}

impl Write for LogFile {
    /// Never fails: a log that cannot be written must not take anything
    /// else down with it.
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        if self.echo {
            io::stderr().write_all(record).ok();
        }
        if self.file.write_all(record).is_ok() {
            self.written += record.len() as u64;
        }
        if self.written >= self.cap {
            self.start_over().ok();
        }
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush().ok();
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::{c_void, CStr};

    fn sysctl(name: &CStr, value: *mut c_void, size: &mut usize) -> bool {
        // SAFETY: `name` is a C string, and `value` is null or has room for
        // `size` bytes, which is what sysctlbyname reads and writes.
        unsafe { libc::sysctlbyname(name.as_ptr(), value, size, std::ptr::null_mut(), 0) == 0 }
    }

    /// "Apple M2 Pro", or the Intel chip's name.
    pub fn cpu() -> Option<String> {
        let name = c"machdep.cpu.brand_string";
        let mut size = 0;
        if !sysctl(name, std::ptr::null_mut(), &mut size) || size == 0 {
            return None;
        }
        let mut text = vec![0u8; size];
        if !sysctl(name, text.as_mut_ptr().cast(), &mut size) {
            return None;
        }
        text.truncate(size);
        let text = CStr::from_bytes_until_nul(&text).ok()?.to_string_lossy();
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    /// Whether an Intel build is running on Apple silicon.
    pub fn under_rosetta() -> bool {
        let mut translated: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        sysctl(
            c"sysctl.proc_translated",
            (&mut translated as *mut libc::c_int).cast(),
            &mut size,
        ) && translated == 1
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn cpu() -> Option<String> {
        None
    }

    pub fn under_rosetta() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orbit-log-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        dir
    }

    #[test]
    fn the_log_is_named_after_the_browser() {
        let dir = Path::new("/Users/me/Library/Logs/Orbit Browser");
        assert_eq!(current_in(dir), dir.join("Orbit Browser.log"));
        assert_eq!(previous_in(dir), dir.join("Orbit Browser.old.log"));
    }

    #[test]
    fn a_full_log_starts_over_and_keeps_one_before_it() {
        let dir = scratch("cap");
        let mut log = LogFile::open(&dir, 10, false).unwrap();
        log.write_all(b"first 123\n").unwrap();
        log.write_all(b"second\n").unwrap();
        log.write_all(b"third 4567\n").unwrap();
        log.write_all(b"fourth\n").unwrap();
        assert_eq!(fs::read_to_string(current_in(&dir)).unwrap(), "fourth\n");
        // Only one earlier log is kept.
        assert_eq!(
            fs::read_to_string(previous_in(&dir)).unwrap(),
            "second\nthird 4567\n"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_launch_adds_to_the_log_and_starts_over_if_it_is_already_full() {
        let dir = scratch("reopen");
        LogFile::open(&dir, 100, false)
            .unwrap()
            .write_all(b"run one\n")
            .unwrap();
        LogFile::open(&dir, 100, false)
            .unwrap()
            .write_all(b"run two\n")
            .unwrap();
        assert_eq!(
            fs::read_to_string(current_in(&dir)).unwrap(),
            "run one\nrun two\n"
        );
        let log = LogFile::open(&dir, 8, false).unwrap();
        assert_eq!(log.written, 0);
        assert_eq!(
            fs::read_to_string(previous_in(&dir)).unwrap(),
            "run one\nrun two\n"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn the_log_stays_clear_of_the_descriptors_chromium_takes() {
        use std::os::fd::AsRawFd;
        let dir = scratch("fd");
        let mut log = LogFile::open(&dir, 10, false).unwrap();
        assert!(log.file.as_raw_fd() >= LOWEST_FD);
        // And after it has started over, both ways.
        log.write_all(b"more than ten\n").unwrap();
        assert!(log.file.as_raw_fd() >= LOWEST_FD);
        let low = File::open(current_in(&dir)).unwrap();
        let fd = low.as_raw_fd();
        let high = out_of_the_way(low).unwrap();
        assert!(fd >= LOWEST_FD || high.as_raw_fd() >= LOWEST_FD);
        assert!(high.metadata().is_ok());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_launch_says_what_is_running_and_on_what() {
        let line = launch_line("macOS 15.1, arm64, Apple M2");
        assert!(line.contains(brand::NAME), "{line}");
        assert!(line.contains(env!("CARGO_PKG_VERSION")), "{line}");
        assert!(line.contains("Chromium"), "{line}");
        assert!(line.ends_with("on macOS 15.1, arm64, Apple M2"), "{line}");
    }

    #[test]
    fn the_default_keeps_the_browsers_own_info_and_others_warnings() {
        assert!(DEFAULT_FILTER.starts_with("warn,"));
        for name in ["orbit_browser", "gpui_cef", "orbit_agent"] {
            assert!(DEFAULT_FILTER.contains(&format!("{name}=info")), "{name}");
        }
    }
}
