//! The product's name, spelled out here and nowhere else. Window titles,
//! menus, messages, the profile folder and the pages of the built-in extension
//! all take it from here, so a rename is one edit. xtask keeps a copy for the
//! bundle, and a test there checks the two agree.
//!
//! The name is a macro as well as a constant so that `concat!` can build
//! `&'static str` text from it.
//!
//! TEMPORARY BRAND: "Rust Browser" is a placeholder for the final name. To
//! swap it, edit [`name!`]/[`short_name!`] here and the mirrored constants in
//! `xtask/src/main.rs` (`APP_NAME`, `IDENTIFIER`) and `app/Cargo.toml`
//! (`display-name`, `identifier`); tests in xtask and here check they agree.
//! `scripts/package_windows.py` and the Windows workflows read the name from
//! this file, so artifact names follow.
//!
//! The data folders deliberately do NOT follow the display name: see
//! [`profile_name!`]. Credit to Orbit is kept in [`CREDIT`] and in
//! `UPSTREAM.md`/`LICENSE`; do not remove it.

use std::path::{Path, PathBuf};

use crate::logging::early;

/// The full name: the app, its menu, its folders.
macro_rules! name {
    () => {
        "Rust Browser"
    };
}

/// The name in a sentence: "Rust Browser crashed last time."
macro_rules! short_name {
    () => {
        "Rust Browser"
    };
}

/// The name the profile folder, the agent socket and the Keychain item were
/// made under, kept as it is through the temporary rebrand so an existing
/// profile (cookies, saved passwords, tabs) is found and still readable.
/// Chromium's key is stored under this name in the Keychain; changing it
/// signs everyone out. Decide with the final name.
macro_rules! profile_name {
    () => {
        "Orbit Browser"
    };
}

/// [`OLD_NAME`], for `concat!`.
macro_rules! old_name {
    () => {
        "Bark Browser"
    };
}

pub(crate) use {name, old_name, profile_name, short_name};

pub const NAME: &str = name!();
pub const SHORT_NAME: &str = short_name!();
/// The folder name under Application Support / `%LOCALAPPDATA%`: see
/// [`profile_name!`]. Logs follow [`NAME`] and move once from here.
pub const PROFILE_NAME: &str = profile_name!();
/// The upstream credit, shown on the About page. Must stay.
pub const CREDIT: &str = "Based on Orbit (GPL-3.0)";

/// The scheme of the browser's own pages: `orbit://settings`.
pub const SCHEME: &str = "orbit";

/// What the browser was called before. Only read, to move its folders and to
/// take the old scheme in addresses saved under it.
pub const OLD_NAME: &str = old_name!();
pub const OLD_SCHEME: &str = "bark";

/// Where the source and the website are. There is no public repository yet,
/// and the About page leaves its row out while this is None: set it to the
/// repository's address when it is public.
pub const SOURCE_URL: Option<&str> = Some("https://github.com/emilnator/orbit");
pub const WEBSITE_URL: &str = "https://browsewithorbit.com";

/// The license the browser's own code is under.
pub const LICENSE: &str = "GPL-3.0";

fn library(home: &Path) -> PathBuf {
    home.join("Library")
}

/// The profile folder under `home`: Chromium's user data and the browser's
/// own files.
fn profile_dir_in(home: &Path) -> PathBuf {
    library(home).join("Application Support").join(PROFILE_NAME)
}

/// Where crash logs go under `home`.
fn logs_dir_in(home: &Path) -> PathBuf {
    library(home).join("Logs").join(NAME)
}

/// Where the logs were before the rebrand, under `home`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn legacy_logs_dir_in(home: &Path) -> PathBuf {
    library(home).join("Logs").join(PROFILE_NAME)
}

#[cfg(not(target_os = "windows"))]
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// `~/Library/Application Support/<name>` on macOS; `%LOCALAPPDATA%\<name>\profile`
/// on Windows. Everything the browser keeps between launches is in here.
pub fn profile_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|base| PathBuf::from(base).join(PROFILE_NAME).join("profile"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        home().map(|home| profile_dir_in(&home))
    }
}

/// `~/Library/Logs/<name>` on macOS; `%LOCALAPPDATA%\<name>\logs` on Windows.
pub fn logs_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = PathBuf::from(
            std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("USERPROFILE"))?,
        );
        let (new, old) = (
            base.join(NAME).join("logs"),
            base.join(PROFILE_NAME).join("logs"),
        );
        migrate_logs(&old, &new);
        Some(new)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let home = home()?;
        migrate_logs(&legacy_logs_dir_in(&home), &logs_dir_in(&home));
        Some(logs_dir_in(&home))
    }
}

/// Moves the logs folder of the name before the rebrand to the new one, once
/// (only while the new one does not exist). Failure is not worth reporting:
/// the new folder is simply made empty.
fn migrate_logs(old: &Path, new: &Path) {
    if old == new {
        return;
    }
    if let Some(parent) = new.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    move_once(old, new).ok();
}

/// Moves the folders an earlier name left behind to this name, once: only
/// while the new one does not exist, so nothing is ever merged or written
/// over. Has to run before CEF starts, which creates the new profile folder,
/// and before the log opens, which creates the new logs folder: so what it
/// has to say goes through [`early`], and is logged once the log is open.
/// Cookies and saved passwords are encrypted with a key in the Keychain that
/// does not depend on the folder, so they come along readable.
///
/// One thing does not survive: an extension added from a folder whose
/// manifest has no `key` gets its id from the path it is loaded from, so it
/// has a new id after the move and starts with empty storage. Its old data
/// stays in the profile under the old id, unread.
///
/// Not while the old app is running: it has another bundle id, so both can
/// be open at once, and the profile would move out from under it. Nor can
/// this launch go on without it, or it would make a new profile, and with
/// that in the way the old one would never move: see [`Moved::OldIsRunning`].
#[cfg(target_os = "macos")]
pub fn move_folders_from_old_name() -> Moved {
    let Some(home) = home() else {
        return Moved::Done;
    };
    let folders = old_and_new_folders(&home);
    let (old_profile, new_profile) = &folders[0];
    let would_move = old_profile.is_dir() && new_profile.symlink_metadata().is_err();
    if would_move && profile_in_use(old_profile) {
        early(
            log::Level::Warn,
            format!("{OLD_NAME} is running; its profile moves once it has quit"),
        );
        return Moved::OldIsRunning;
    }
    let mut moved = Moved::Done;
    for (old, new) in &folders {
        if let Err(error) = move_once(old, new) {
            early(
                log::Level::Error,
                format!(
                    "could not move {} to {}: {error}",
                    old.display(),
                    new.display()
                ),
            );
            if !matches!(moved, Moved::Failed(_)) {
                moved = Moved::Failed(old.clone());
            }
        }
    }
    remove_arc_history(&profile_dir_in(&home));
    moved
}

#[cfg(not(target_os = "macos"))]
pub fn move_folders_from_old_name() -> Moved {
    Moved::Done
}

/// How moving the old name's folders went.
#[derive(Debug, PartialEq)]
pub enum Moved {
    /// Moved, or nothing to move.
    Done,
    /// The old app has its profile open, and nothing was moved. The launch
    /// has to wait: see [`ask_to_quit_the_old_app`].
    OldIsRunning,
    /// This folder could not be moved, and is still where it was.
    Failed(PathBuf),
}

/// Asks for the old app to be quit, and ends this launch: the next one
/// moves its profile. There is no window to ask in yet, as in
/// `crash::fail_to_start`.
pub fn ask_to_quit_the_old_app() -> ! {
    #[cfg(target_os = "macos")]
    {
        let script = concat!(
            "display alert \"Quit ",
            old_name!(),
            " first\" message \"",
            name!(),
            " brings over your tabs, sign-ins and settings from it, which it can't do while it is open. Quit it, then open ",
            name!(),
            " again.\""
        );
        if let Err(error) = std::process::Command::new("osascript")
            .args(["-e", script])
            .status()
        {
            early(
                log::Level::Warn,
                format!("could not ask for {OLD_NAME} to be quit: {error}"),
            );
        }
        std::process::exit(0);
    }
    #[cfg(not(target_os = "macos"))]
    {
        early(
            log::Level::Warn,
            format!("migrating from {OLD_NAME} is unsupported on this platform"),
        );
        eprintln!("migrating from {OLD_NAME} is unsupported on this platform");
        std::process::exit(1);
    }
}

/// Whether a browser has the Chromium profile in `dir` open: its
/// `SingletonLock`, a link to `<host>-<pid>`, names a process that is alive.
/// A lock left by one that is gone names nobody.
#[cfg(unix)]
pub fn profile_in_use(dir: &Path) -> bool {
    let Ok(holder) = std::fs::read_link(dir.join("SingletonLock")) else {
        return false;
    };
    lock_holder(&holder.to_string_lossy()).is_some_and(|pid| {
        // SAFETY: signal 0 sends nothing. It only says whether the process
        // is there.
        unsafe { libc::kill(pid, 0) == 0 }
    })
}

/// On non-Unix platforms Chromium enforces single-instance via OS primitives
/// rather than a POSIX `SingletonLock` symlink.
#[cfg(not(unix))]
pub fn profile_in_use(_dir: &Path) -> bool {
    false
}

/// The process named by a `SingletonLock`'s target, `<host>-<pid>`. A host
/// name can have dashes of its own; the pid is what follows the last.
#[cfg_attr(not(unix), allow(dead_code))]
fn lock_holder(target: &str) -> Option<i32> {
    let pid = target.rsplit('-').next()?.parse::<i32>().ok()?;
    (pid > 0).then_some(pid)
}

/// The copy of Arc's history that the Arc import kept in the profile, and
/// what SQLite leaves beside it. The import is gone and nothing reads or
/// clears the file any more, so it goes too, rather than outlive "Clear
/// browsing data".
const ARC_HISTORY: [&str; 4] = [
    "Arc History.sqlite",
    "Arc History.sqlite-journal",
    "Arc History.sqlite-wal",
    "Arc History.sqlite-shm",
];

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn remove_arc_history(profile: &Path) {
    for name in ARC_HISTORY {
        let file = profile.join(name);
        match std::fs::remove_file(&file) {
            Ok(()) => early(log::Level::Info, format!("removed {}", file.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => early(
                log::Level::Warn,
                format!("could not remove {}: {error}", file.display()),
            ),
        }
    }
}

/// In the order they have to move: the extensions' folder is in the
/// profile.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn old_and_new_folders(home: &Path) -> [(PathBuf, PathBuf); 3] {
    let library = library(home);
    let profile = profile_dir_in(home);
    [
        (
            library.join("Application Support").join(OLD_NAME),
            profile.clone(),
        ),
        (library.join("Logs").join(OLD_NAME), logs_dir_in(home)),
        (
            profile.join(crate::extensions::OLD_ROOT_DIR),
            profile.join(crate::extensions::ROOT_DIR),
        ),
    ]
}

/// Renames `old` to `new` if `old` is a folder and nothing is at `new`. Says
/// whether it moved anything.
fn move_once(old: &Path, new: &Path) -> std::io::Result<bool> {
    // `symlink_metadata`: a dangling link at `new` still counts as something.
    if !old.is_dir() || new.symlink_metadata().is_ok() {
        return Ok(false);
    }
    std::fs::rename(old, new)?;
    early(
        log::Level::Info,
        format!("moved {} to {}", old.display(), new.display()),
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("brand-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_name_and_its_macro_are_the_same() {
        assert_eq!(NAME, concat!(name!()));
        assert!(NAME.starts_with(SHORT_NAME));
    }

    #[test]
    fn the_bundle_is_named_the_same() {
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains(&format!("display-name = \"{NAME}\"")));
    }

    #[test]
    fn the_credit_to_orbit_stays() {
        assert_eq!(CREDIT, "Based on Orbit (GPL-3.0)");
        assert_eq!(LICENSE, "GPL-3.0");
    }

    #[test]
    fn legacy_logs_move_to_the_new_name_once() {
        let home = scratch("logs");
        let (old, new) = (legacy_logs_dir_in(&home), logs_dir_in(&home));
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("a.log"), "x").unwrap();
        migrate_logs(&old, &new);
        assert!(!old.exists());
        assert_eq!(fs::read_to_string(new.join("a.log")).unwrap(), "x");
        migrate_logs(&old, &new);
        assert!(new.join("a.log").exists());
        fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_folders_are_named_after_the_browser() {
        let home = Path::new("/Users/me");
        assert_eq!(
            profile_dir_in(home),
            Path::new("/Users/me/Library/Application Support/Orbit Browser")
        );
        assert_eq!(
            logs_dir_in(home),
            Path::new("/Users/me/Library/Logs/Rust Browser")
        );
    }

    #[test]
    fn an_old_profile_moves_to_the_new_name() {
        let home = scratch("move");
        let [(old, new), (old_logs, new_logs), (old_extensions, new_extensions)] =
            old_and_new_folders(&home);
        fs::create_dir_all(old.join("Bark Extensions/bark-core")).unwrap();
        fs::write(old.join("settings.json"), "{}").unwrap();
        fs::create_dir_all(&old_logs).unwrap();
        for (old, new) in old_and_new_folders(&home) {
            assert!(move_once(&old, &new).unwrap(), "{}", old.display());
        }
        assert_eq!(fs::read_to_string(new.join("settings.json")).unwrap(), "{}");
        assert!(!old.exists() && new_logs.is_dir());
        assert!(!old_extensions.exists());
        assert!(new_extensions.join("bark-core").is_dir());
        // Once moved there is nothing left to move.
        assert!(!move_once(&old, &new).unwrap());
        fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_lock_names_its_process_after_the_last_dash() {
        assert_eq!(lock_holder("Emils-MacBook-Pro.local-4242"), Some(4242));
        assert_eq!(lock_holder("host-0"), None);
        assert_eq!(lock_holder("host-x"), None);
        assert_eq!(lock_holder("no pid"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_profile_is_in_use_only_while_its_lock_names_a_live_process() {
        let dir = scratch("lock");
        assert!(!profile_in_use(&dir));
        let lock = dir.join("SingletonLock");
        std::os::unix::fs::symlink(format!("here-{}", std::process::id()), &lock).unwrap();
        assert!(profile_in_use(&dir));
        fs::remove_file(&lock).unwrap();
        // Far past any pid macOS or Linux hands out.
        std::os::unix::fs::symlink("here-2000000000", &lock).unwrap();
        assert!(!profile_in_use(&dir));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_arc_history_left_in_a_profile_is_removed() {
        let profile = scratch("arc");
        for name in ARC_HISTORY {
            fs::write(profile.join(name), "visits").unwrap();
        }
        fs::write(profile.join("settings.json"), "{}").unwrap();
        remove_arc_history(&profile);
        let left: Vec<_> = fs::read_dir(&profile)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["settings.json"]);
        // Nothing to remove is not an error.
        remove_arc_history(&profile);
        fs::remove_dir_all(&profile).ok();
    }

    #[test]
    fn a_new_profile_that_exists_is_never_written_over() {
        let home = scratch("keep");
        let [(old, new), ..] = old_and_new_folders(&home);
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("settings.json"), "old").unwrap();
        fs::create_dir_all(&new).unwrap();
        fs::write(new.join("settings.json"), "new").unwrap();
        assert!(!move_once(&old, &new).unwrap());
        assert_eq!(
            fs::read_to_string(new.join("settings.json")).unwrap(),
            "new"
        );
        assert_eq!(
            fs::read_to_string(old.join("settings.json")).unwrap(),
            "old"
        );
        fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_file_where_the_old_folder_was_is_left_alone() {
        let home = scratch("file");
        let [(old, new), ..] = old_and_new_folders(&home);
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, "not a folder").unwrap();
        assert!(!move_once(&old, &new).unwrap());
        assert!(!new.exists());
        fs::remove_dir_all(&home).ok();
    }
}
