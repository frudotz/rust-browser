//! Moving the app to Applications when it runs from somewhere it cannot
//! update.
//!
//! Sparkle cannot replace an app that runs from a mounted disk image
//! (`/Volumes/…`, read-only) or from where macOS translocated it
//! (`…/AppTranslocation/…`, a read-only copy macOS makes of an app opened
//! straight from Downloads), and it says nothing about it: such a copy simply
//! never updates. So a signed release that finds itself in one of those
//! places offers, once a launch, to copy itself to /Applications and start
//! again from there. Dev and ad-hoc builds run from wherever they are built.

use std::{
    io,
    path::{Path, PathBuf},
    sync::OnceLock,
};
#[cfg(target_os = "macos")]
use std::{ffi::CString, os::unix::ffi::OsStrExt as _, process::Command};

use gpui::{App, WindowHandle};

use crate::browser::BrowserWindow;

/// Set by `xtask release --signed`, and only there.
const SIGNED_RELEASE: bool = option_env!("ORBIT_SIGNED_RELEASE").is_some();

#[cfg(target_os = "macos")]
const APPLICATIONS: &str = "/Applications";

/// Where the app is running from, when that is somewhere it cannot update.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Misplaced {
    DiskImage,
    /// macOS runs it from a read-only copy, because it was opened where it
    /// was downloaded.
    Translocated,
}

impl Misplaced {
    /// What the card says.
    pub fn message(self) -> &'static str {
        match self {
            Self::DiskImage => concat!(
                crate::brand::short_name!(),
                " is running from the disk image."
            ),
            Self::Translocated => concat!(
                crate::brand::short_name!(),
                " is not in your Applications folder."
            ),
        }
    }

    /// Why Check for Updates cannot.
    pub fn update_reason(self) -> &'static str {
        match self {
            Self::DiskImage => concat!(
                crate::brand::short_name!(),
                " is running from the disk image, where it cannot update itself. Move it to \
                 Applications, and it will."
            ),
            Self::Translocated => concat!(
                crate::brand::short_name!(),
                " is running from where it was downloaded, where it cannot update itself. Move \
                 it to Applications, and it will."
            ),
        }
    }
}

/// Why a move did not happen, in words for the card.
#[derive(Debug, PartialEq)]
pub enum MoveError {
    NotWritable,
    OldCopyRunning,
    Failed(String),
}

impl MoveError {
    pub fn message(&self) -> String {
        match self {
            Self::NotWritable => concat!(
                crate::brand::short_name!(),
                " cannot write to the Applications folder. Drag it there in the Finder, then \
                 open it from there."
            )
            .to_string(),
            Self::OldCopyRunning => concat!(
                "An older copy of ",
                crate::brand::short_name!(),
                " in Applications is still open. Quit it, then try again."
            )
            .to_string(),
            Self::Failed(why) => format!(
                "{} could not be copied to Applications: {why}. Drag it there in the Finder \
                 instead.",
                crate::brand::short_name!()
            ),
        }
    }
}

/// The `.app` folder an executable at `exe` is in: `Orbit Browser.app` for
/// `Orbit Browser.app/Contents/MacOS/orbit-browser`.
fn bundle_of(exe: &Path) -> Option<&Path> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_bundle = macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && bundle.extension()? == "app";
    is_bundle.then_some(bundle)
}

/// Whether a bundle at `bundle` cannot update. A folder under /Volumes is a
/// disk image only if it is read-only: an app on a writable external disk
/// can update where it is.
fn classify(bundle: &Path, read_only: impl FnOnce(&Path) -> bool) -> Option<Misplaced> {
    if bundle
        .components()
        .any(|part| part.as_os_str() == "AppTranslocation")
    {
        return Some(Misplaced::Translocated);
    }
    (bundle.starts_with("/Volumes") && read_only(bundle)).then_some(Misplaced::DiskImage)
}

/// The running app's bundle.
fn this_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    bundle_of(&exe).map(Path::to_path_buf)
}

/// Where the app runs from, when it cannot update there. Read once.
pub fn misplaced() -> Option<Misplaced> {
    static FOUND: OnceLock<Option<Misplaced>> = OnceLock::new();
    *FOUND.get_or_init(|| {
        let bundle = this_bundle()?;
        let found = classify(&bundle, platform::is_read_only);
        if let Some(found) = found {
            log::info!("running from somewhere it cannot update: {found:?}");
        }
        found
    })
}

/// Whether to offer the move at launch: only a signed release, which is what
/// updates.
pub fn should_offer() -> Option<Misplaced> {
    if !SIGNED_RELEASE {
        return None;
    }
    misplaced()
}

/// The window an offer goes on: the one in front, or else the first.
fn window_for_offer(cx: &App) -> Option<WindowHandle<BrowserWindow>> {
    cx.active_window()
        .and_then(|window| window.downcast::<BrowserWindow>())
        .or_else(|| {
            cx.windows()
                .iter()
                .find_map(|window| window.downcast::<BrowserWindow>())
        })
}

/// At launch: offers the move on a card, where it is needed.
pub fn offer(cx: &mut App) {
    let Some(misplaced) = should_offer() else {
        return;
    };
    if let Some(window) = window_for_offer(cx) {
        window
            .update(cx, |this, _, cx| {
                this.offer_move_to_applications(misplaced, cx)
            })
            .ok();
    }
}

/// Starts the move now, with its card showing how it goes: for Check for
/// Updates, which has already asked.
pub fn start(cx: &mut App) {
    if let Some(window) = window_for_offer(cx) {
        window
            .update(cx, |this, _, cx| this.move_to_applications(cx))
            .ok();
    }
}

/// Copies the running app to /Applications, over an older copy there if
/// that one is not running, and says where it went. Slow: a few seconds of
/// copying, so not on the main thread.
#[cfg(target_os = "macos")]
pub fn move_this_app() -> Result<PathBuf, MoveError> {
    let bundle = this_bundle().ok_or_else(|| MoveError::Failed("it is not in an app".into()))?;
    move_bundle(
        &bundle,
        Path::new(APPLICATIONS),
        is_writable,
        is_running_from,
        ditto,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn move_this_app() -> Result<PathBuf, MoveError> {
    Err(MoveError::Failed(
        "moving to Applications is unsupported on this platform".into(),
    ))
}

/// The move, with what it asks of the system handed in, for the tests.
/// The copy goes in under a hidden name first and is renamed into place,
/// so a copy cut short never looks like the app.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn move_bundle(
    bundle: &Path,
    applications: &Path,
    writable: impl FnOnce(&Path) -> bool,
    running: impl FnOnce(&Path) -> bool,
    copy: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<PathBuf, MoveError> {
    let failed = |error: io::Error| MoveError::Failed(error.to_string());
    let name = bundle
        .file_name()
        .ok_or_else(|| MoveError::Failed("it has no name".into()))?;
    if !writable(applications) {
        return Err(MoveError::NotWritable);
    }
    let destination = applications.join(name);
    let older = destination.symlink_metadata().is_ok();
    if older && running(&destination) {
        return Err(MoveError::OldCopyRunning);
    }
    let hidden = |what: &str| {
        let mut hidden = std::ffi::OsString::from(".");
        hidden.push(name);
        hidden.push(what);
        applications.join(hidden)
    };
    let incoming = hidden(".incoming");
    let outgoing = hidden(".outgoing");
    for leftover in [&incoming, &outgoing] {
        remove(leftover).map_err(failed)?;
    }
    copy(bundle, &incoming).map_err(|error| {
        remove(&incoming).ok();
        failed(error)
    })?;
    if older {
        std::fs::rename(&destination, &outgoing).map_err(failed)?;
    }
    if let Err(error) = std::fs::rename(&incoming, &destination) {
        if older {
            std::fs::rename(&outgoing, &destination).ok();
        }
        remove(&incoming).ok();
        return Err(failed(error));
    }
    if older {
        if let Err(error) = remove(&outgoing) {
            log::warn!("could not remove the older copy: {error}");
        }
    }
    Ok(destination)
}

/// Removes a file or folder, if anything is there.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn remove(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "macos")]
fn is_writable(folder: &Path) -> bool {
    let Ok(path) = CString::new(folder.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a C string that outlives the call.
    unsafe { libc::access(path.as_ptr(), libc::W_OK) == 0 }
}

/// Whether any process runs from inside `bundle`: the app, or its helpers.
#[cfg(target_os = "macos")]
fn is_running_from(bundle: &Path) -> bool {
    let pattern = format!("^{}/", regex_escape(&bundle.to_string_lossy()));
    Command::new("/usr/bin/pgrep")
        .arg("-f")
        .arg(pattern)
        .output()
        .is_ok_and(|output| output.status.success())
}

/// `text` as an extended regular expression that matches only itself.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn regex_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if r".[]()*+?{}|^$\".contains(c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Copies a bundle as the Finder would, keeping its links, permissions and
/// signature whole, then takes off the download's quarantine: a copy that
/// kept it would be translocated again. The person already opened this app,
/// so Gatekeeper has passed it.
#[cfg(target_os = "macos")]
fn ditto(from: &Path, to: &Path) -> io::Result<()> {
    let copied = Command::new("/usr/bin/ditto").arg(from).arg(to).status()?;
    if !copied.success() {
        return Err(io::Error::other(format!("ditto ended with {copied}")));
    }
    let cleared = Command::new("/usr/bin/xattr")
        .args(["-d", "-r", "com.apple.quarantine"])
        .arg(to)
        .status();
    if !cleared.is_ok_and(|status| status.success()) {
        log::info!("the copy had no quarantine to take off");
    }
    Ok(())
}

/// Opens the app at `bundle` once this process has gone: while this one
/// runs, the new one would find the profile in use and hand over to it.
#[cfg(target_os = "macos")]
pub fn open_when_gone(bundle: &Path) -> io::Result<()> {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open -n "$2""#)
        .arg("sh")
        .arg(std::process::id().to_string())
        .arg(bundle)
        .spawn()
        .map(drop)
}

#[cfg(not(target_os = "macos"))]
pub fn open_when_gone(_bundle: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "relaunching an app bundle is unsupported on this platform",
    ))
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{ffi::CString, os::unix::ffi::OsStrExt as _, path::Path};

    /// Whether the volume `path` is on is read-only, as a disk image is.
    pub fn is_read_only(path: &Path) -> bool {
        let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `stats` is plain data statfs fills in, and `path` is a C
        // string that outlives the call.
        unsafe {
            let mut stats: libc::statfs = std::mem::zeroed();
            libc::statfs(path.as_ptr(), &mut stats) == 0
                && stats.f_flags & libc::MNT_RDONLY as u32 != 0
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn is_read_only(_: &std::path::Path) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const EXE: &str = "Orbit Browser.app/Contents/MacOS/orbit-browser";

    fn misplaced_at(folder: &str, read_only: bool) -> Option<Misplaced> {
        let exe = Path::new(folder).join(EXE);
        classify(bundle_of(&exe).unwrap(), |_| read_only)
    }

    #[test]
    fn the_bundle_is_found_from_its_executable() {
        let exe = Path::new("/Applications").join(EXE);
        assert_eq!(
            bundle_of(&exe),
            Some(Path::new("/Applications/Orbit Browser.app"))
        );
        assert_eq!(bundle_of(Path::new("/target/debug/orbit-browser")), None);
        assert_eq!(bundle_of(Path::new("orbit-browser")), None);
    }

    #[test]
    fn a_disk_image_is_told_apart_from_a_disk() {
        assert_eq!(
            misplaced_at("/Volumes/Orbit Browser", true),
            Some(Misplaced::DiskImage)
        );
        // A writable external disk can be updated on.
        assert_eq!(misplaced_at("/Volumes/Backup/Apps", false), None);
    }

    #[test]
    fn a_translocated_copy_is_found() {
        let folder = "/private/var/folders/xy/abc/T/AppTranslocation/1F2E-33/d";
        assert_eq!(misplaced_at(folder, true), Some(Misplaced::Translocated));
    }

    #[test]
    fn where_an_app_belongs_is_left_alone() {
        assert_eq!(misplaced_at("/Applications", false), None);
        assert_eq!(misplaced_at("/Users/me/Applications", false), None);
        // A name that only looks like it.
        assert_eq!(
            misplaced_at("/Users/me/AppTranslocation-notes", false),
            None
        );
        assert_eq!(misplaced_at("/VolumesX", true), None);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orbit-move-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(dir.join("image/Orbit Browser.app/Contents")).unwrap();
        fs::write(dir.join("image/Orbit Browser.app/Contents/new"), "").unwrap();
        fs::create_dir_all(dir.join("Applications")).unwrap();
        dir
    }

    fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
        fs::create_dir_all(to.join("Contents"))?;
        fs::copy(from.join("Contents/new"), to.join("Contents/new")).map(drop)
    }

    #[test]
    fn a_move_copies_the_app_into_applications() {
        let dir = scratch("copy");
        let bundle = dir.join("image/Orbit Browser.app");
        let applications = dir.join("Applications");
        let moved = move_bundle(&bundle, &applications, |_| true, |_| false, copy_tree);
        let moved = moved.unwrap();
        assert_eq!(moved, applications.join("Orbit Browser.app"));
        assert!(moved.join("Contents/new").is_file());
        // Nothing hidden is left behind.
        assert_eq!(fs::read_dir(&applications).unwrap().count(), 1);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_older_copy_is_replaced_only_when_it_is_not_running() {
        let dir = scratch("older");
        let bundle = dir.join("image/Orbit Browser.app");
        let applications = dir.join("Applications");
        let older = applications.join("Orbit Browser.app/Contents");
        fs::create_dir_all(&older).unwrap();
        fs::write(older.join("old"), "").unwrap();
        let refused = move_bundle(&bundle, &applications, |_| true, |_| true, copy_tree);
        assert_eq!(refused, Err(MoveError::OldCopyRunning));
        assert!(older.join("old").is_file());

        let moved = move_bundle(&bundle, &applications, |_| true, |_| false, copy_tree).unwrap();
        assert!(moved.join("Contents/new").is_file());
        assert!(!moved.join("Contents/old").exists());
        assert_eq!(fs::read_dir(&applications).unwrap().count(), 1);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn applications_it_cannot_write_to_is_said_and_nothing_changes() {
        let dir = scratch("locked");
        let bundle = dir.join("image/Orbit Browser.app");
        let applications = dir.join("Applications");
        let refused = move_bundle(&bundle, &applications, |_| false, |_| false, copy_tree);
        assert_eq!(refused, Err(MoveError::NotWritable));
        assert!(refused.unwrap_err().message().contains("cannot write"));
        assert_eq!(fs::read_dir(&applications).unwrap().count(), 0);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_copy_cut_short_leaves_the_older_copy_as_it_was() {
        let dir = scratch("short");
        let bundle = dir.join("image/Orbit Browser.app");
        let applications = dir.join("Applications");
        let older = applications.join("Orbit Browser.app/Contents");
        fs::create_dir_all(&older).unwrap();
        fs::write(older.join("old"), "").unwrap();
        let failed = move_bundle(
            &bundle,
            &applications,
            |_| true,
            |_| false,
            |_, to| {
                fs::create_dir_all(to)?;
                Err(io::Error::other("disk full"))
            },
        );
        assert!(matches!(failed, Err(MoveError::Failed(_))));
        assert!(older.join("old").is_file());
        assert_eq!(fs::read_dir(&applications).unwrap().count(), 1);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_path_is_matched_as_written() {
        assert_eq!(
            regex_escape("/Applications/Orbit Browser.app"),
            r"/Applications/Orbit Browser\.app"
        );
    }

    #[test]
    fn this_test_build_never_offers_to_move() {
        assert_eq!(should_offer(), None);
    }
}
