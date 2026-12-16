//! What a page asks of the application, and what the application can do back.
//!
//! These are plain data, the same on every backend, so an application can be
//! written and tested without a browser running.

use std::path::{Path, PathBuf};

/// Where the page wants something opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// A new tab, shown right away: `target=_blank`, or Cmd-Shift-click.
    ForegroundTab,
    /// A new tab left behind the current one: Cmd-click or a middle click.
    BackgroundTab,
    /// A window of its own: Shift-click.
    NewWindow,
    /// A small scripted window, `window.open` with a size. Sign-in pages,
    /// mostly.
    Popup,
}

/// A popup the page opened, alive and hidden until it has a place to show. It
/// keeps its `window.opener`, which is what lets a sign-in window report back.
/// Take it with `Webview::adopt`, or refuse it with `Webview::decline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PopupId(pub u64);

/// Why a page's renderer process went away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashKind {
    Crashed,
    /// Killed from outside: the system, or the user in Activity Monitor.
    Killed,
    OutOfMemory,
    /// It never started.
    LaunchFailed,
}

/// What the page's JavaScript is waiting on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogKind {
    Alert,
    Confirm,
    Prompt {
        default_text: String,
    },
    /// "Leave site?", when a tab with unsaved work closes or navigates.
    BeforeUnload {
        is_reload: bool,
    },
}

/// A certificate a site could be given, as the user would recognise it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificate {
    pub subject: String,
    pub issuer: String,
}

/// Something only the user can answer, with the page held until they do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageRequest {
    Dialog {
        id: u64,
        kind: DialogKind,
        origin: String,
        message: String,
    },
    /// HTTP sign-in, the browser's own prompt rather than a form in the page.
    Auth {
        id: u64,
        host: String,
        realm: String,
        is_proxy: bool,
        /// For the site the tab shows or is going to, not something embedded
        /// in it, which must not get to take the keyboard.
        for_page: bool,
    },
    ClientCertificate {
        id: u64,
        host: String,
        certificates: Vec<ClientCertificate>,
    },
    /// The page has stopped responding. Unlike a crash its process is alive,
    /// so the user can wait for it or end it.
    Unresponsive { id: u64 },
}

impl PageRequest {
    pub fn id(&self) -> u64 {
        match self {
            Self::Dialog { id, .. }
            | Self::Auth { id, .. }
            | Self::ClientCertificate { id, .. }
            | Self::Unresponsive { id } => *id,
        }
    }
}

/// The user's answer to a [`PageRequest`]. One that does not fit the request
/// counts as turning it down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageAnswer {
    /// Dismiss a dialog, cancel a sign-in, or decline to send a certificate.
    Cancel,
    /// OK on a dialog, with the text a prompt was given.
    Accept {
        text: String,
    },
    Credentials {
        username: String,
        password: String,
    },
    /// Which of the offered certificates to send.
    Certificate(usize),
    /// Keep waiting for an unresponsive page.
    Wait,
    /// End an unresponsive page's process.
    EndProcess,
}

/// Chromium's password manager offering to keep a sign-in, or to change the
/// one it has. The page is not held up by it. Answer with
/// `Webview::answer_password_prompt`. Only a CEF built with the patches in
/// `patches/cef` ever offers one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPrompt {
    pub id: i32,
    /// Where the sign-in was, like `https://example.com`.
    pub origin: String,
    /// Empty when the form had no username.
    pub username: String,
    /// A new password for a sign-in that is saved already.
    pub is_update: bool,
}

/// The user's answer to a [`PasswordPrompt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordAnswer {
    /// Save it, or for an update, replace the saved password.
    Save,
    /// Never offer to save for this site. An update takes it as `NotNow`.
    Never,
    NotNow,
    /// The prompt was closed without an answer.
    Closed,
}

/// What a right-click landed on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextTarget {
    pub page_url: String,
    /// Empty when it did not land on a link.
    pub link_url: String,
    /// The image, video or audio it landed on.
    pub media_url: String,
    pub media: MediaKind,
    pub selection: String,
    pub is_editable: bool,
    pub misspelled_word: String,
    pub suggestions: Vec<String>,
    /// Where it landed, in the page's coordinates.
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaKind {
    #[default]
    None,
    Image,
    Video,
    Audio,
}

/// A row in the page's right-click menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuEntry {
    /// Reported back as [`WebviewEvent::ContextCommand`](crate::WebviewEvent)
    /// with `command`, which has to be under [`MAX_MENU_COMMAND`].
    Item {
        command: u32,
        label: String,
        enabled: bool,
    },
    /// Done by Chromium itself, in the page.
    Native(NativeCommand),
    Submenu {
        label: String,
        items: Vec<MenuEntry>,
    },
    Separator,
}

/// How many commands one menu can have. CEF sets aside this many ids.
pub const MAX_MENU_COMMAND: u32 = 2000;

/// Commands Chromium carries out by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeCommand {
    Undo,
    Redo,
    Cut,
    Copy,
    Paste,
    SelectAll,
    Back,
    Forward,
    Reload,
    ViewSource,
}

/// Builds the right-click menu for what was clicked. Runs on the main thread
/// while CEF waits, so it has to be quick.
pub type ContextMenuBuilder = fn(&ContextTarget) -> Vec<MenuEntry>;

/// A download's state, as it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadUpdate {
    /// Unique among the downloads of one run of the browser.
    pub id: u32,
    pub url: String,
    /// Where the file is going. Empty until the browser has picked it.
    pub path: PathBuf,
    pub received_bytes: u64,
    /// Zero when the server did not say.
    pub total_bytes: u64,
    pub bytes_per_second: u64,
    pub state: DownloadState,
    /// Started by an ephemeral page, so nothing of it should be kept.
    pub private: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadState {
    InProgress,
    Paused,
    Complete,
    Cancelled,
    Failed,
}

/// What can be done to a download in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadAction {
    Pause,
    Resume,
    Cancel,
}

/// What a search in the page found so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FindResult {
    /// How many matches there are.
    pub count: u32,
    /// Which of them is selected, from 1. Zero while there are none.
    pub active: u32,
    /// Whether the search has finished: until then `count` may still grow.
    pub finished: bool,
}

/// How the page on show reached the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageSecurity {
    /// It came over TLS.
    pub encrypted: bool,
    /// Its certificate has something wrong with it.
    pub certificate_errors: bool,
    /// Parts of it came over plain HTTP.
    pub insecure_content: bool,
    pub certificate: Option<SiteCertificate>,
}

/// The certificate a site presented, as the user would read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteCertificate {
    pub subject: String,
    pub issuer: String,
    /// When it stops being valid, in seconds since the Unix epoch.
    pub expires: Option<i64>,
}

/// Something that happened to the browser as a whole rather than one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEvent {
    /// The browser was launched again while already running, with these
    /// addresses on its command line.
    Relaunched(Vec<String>),
    Download(DownloadUpdate),
}

/// Whether a frame at `url` takes its origin from the frame that made it
/// rather than from its address.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn inherits_origin(url: &str) -> bool {
    let bare = url.split(['?', '#']).next().unwrap_or_default();
    bare.is_empty()
        || bare.eq_ignore_ascii_case("about:blank")
        || bare.eq_ignore_ascii_case("about:srcdoc")
}

/// Whether Chromium shows `url` itself. Anything else is for another app, and
/// left to Chromium ends on an error page.
pub fn is_browser_url(url: &str) -> bool {
    /// `chrome-error:`, which is how a failed load shows, starts the same way.
    const SCHEMES: [&str; 11] = [
        "http",
        "https",
        "file",
        "about",
        "data",
        "blob",
        "filesystem",
        "ws",
        "wss",
        "view-source",
        "devtools",
    ];
    let Some((scheme, _)) = url.split_once(':') else {
        return true;
    };
    let scheme = scheme.to_ascii_lowercase();
    SCHEMES.contains(&scheme.as_str()) || scheme.starts_with("chrome")
}

/// The `com.apple.quarantine` value for a finished download, for when the
/// engine left the file without one. `0081` marks it as downloaded and not
/// yet approved, so Gatekeeper checks it the first time it is opened, as it
/// does a file from any other browser. `agent` is the app's name, which
/// macOS shows in that check.
pub fn quarantine_value(seconds_since_epoch: u64, agent: &str) -> String {
    let agent: String = agent.chars().filter(|c| *c != ';').collect();
    format!("0081;{seconds_since_epoch:08x};{agent};")
}

/// A name for `suggested` in `dir` that nothing is using yet: `file.zip`, then
/// `file (1).zip`, leaving out `reserved`, the names downloads that have not
/// written anything yet were given. Whatever the server suggested, it stays
/// inside `dir`.
pub fn unique_download_path(dir: &Path, suggested: &str, reserved: &[PathBuf]) -> PathBuf {
    let suggested = without_bidi_controls(suggested);
    let name = suggested
        .rsplit(['/', '\\'])
        .next()
        .map(|name| name.trim_matches(['.', ' ']))
        .filter(|name| !name.is_empty())
        .unwrap_or("download");
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    let mut path = dir.join(name);
    let mut copy = 1;
    while path.exists() || reserved.contains(&path) {
        path = dir.join(format!("{stem} ({copy}){extension}"));
        copy += 1;
    }
    path
}

/// Whether `c` turns the direction of text around, or marks it: what lets
/// `invoice\u{202e}fdp.exe` read as `invoiceexe.pdf`.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A file name from a website without the characters that change which way
/// its text runs, so it reads as what it is, in order, wherever it is shown.
pub fn without_bidi_controls(name: &str) -> String {
    name.chars().filter(|c| !is_bidi_control(*c)).collect()
}

/// Whether `url` is an address at `host`.
pub fn is_at_host(url: &str, host: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    let name = authority.rsplit('@').next().unwrap_or_default();
    let name = match name.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => name,
    };
    !host.is_empty() && name.eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quarantine_value_reads_like_a_browser_s() {
        assert_eq!(
            quarantine_value(0x6740_0000, "Orbit Browser"),
            "0081;67400000;Orbit Browser;"
        );
        assert_eq!(quarantine_value(1, "a;b"), "0081;00000001;ab;");
    }

    #[test]
    fn a_download_gets_a_name_nothing_else_has() {
        let dir = std::env::temp_dir().join(format!("gpui-cef-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(unique_download_path(&dir, "a.zip", &[]), dir.join("a.zip"));
        std::fs::write(dir.join("a.zip"), "").unwrap();
        assert_eq!(
            unique_download_path(&dir, "a.zip", &[]),
            dir.join("a (1).zip")
        );
        std::fs::write(dir.join("a (1).zip"), "").unwrap();
        assert_eq!(
            unique_download_path(&dir, "a.zip", &[]),
            dir.join("a (2).zip")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_suggested_name_cannot_leave_the_folder() {
        let dir = Path::new("/nowhere");
        assert_eq!(
            unique_download_path(dir, "../../etc/passwd", &[]),
            dir.join("passwd")
        );
        assert_eq!(
            unique_download_path(dir, "..\\windows\\x.exe", &[]),
            dir.join("x.exe")
        );
        assert_eq!(unique_download_path(dir, "..", &[]), dir.join("download"));
        assert_eq!(unique_download_path(dir, "", &[]), dir.join("download"));
    }

    #[test]
    fn a_name_cannot_turn_its_own_text_around() {
        let dir = Path::new("/nowhere");
        assert_eq!(
            unique_download_path(dir, "invoice\u{202e}fdp.exe", &[]),
            dir.join("invoicefdp.exe")
        );
        assert_eq!(
            without_bidi_controls("\u{2066}a\u{2067}b\u{2068}c\u{2069}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}.pdf"),
            "abc.pdf"
        );
        // Letters of a right-to-left script are a name like any other.
        assert_eq!(without_bidi_controls("שלום.txt"), "שלום.txt");
    }

    #[test]
    fn two_downloads_of_one_name_do_not_share_a_file() {
        let dir = Path::new("/nowhere");
        let first = unique_download_path(dir, "a.zip", &[]);
        let second = unique_download_path(dir, "a.zip", std::slice::from_ref(&first));
        assert_eq!(second, dir.join("a (1).zip"));
    }

    #[test]
    fn a_host_is_the_part_of_an_address_that_names_the_site() {
        assert!(is_at_host(
            "https://Bank.example:8443/in?x=1",
            "bank.example"
        ));
        assert!(is_at_host("https://bank.example", "bank.example"));
        assert!(!is_at_host(
            "https://bank.example@evil.example/",
            "bank.example"
        ));
        assert!(!is_at_host(
            "https://bank.example.evil.example/",
            "bank.example"
        ));
        assert!(!is_at_host("about:blank", ""));
    }

    #[test]
    fn a_hidden_file_keeps_its_whole_name() {
        let dir = Path::new("/nowhere");
        assert_eq!(
            unique_download_path(dir, "archive", &[]),
            dir.join("archive")
        );
        assert_eq!(unique_download_path(dir, "a.b.c", &[]), dir.join("a.b.c"));
    }

    #[test]
    fn only_what_chromium_can_show_counts_as_a_browser_url() {
        for url in [
            "https://example.com/a:b",
            "HTTP://example.com",
            "about:blank",
            "chrome-error://chromewebdata/",
            "chrome-extension://abc/manage.html",
            "blob:https://example.com/1",
            "",
        ] {
            assert!(is_browser_url(url), "{url}");
        }
        for url in ["mailto:a@example.com", "zoommtg://zoom.us/join", "tel:123"] {
            assert!(!is_browser_url(url), "{url}");
        }
    }

    #[test]
    fn a_blank_frame_has_its_creator_s_origin() {
        for url in [
            "",
            "about:blank",
            "ABOUT:BLANK",
            "about:blank#x",
            "about:srcdoc",
        ] {
            assert!(inherits_origin(url), "{url}");
        }
        for url in [
            "https://ads.example/frame",
            "about:blankx",
            "data:text/html,hi",
            "blob:https://ads.example/1",
        ] {
            assert!(!inherits_origin(url), "{url}");
        }
    }

    #[test]
    fn a_request_says_its_id() {
        assert_eq!(PageRequest::Unresponsive { id: 7 }.id(), 7);
        let dialog = PageRequest::Dialog {
            id: 3,
            kind: DialogKind::Alert,
            origin: String::new(),
            message: String::new(),
        };
        assert_eq!(dialog.id(), 3);
    }
}
