//! Safari, from the file it exports.
//!
//! macOS keeps Safari's own folder from every other app, so nothing of it can
//! be read where it is. Instead the user chooses File > Export Browsing Data
//! to File… in Safari, which saves a .zip, and picks that file here. In it:
//! - `Bookmarks.html`, in the old Netscape bookmarks format that every browser
//!   can read: `<DT><H3>` for a folder, `<DT><A HREF=…>` for a bookmark, and a
//!   `<DL>` around what is in each folder. Safari's Favorites and Reading List
//!   come as folders like any other.
//! - `History.json`, a list of pages with when each was last visited. No real
//!   export was at hand when this was written, so it is read loosely: the list
//!   at the top or under `history`, and a time in microseconds, milliseconds
//!   or seconds since the Unix epoch, told apart by size.
//! - `Passwords.csv`, which is never unpacked here. Chromium's password
//!   manager reads such a file, but only from its own page, so the user is
//!   told where to take it.
//! - `Extensions.json`, `PaymentCards.json` and whatever else, left alone.
//!
//! The .zip is someone's file, so it is opened with macOS's own `unzip` and
//! with care: only the few files above are taken out, each under a name of
//! this file's choosing in a private folder that goes again when done, and
//! each only up to a size. A name that points out of the archive, or one too
//! many entries, and the file is not read.

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{
    fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::Value;

use super::{
    bookmarks::{self, Found, MAX_DEPTH},
    clean,
    history::Visited,
    is_web_address,
    plan::{count_links, FolderItem, Item, Link},
    MAX_FILE,
};
use crate::url::display_host;

/// macOS's own unzip.
const UNZIP: &str = "/usr/bin/unzip";
/// The most entries a Safari export could reasonably have. It has five.
const MAX_ENTRIES: usize = 10_000;
/// The most the list of entries may run to.
const MAX_LISTING: usize = 8 * 1024 * 1024;
/// The biggest `History.json` worth reading. Years of browsing are tens of
/// megabytes.
const MAX_HISTORY_FILE: u64 = 256 * 1024 * 1024;
/// The most bookmarks, and pages of history, read from one export.
const MAX_BOOKMARKS: usize = 100_000;
const MAX_PAGES: usize = 1_000_000;

const BOOKMARKS: &str = "Bookmarks.html";
const HISTORY: &str = "History.json";
const PASSWORDS: &str = "Passwords.csv";
/// What else Safari puts in an export, which says that it is one.
const OTHERS: [&str; 3] = ["Extensions.json", "PaymentCards.json", "CreditCards.json"];

const NOT_AN_EXPORT: &str = "That file isn't one Safari exported. In Safari, choose File > Export Browsing Data to File…, then choose the .zip file it saves.";
const NOTHING_IN_IT: &str = "That export has no bookmarks, history or passwords in it. Export again from Safari with those ticked.";

/// What a Safari export has that can come over.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Export {
    pub bookmarks: Found,
    pub history: Vec<Visited>,
    pub warnings: Vec<String>,
}

/// Reads an export Safari saved. Slow on a long history, so keep it off the
/// main thread. `saves_passwords` is whether this build keeps passwords at
/// all, which changes what the user is told about them.
pub fn read_export(zip: &Path, saves_passwords: bool) -> Result<Export, String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (zip, saves_passwords);
        return Err("Safari import is unsupported on this platform".into());
    }
    #[cfg(target_os = "macos")]
    read_export_in(zip, saves_passwords, &std::env::temp_dir())
}

/// As [`read_export`], unpacking into a folder made inside `scratch`.
pub(super) fn read_export_in(
    zip: &Path,
    saves_passwords: bool,
    scratch: &Path,
) -> Result<Export, String> {
    // A path that starts with a dash would be taken for an option.
    let zip = if zip.is_absolute() {
        zip.to_path_buf()
    } else {
        Path::new(".").join(zip)
    };
    if !looks_like_zip(&zip) {
        return Err(NOT_AN_EXPORT.into());
    }
    let names = list(&zip)?;
    let find = |wanted: &str| find_entry(&names, wanted);
    let (bookmarks_entry, history_entry) = (find(BOOKMARKS), find(HISTORY));
    let has_passwords = find(PASSWORDS).is_some();
    if bookmarks_entry.is_none() && history_entry.is_none() && !has_passwords {
        let is_export = OTHERS.iter().any(|other| find(other).is_some());
        return Err(if is_export {
            NOTHING_IN_IT
        } else {
            NOT_AN_EXPORT
        }
        .into());
    }

    let folder =
        Unpacked::new(scratch).map_err(|_| "There was nowhere to unpack that file.".to_string())?;
    let mut export = Export::default();
    if let Some(entry) = bookmarks_entry {
        match folder.take(&zip, entry, "bookmarks.html", MAX_FILE) {
            Ok(path) => match fs::read(&path)
                .ok()
                .map(|bytes| parse_bookmarks(&String::from_utf8_lossy(&bytes)))
            {
                Some(Ok(found)) => export.bookmarks = found,
                _ => export
                    .warnings
                    .push("Safari's bookmarks couldn't be read, so they stay behind.".into()),
            },
            Err(Unpack::TooBig) => export
                .warnings
                .push("Safari's bookmarks are too big to import, so they stay behind.".into()),
            Err(Unpack::Failed) => export
                .warnings
                .push("Safari's bookmarks couldn't be unpacked, so they stay behind.".into()),
        }
    }
    if let Some(entry) = history_entry {
        match folder.take(&zip, entry, "history.json", MAX_HISTORY_FILE) {
            Ok(path) => match fs::read(&path).ok().map(|bytes| parse_history(&bytes)) {
                Some(Ok((pages, warnings))) => {
                    export.history = pages;
                    export.warnings.extend(warnings);
                }
                _ => export
                    .warnings
                    .push("Safari's history couldn't be read, so it stays behind.".into()),
            },
            Err(Unpack::TooBig) => export
                .warnings
                .push("Safari's history is too big to import, so it stays behind.".into()),
            Err(Unpack::Failed) => export
                .warnings
                .push("Safari's history couldn't be unpacked, so it stays behind.".into()),
        }
    }
    drop(folder);
    if has_passwords {
        export.warnings.push(if saves_passwords {
            concat!(
                "Passwords don't come over from here. Open the file Safari saved to unpack it, then import Passwords.csv under Passwords in ",
                crate::brand::short_name!(),
                "'s Settings, and delete it afterwards."
            )
            .into()
        } else {
            concat!(
                "Passwords stay behind: this build of ",
                crate::brand::short_name!(),
                " doesn't save them."
            )
            .into()
        });
    }
    Ok(export)
}

/// A .zip starts with a local file header, or with the end of an empty one.
fn looks_like_zip(path: &Path) -> bool {
    let mut start = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut start))
        .is_ok()
        && (start == *b"PK\x03\x04" || start == *b"PK\x05\x06")
}

/// Runs a tool and keeps what it prints, up to `limit` bytes. More than that
/// and it is stopped, and this is `Err(true)`; a tool that fails is
/// `Err(false)`.
fn run_capped(command: &mut Command, limit: u64, mut out: impl std::io::Write) -> Result<(), bool> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| false)?;
    let mut stdout = child.stdout.take().ok_or(false)?;
    let mut taken = (&mut stdout).take(limit + 1);
    let copied = std::io::copy(&mut taken, &mut out);
    let too_big = copied.as_ref().is_ok_and(|&copied| copied > limit);
    if too_big || copied.is_err() {
        child.kill().ok();
    }
    drop(stdout);
    let status = child.wait().map_err(|_| false)?;
    if too_big {
        return Err(true);
    }
    // 1 is a warning that something in the archive is odd; what was asked
    // for still came.
    match (copied, status.code()) {
        (Ok(_), Some(0 | 1)) => Ok(()),
        _ => Err(false),
    }
}

/// The names of the entries in a .zip, as stored.
fn list(zip: &Path) -> Result<Vec<String>, String> {
    let mut listing = Vec::new();
    match run_capped(
        Command::new(UNZIP).arg("-Z1").arg(zip),
        MAX_LISTING as u64,
        &mut listing,
    ) {
        Ok(()) => {}
        Err(true) => return Err("That file has far too much in it to be a Safari export.".into()),
        Err(false) => return Err(NOT_AN_EXPORT.into()),
    }
    let names: Vec<String> = listing
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        // A name that isn't UTF-8 is none of Safari's.
        .filter_map(|line| String::from_utf8(line.to_vec()).ok())
        .collect();
    if names.len() > MAX_ENTRIES {
        return Err("That file has far too much in it to be a Safari export.".into());
    }
    Ok(names)
}

/// The entry that is `wanted`, at the top of the archive or in one folder
/// there, the top first. Names that could point out of the archive, or that
/// unzip would take as a pattern, are never picked, and macOS's `__MACOSX`
/// leftovers are not Safari's.
fn find_entry<'a>(names: &'a [String], wanted: &str) -> Option<&'a str> {
    let safe = |name: &str| {
        !name.starts_with('/')
            && !name.contains(['\\', '*', '?', '[', ']'])
            && !name.chars().any(char::is_control)
            && name.split('/').all(|part| part != ".." && part != ".")
            && !name.starts_with("__MACOSX/")
    };
    let at = |depth: usize| {
        names.iter().map(String::as_str).find(|name| {
            let parts: Vec<&str> = name.split('/').collect();
            safe(name)
                && parts.len() == depth
                && parts
                    .last()
                    .is_some_and(|last| last.eq_ignore_ascii_case(wanted))
                && parts.iter().all(|part| !part.is_empty())
        })
    };
    at(1).or_else(|| at(2))
}

/// Why an entry could not be taken out.
#[derive(Debug, PartialEq)]
enum Unpack {
    TooBig,
    Failed,
}

/// A private folder for what is taken out of the archive, gone when dropped.
struct Unpacked(PathBuf);

static NEXT_FOLDER: AtomicU64 = AtomicU64::new(0);

impl Unpacked {
    fn new(inside: &Path) -> std::io::Result<Self> {
        let number = NEXT_FOLDER.fetch_add(1, Ordering::Relaxed);
        let dir = inside.join(format!(".orbit-safari-{}-{number}", std::process::id()));
        // Only this user can look in, and a folder already there is not ours.
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&dir)?;
        Ok(Self(dir))
    }

    /// Takes one entry out into a file named `as_name`, up to `limit` bytes.
    /// The archive's name for it is only ever what unzip is asked for, never
    /// a path on disk.
    fn take(&self, zip: &Path, entry: &str, as_name: &str, limit: u64) -> Result<PathBuf, Unpack> {
        let path = self.0.join(as_name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| Unpack::Failed)?;
        let mut file = std::io::BufWriter::new(file);
        let taken = run_capped(
            Command::new(UNZIP).args(["-p", "-qq"]).arg(zip).arg(entry),
            limit,
            &mut file,
        );
        let flushed = file.flush();
        drop(file);
        match taken {
            Ok(()) if flushed.is_ok() => Ok(path),
            Err(true) => {
                fs::remove_file(&path).ok();
                Err(Unpack::TooBig)
            }
            _ => {
                fs::remove_file(&path).ok();
                Err(Unpack::Failed)
            }
        }
    }
}

impl Drop for Unpacked {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

// Bookmarks.

/// A piece of an HTML file: a tag opening, with what is in it after its
/// name, a tag closing, or text.
#[derive(Debug, PartialEq)]
enum Token<'a> {
    Open(String, &'a str),
    Close(String),
    Text(&'a str),
}

/// Cuts HTML into tags and text. Comments and `<!DOCTYPE …>` are skipped, and
/// a `<` that starts no tag is text.
struct Lexer<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let Some(body) = self.rest.strip_prefix('<') else {
                let end = self.rest.find('<').unwrap_or(self.rest.len());
                let (text, rest) = self.rest.split_at(end);
                self.rest = rest;
                return Some(Token::Text(text));
            };
            if let Some(comment) = body.strip_prefix("!--") {
                self.rest = comment.find("-->").map_or("", |end| &comment[end + 3..]);
                continue;
            }
            if body.starts_with(['!', '?']) {
                self.rest = body.find('>').map_or("", |end| &body[end + 1..]);
                continue;
            }
            let (closing, named) = match body.strip_prefix('/') {
                Some(named) => (true, named),
                None => (false, body),
            };
            let name_end = named
                .find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(named.len());
            if name_end == 0 {
                let (text, rest) = self.rest.split_at(1);
                self.rest = rest;
                return Some(Token::Text(text));
            }
            let name = named[..name_end].to_ascii_lowercase();
            let after = &named[name_end..];
            // The tag ends at the first `>` outside quotes.
            let mut quote = None;
            let end = after.char_indices().find_map(|(at, c)| {
                match (quote, c) {
                    (None, '"' | '\'') => quote = Some(c),
                    (Some(open), _) if c == open => quote = None,
                    (None, '>') => return Some(at),
                    _ => {}
                }
                None
            });
            let (inside, rest) = match end {
                Some(end) => (&after[..end], &after[end + 1..]),
                None => (after, ""),
            };
            self.rest = rest;
            return Some(if closing {
                Token::Close(name)
            } else {
                Token::Open(name, inside)
            });
        }
    }
}

/// The value of one attribute of a tag, by its name in any case.
fn attribute(inside: &str, wanted: &str) -> Option<String> {
    let mut rest = inside.trim_start_matches('/');
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if rest.is_empty() {
            return None;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '=' || c == '/')
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        rest = rest[name_end..].trim_start();
        let value = match rest.strip_prefix('=') {
            Some(after) => {
                let after = after.trim_start();
                match after.chars().next() {
                    Some(quote @ ('"' | '\'')) => {
                        let inner = &after[1..];
                        let end = inner.find(quote).unwrap_or(inner.len());
                        rest = inner.get(end + 1..).unwrap_or("");
                        &inner[..end]
                    }
                    _ => {
                        let end = after.find(char::is_whitespace).unwrap_or(after.len());
                        rest = &after[end..];
                        &after[..end]
                    }
                }
            }
            None => "",
        };
        if name.eq_ignore_ascii_case(wanted) {
            return Some(unescape(value));
        }
    }
}

/// Text with HTML's `&amp;`, `&#39;` and the like turned back into what they
/// stand for. One it does not know stays as it is.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = rest.get(1..).and_then(|after| {
            let end = after.find(';').filter(|&end| end <= 10)?;
            let name = &after[..end];
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => ' ',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let code = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, end + 2))
        });
        match decoded {
            Some((c, length)) => {
                out.push(c);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// A `<DL>` being read: a folder's contents, or the file's own list.
struct Frame {
    /// The folder's name; none for the list around everything.
    title: Option<String>,
    items: Vec<Item>,
    /// Too deep to be a folder of its own: its bookmarks go up a level.
    flat: bool,
}

/// What is being read between a tag and its end: a bookmark's title, or a
/// folder's name.
enum Capture {
    Link { url: String, text: String },
    Folder { text: String },
}

struct BookmarkReader {
    stack: Vec<Frame>,
    /// What is outside every `<DL>`, which a file that leaves them out has.
    top: Vec<Item>,
    /// A folder's name, waiting for its `<DL>`.
    pending: Option<String>,
    capture: Option<Capture>,
    links: usize,
    left_out: usize,
    too_deep: bool,
    cut_short: bool,
}

impl BookmarkReader {
    fn here(&mut self) -> &mut Vec<Item> {
        match self.stack.last_mut() {
            Some(frame) => &mut frame.items,
            None => &mut self.top,
        }
    }

    /// A folder whose name came with no `<DL>` after it is empty.
    fn settle_pending(&mut self) {
        if let Some(title) = self.pending.take() {
            self.here().push(Item::Folder(FolderItem {
                title,
                collapsed: true,
                items: Vec::new(),
            }));
        }
    }

    fn open_list(&mut self) {
        let title = self.pending.take();
        let depth = self
            .stack
            .iter()
            .filter(|frame| frame.title.is_some())
            .count();
        let flat = title.is_some() && depth >= MAX_DEPTH;
        self.too_deep |= flat;
        self.stack.push(Frame {
            title,
            items: Vec::new(),
            flat,
        });
    }

    fn close_list(&mut self) {
        self.settle_pending();
        let Some(frame) = self.stack.pop() else {
            return;
        };
        match frame.title {
            Some(title) if !frame.flat => self.here().push(Item::Folder(FolderItem {
                title,
                collapsed: true,
                items: frame.items,
            })),
            _ => self.here().extend(frame.items),
        }
    }

    fn add_link(&mut self, url: String, text: &str) {
        if !is_web_address(&url) {
            self.left_out += 1;
            return;
        }
        if self.links >= MAX_BOOKMARKS {
            self.cut_short = true;
            return;
        }
        self.links += 1;
        let url = url.trim().to_string();
        let title = clean(&unescape(text));
        let title = if title.is_empty() {
            display_host(&url)
        } else {
            title
        };
        self.here().push(Item::Link(Link { url, title }));
    }
}

/// Reads a bookmarks file in the Netscape format, as Safari exports it, into
/// the tree the other browsers' bookmarks come in. Tags it does not know are
/// passed over, and lists left open are closed at the end. Only a file with
/// neither a list nor a bookmark in it is an error.
pub(super) fn parse_bookmarks(html: &str) -> Result<Found, String> {
    let mut reader = BookmarkReader {
        stack: Vec::new(),
        top: Vec::new(),
        pending: None,
        capture: None,
        links: 0,
        left_out: 0,
        too_deep: false,
        cut_short: false,
    };
    let mut any = false;
    for token in (Lexer { rest: html }) {
        match token {
            Token::Text(text) => match &mut reader.capture {
                Some(Capture::Link { text: into, .. } | Capture::Folder { text: into }) => {
                    into.push_str(text)
                }
                None => {}
            },
            Token::Open(name, inside) => match name.as_str() {
                "a" => {
                    reader.settle_pending();
                    any = true;
                    reader.capture = Some(Capture::Link {
                        url: attribute(inside, "href").unwrap_or_default(),
                        text: String::new(),
                    });
                }
                "h3" => {
                    reader.settle_pending();
                    reader.capture = Some(Capture::Folder {
                        text: String::new(),
                    });
                }
                "dl" => {
                    any = true;
                    reader.capture = None;
                    reader.open_list();
                }
                _ => {}
            },
            Token::Close(name) => match (name.as_str(), reader.capture.take()) {
                ("a", Some(Capture::Link { url, text })) => reader.add_link(url, &text),
                ("h3", Some(Capture::Folder { text })) => {
                    let title = clean(&unescape(&text));
                    reader.pending = Some(if title.is_empty() {
                        "Folder".into()
                    } else {
                        title
                    });
                }
                ("dl", _) => reader.close_list(),
                // Any other end, such as a `</DT>`, leaves what is being read.
                (_, capture) => reader.capture = capture,
            },
        }
    }
    // A bookmark whose `</A>` never came still counts.
    if let Some(Capture::Link { url, text }) = reader.capture.take() {
        reader.add_link(url, &text);
    }
    while !reader.stack.is_empty() {
        reader.close_list();
    }
    reader.settle_pending();
    if !any {
        return Err("the bookmarks could not be read".into());
    }
    let mut warnings = bookmarks::warnings(reader.left_out, reader.too_deep);
    if reader.cut_short {
        warnings.push(format!(
            "Only the first {MAX_BOOKMARKS} bookmarks were looked at, so some stay behind."
        ));
    }
    let items = reader.top;
    Ok(Found {
        count: count_links(&items),
        items,
        warnings,
    })
}

// History.

/// The keys a page's time might be under, the likeliest first.
const TIME_KEYS: [&str; 6] = [
    "time_usec",
    "time",
    "timestamp",
    "last_visited",
    "last_visit_time",
    "visit_time",
];

/// A time as milliseconds since the Unix epoch, from microseconds,
/// milliseconds or seconds since then. They are told apart by size: now is
/// about 1.7e15 in microseconds, 1.7e12 in milliseconds and 1.7e9 in seconds,
/// and each line is drawn at a time in 1973 in the smaller unit.
pub(super) fn unix_ms(value: &Value) -> Option<i64> {
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !number.is_finite() || number <= 0.0 {
        return None;
    }
    let ms = if number >= 1e14 {
        number / 1000.0
    } else if number >= 1e11 {
        number
    } else {
        number * 1000.0
    };
    // Beyond the year 9999 is no time anyone browsed.
    (ms < 253_402_300_800_000.0).then(|| ms.round() as i64)
}

/// Reads `History.json`: the pages, each once, and what is said about those
/// that stay behind. An error only if it is not a list of pages at all.
pub(super) fn parse_history(json: &[u8]) -> Result<(Vec<Visited>, Vec<String>), String> {
    let root: Value =
        serde_json::from_slice(json).map_err(|_| "the history could not be read".to_string())?;
    let entries = match &root {
        Value::Array(entries) => entries,
        Value::Object(object) => match object.get("history") {
            Some(Value::Array(entries)) => entries,
            _ => return Err("the history could not be read".into()),
        },
        _ => return Err("the history could not be read".into()),
    };
    let mut pages: Vec<Visited> = Vec::new();
    let mut by_url: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let (mut timeless, mut cut_short) = (0usize, false);
    for entry in entries {
        let Some(url) = entry.get("url").and_then(Value::as_str) else {
            continue;
        };
        // Safari's own pages, files and the like stay, as from any browser.
        if !is_web_address(url) {
            continue;
        }
        let url = url.trim();
        let Some(time) = TIME_KEYS
            .iter()
            .find_map(|key| entry.get(*key).and_then(unix_ms))
        else {
            timeless += 1;
            continue;
        };
        let title = entry
            .get("title")
            .and_then(Value::as_str)
            .map(clean)
            .unwrap_or_default();
        let visit_count = entry
            .get("visit_count")
            .and_then(Value::as_i64)
            .unwrap_or(1)
            .clamp(1, i64::from(u32::MAX));
        match by_url.get(url) {
            Some(&at) => {
                let page = &mut pages[at];
                page.visit_count = page.visit_count.max(visit_count);
                if !page.times.contains(&time) {
                    page.times.push(time);
                }
                if page.title.is_empty() {
                    page.title = title;
                }
            }
            None if pages.len() >= MAX_PAGES => cut_short = true,
            None => {
                by_url.insert(url.to_string(), pages.len());
                pages.push(Visited {
                    url: url.to_string(),
                    title,
                    visit_count,
                    times: vec![time],
                });
            }
        }
    }
    let mut warnings = Vec::new();
    match timeless {
        0 => {}
        1 => warnings
            .push("1 page of history has no time it was visited, so it stays behind.".into()),
        n => warnings.push(format!(
            "{n} pages of history have no time they were visited, so they stay behind."
        )),
    }
    if cut_short {
        warnings.push(format!(
            "Only the first {MAX_PAGES} pages of history were looked at, so some stay behind."
        ));
    }
    Ok((pages, warnings))
}
