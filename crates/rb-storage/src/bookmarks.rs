//! Per-profile bookmark store with strict `http`/`https` URL validation, bounded titles,
//! `(url, folder)` deduplication, and atomic JSON persistence.
//!
//! Persistence lives inside the profile directory (the same isolation unit used by
//! [`crate::downloads`]): one JSON document per profile, written with a private `.tmp` staging
//! file, `fsync`, and a same-directory atomic rename so readers never observe a partial file.
//! An unparsable document is quarantined next to the original and the store recovers empty
//! rather than refusing to start.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

/// Hard cap on stored bookmarks per profile.
pub const MAX_BOOKMARKS: usize = 50_000;
/// Maximum bookmark title length, measured in Unicode scalar values.
pub const MAX_TITLE_CHARS: usize = 512;
/// File name of the per-profile bookmark document.
pub const BOOKMARKS_FILE_NAME: &str = "bookmarks.json";

#[derive(Debug, Error)]
pub enum BookmarkError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid bookmark URL ({0})")]
    InvalidUrl(&'static str),
    #[error("bookmark title exceeds {MAX_TITLE_CHARS} characters")]
    TitleTooLong,
    #[error("bookmark limit of {0} entries reached")]
    CapacityExceeded(usize),
    #[error("bookmark id {0} not found")]
    NotFound(u64),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub folder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BookmarkDb {
    version: u32,
    next_id: u64,
    entries: Vec<Bookmark>,
}

impl Default for BookmarkDb {
    fn default() -> Self {
        Self {
            version: 1,
            next_id: 1,
            entries: Vec::new(),
        }
    }
}

/// A bookmark collection bound to one profile directory.
#[derive(Debug, Clone)]
pub struct BookmarkStore {
    path: PathBuf,
    db: BookmarkDb,
    max_entries: usize,
}

impl BookmarkStore {
    /// Open (or create) the bookmark store for `profile_dir`.
    pub fn open(profile_dir: &Path) -> Result<Self, BookmarkError> {
        Self::with_max_entries(profile_dir, MAX_BOOKMARKS)
    }

    /// Open the store with a custom entry cap. Used by tests and constrained profiles.
    pub fn with_max_entries(profile_dir: &Path, max_entries: usize) -> Result<Self, BookmarkError> {
        fs::create_dir_all(profile_dir)?;
        let path = profile_dir.join(BOOKMARKS_FILE_NAME);
        let db = load_or_recover(&path)?;
        Ok(Self {
            path,
            db,
            max_entries: max_entries.max(1),
        })
    }

    /// Path of the backing document (inside the profile directory).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Add a bookmark unless the same `(url, folder)` pair already exists, in which case the
    /// existing id is returned unchanged.
    pub fn add(&mut self, url: &str, title: &str, folder: &str) -> Result<u64, BookmarkError> {
        let url = normalize_url(url)?;
        let title = normalize_title(title)?;
        let folder = normalize_folder(folder);
        if let Some(existing) = self
            .db
            .entries
            .iter()
            .find(|b| b.url == url && b.folder == folder)
        {
            return Ok(existing.id);
        }
        if self.db.entries.len() >= self.max_entries {
            return Err(BookmarkError::CapacityExceeded(self.max_entries));
        }
        let id = self.db.next_id;
        self.db.next_id += 1;
        self.db.entries.push(Bookmark {
            id,
            url,
            title,
            folder,
        });
        self.persist()?;
        Ok(id)
    }

    /// Remove a bookmark. Returns `true` when an entry was deleted.
    pub fn remove(&mut self, id: u64) -> Result<bool, BookmarkError> {
        let before = self.db.entries.len();
        self.db.entries.retain(|b| b.id != id);
        if self.db.entries.len() == before {
            return Ok(false);
        }
        self.persist()?;
        Ok(true)
    }

    /// Replace a bookmark's title after validating the length cap.
    pub fn rename(&mut self, id: u64, title: &str) -> Result<(), BookmarkError> {
        let title = normalize_title(title)?;
        let entry = self
            .db
            .entries
            .iter_mut()
            .find(|b| b.id == id)
            .ok_or(BookmarkError::NotFound(id))?;
        entry.title = title;
        self.persist()
    }

    /// Move a bookmark into `folder`. If the target folder already holds the same URL the moved
    /// entry is merged away so the `(url, folder)` dedupe invariant is preserved.
    pub fn move_to(&mut self, id: u64, folder: &str) -> Result<(), BookmarkError> {
        let folder = normalize_folder(folder);
        let index = self
            .db
            .entries
            .iter()
            .position(|b| b.id == id)
            .ok_or(BookmarkError::NotFound(id))?;
        let url = self.db.entries[index].url.clone();
        if self.db.entries[index].folder == folder {
            return Ok(());
        }
        if let Some(dupe) = self
            .db
            .entries
            .iter()
            .position(|b| b.id != id && b.url == url && b.folder == folder)
        {
            self.db.entries.remove(dupe);
            let index = self
                .db
                .entries
                .iter()
                .position(|b| b.id == id)
                .ok_or(BookmarkError::NotFound(id))?;
            self.db.entries[index].folder = folder;
        } else {
            self.db.entries[index].folder = folder;
        }
        self.persist()
    }

    /// Bookmarks in `folder`, in insertion order. An empty folder means the profile root.
    pub fn list(&self, folder: &str) -> Vec<&Bookmark> {
        let folder = normalize_folder(folder);
        self.db
            .entries
            .iter()
            .filter(|b| b.folder == folder)
            .collect()
    }

    /// Case-insensitive substring search over URL and title, in insertion order.
    pub fn find(&self, query: &str) -> Vec<&Bookmark> {
        let needle = query.to_lowercase();
        self.db
            .entries
            .iter()
            .filter(|b| {
                b.url.to_lowercase().contains(&needle) || b.title.to_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Number of stored bookmarks.
    pub fn len(&self) -> usize {
        self.db.entries.len()
    }

    /// True when the profile has no bookmarks.
    pub fn is_empty(&self) -> bool {
        self.db.entries.is_empty()
    }

    fn persist(&self) -> Result<(), BookmarkError> {
        let bytes = serde_json::to_vec(&self.db)?;
        write_json_atomic(&self.path, &bytes)?;
        Ok(())
    }
}

fn normalize_url(raw: &str) -> Result<String, BookmarkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BookmarkError::InvalidUrl("empty URL or control characters"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| BookmarkError::InvalidUrl("malformed URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BookmarkError::InvalidUrl("scheme must be http or https"));
    }
    if parsed.host_str().is_none() || parsed.host_str() == Some("") {
        return Err(BookmarkError::InvalidUrl("URL must include a host"));
    }
    Ok(parsed.to_string())
}

fn normalize_title(title: &str) -> Result<String, BookmarkError> {
    let trimmed = title.trim();
    if trimmed.chars().count() > MAX_TITLE_CHARS {
        return Err(BookmarkError::TitleTooLong);
    }
    Ok(trimmed.to_string())
}

fn normalize_folder(folder: &str) -> String {
    folder.trim().to_string()
}

/// Load the document at `path`, quarantining an unreadable one and recovering an empty store.
fn load_or_recover(path: &Path) -> Result<BookmarkDb, BookmarkError> {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<BookmarkDb>(&bytes) {
            Ok(db) => Ok(db),
            Err(_) => {
                quarantine(path)?;
                Ok(BookmarkDb::default())
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(BookmarkDb::default()),
        Err(err) => Err(BookmarkError::Io(err)),
    }
}

/// Move a corrupt document aside so it is preserved but never re-read.
fn quarantine(path: &Path) -> Result<(), BookmarkError> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bookmarks.json".to_string());
    let corrupt = path.with_file_name(format!("{name}.corrupt-{stamp}"));
    fs::rename(path, corrupt)?;
    Ok(())
}

/// Write `bytes` to `path` with a private temp file, `fsync`, and an atomic rename.
fn write_json_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Ok(dir_handle) = OpenOptions::new().read(true).open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, BookmarkStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = BookmarkStore::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn add_and_list_roundtrip() {
        let (_dir, mut store) = store();
        let id = store
            .add("https://example.com/a", "Example", "Work")
            .unwrap();
        let items = store.list("Work");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id);
        assert_eq!(items[0].url, "https://example.com/a");
    }

    #[test]
    fn rejects_non_http_schemes() {
        let (_dir, mut store) = store();
        for bad in [
            "javascript:alert(1)",
            "javascript://example.com/",
            "data:text/html,<b>x</b>",
            "data://example.com/",
            "file:///etc/passwd",
            "file://example.com/etc/passwd",
        ] {
            assert!(matches!(
                store.add(bad, "t", ""),
                Err(BookmarkError::InvalidUrl(_))
            ));
        }
        assert!(store.is_empty());
    }

    #[test]
    fn rejects_empty_and_control_urls() {
        let (_dir, mut store) = store();
        assert!(store.add("   ", "t", "").is_err());
        assert!(store.add("https://exa\nmple.com", "t", "").is_err());
        assert!(store.add("https://", "t", "").is_err());
    }

    #[test]
    fn accepts_plain_http() {
        let (_dir, mut store) = store();
        assert!(store.add("http://example.com", "t", "").is_ok());
    }

    #[test]
    fn title_cap_is_enforced() {
        let (_dir, mut store) = store();
        let ok = "a".repeat(MAX_TITLE_CHARS);
        let too_long = "a".repeat(MAX_TITLE_CHARS + 1);
        assert!(store.add("https://example.com", &ok, "").is_ok());
        assert!(matches!(
            store.add("https://example.com/2", &too_long, ""),
            Err(BookmarkError::TitleTooLong)
        ));
    }

    #[test]
    fn dedupes_same_url_and_folder() {
        let (_dir, mut store) = store();
        let first = store.add("https://example.com", "One", "A").unwrap();
        let second = store.add("https://example.com", "Two", "A").unwrap();
        assert_eq!(first, second);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn same_url_different_folder_is_allowed() {
        let (_dir, mut store) = store();
        store.add("https://example.com", "One", "A").unwrap();
        store.add("https://example.com", "One", "B").unwrap();
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn capacity_is_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = BookmarkStore::with_max_entries(dir.path(), 2).unwrap();
        store.add("https://example.com/1", "1", "").unwrap();
        store.add("https://example.com/2", "2", "").unwrap();
        assert!(matches!(
            store.add("https://example.com/3", "3", ""),
            Err(BookmarkError::CapacityExceeded(2))
        ));
    }

    #[test]
    fn remove_and_not_found() {
        let (_dir, mut store) = store();
        let id = store.add("https://example.com", "t", "").unwrap();
        assert!(store.remove(id).unwrap());
        assert!(!store.remove(id).unwrap());
    }

    #[test]
    fn rename_validates_and_updates() {
        let (_dir, mut store) = store();
        let id = store.add("https://example.com", "old", "").unwrap();
        store.rename(id, "new").unwrap();
        assert_eq!(store.find("new").len(), 1);
        assert!(matches!(
            store.rename(id, &"x".repeat(MAX_TITLE_CHARS + 1)),
            Err(BookmarkError::TitleTooLong)
        ));
        assert!(matches!(
            store.rename(999, "x"),
            Err(BookmarkError::NotFound(999))
        ));
    }

    #[test]
    fn move_preserves_dedupe() {
        let (_dir, mut store) = store();
        let a = store.add("https://example.com", "a", "A").unwrap();
        let b = store.add("https://example.com", "b", "B").unwrap();
        store.move_to(a, "B").unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.list("B").len(), 1);
        assert_eq!(store.list("B")[0].id, a);
        assert_ne!(a, b);
    }

    #[test]
    fn find_is_case_insensitive() {
        let (_dir, mut store) = store();
        store
            .add("https://Example.com/Rust", "The Book", "")
            .unwrap();
        assert_eq!(store.find("example").len(), 1);
        assert_eq!(store.find("book").len(), 1);
        assert_eq!(store.find("missing").len(), 0);
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut store = BookmarkStore::open(dir.path()).unwrap();
            store.add("https://example.com", "t", "F").unwrap();
        }
        let reopened = BookmarkStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.list("F").len(), 1);
    }

    #[test]
    fn recovers_from_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(BOOKMARKS_FILE_NAME), b"{ not json").unwrap();
        let store = BookmarkStore::open(dir.path()).unwrap();
        assert!(store.is_empty());
        let quarantined = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(quarantined, "corrupt document should be quarantined");
    }

    #[test]
    fn atomic_write_leaves_no_temp_file() {
        let (dir, mut store) = store();
        store.add("https://example.com", "t", "").unwrap();
        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftovers, "atomic write must not leave a .tmp file");
    }

    #[test]
    fn profiles_are_isolated() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let mut sa = BookmarkStore::open(a.path()).unwrap();
        let sb = BookmarkStore::open(b.path()).unwrap();
        sa.add("https://example.com", "t", "").unwrap();
        assert_eq!(sa.len(), 1);
        assert!(sb.is_empty());
    }
}
