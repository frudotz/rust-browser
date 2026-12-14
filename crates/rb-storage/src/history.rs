//! Per-profile browsing-history store with strict `http`/`https` URL validation, visit
//! upserting (`visit_count` + `last_visit`), range deletion, search, and atomic JSON
//! persistence.
//!
//! Persistence mirrors [`crate::downloads`] isolation: one document inside the profile
//! directory, written through a private `.tmp` staging file, `fsync`, and a same-directory
//! atomic rename. A corrupt document is quarantined and the store recovers empty.
//!
//! Ephemeral/incognito profiles discard observations: [`HistoryStore::ephemeral`] makes
//! [`HistoryStore::record_visit`] a no-op and never touches disk.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

/// Hard cap on retained history entries per profile.
pub const MAX_HISTORY: usize = 50_000;
/// Maximum stored title length, measured in Unicode scalar values.
pub const MAX_TITLE_CHARS: usize = 512;
/// File name of the per-profile history document.
pub const HISTORY_FILE_NAME: &str = "history.json";

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid history URL ({0})")]
    InvalidUrl(&'static str),
    #[error("history title exceeds {MAX_TITLE_CHARS} characters")]
    TitleTooLong,
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub url: String,
    pub title: String,
    pub visit_count: u64,
    pub first_visit: i64,
    pub last_visit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistoryDb {
    version: u32,
    entries: Vec<Visit>,
}

impl Default for HistoryDb {
    fn default() -> Self {
        Self {
            version: 1,
            entries: Vec::new(),
        }
    }
}

/// A browsing-history collection bound to one profile directory.
#[derive(Debug, Clone)]
pub struct HistoryStore {
    path: Option<PathBuf>,
    db: HistoryDb,
    ephemeral: bool,
    max_entries: usize,
}

impl HistoryStore {
    /// Open (or create) the persistent history store for `profile_dir`.
    pub fn open(profile_dir: &Path) -> Result<Self, HistoryError> {
        Self::with_max_entries(profile_dir, MAX_HISTORY)
    }

    /// Open the store with a custom entry cap. Used by tests and constrained profiles.
    pub fn with_max_entries(profile_dir: &Path, max_entries: usize) -> Result<Self, HistoryError> {
        fs::create_dir_all(profile_dir)?;
        let path = profile_dir.join(HISTORY_FILE_NAME);
        let db = load_or_recover(&path)?;
        Ok(Self {
            path: Some(path),
            db,
            ephemeral: false,
            max_entries: max_entries.max(1),
        })
    }

    /// An ephemeral (incognito) store: recording is a no-op and nothing is persisted.
    pub fn ephemeral() -> Self {
        Self {
            path: None,
            db: HistoryDb::default(),
            ephemeral: true,
            max_entries: MAX_HISTORY,
        }
    }

    /// True when this store discards observations (incognito).
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Path of the backing document, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Record a visit. Non-`http(s)` URLs are ignored. Repeated URLs upsert the existing
    /// entry, bumping `visit_count` and `last_visit`. Ephemeral stores do nothing.
    pub fn record_visit(&mut self, url: &str, title: &str, ts: i64) -> Result<(), HistoryError> {
        if self.ephemeral {
            return Ok(());
        }
        let Ok(url) = normalize_url(url) else {
            return Ok(());
        };
        let title = normalize_title(title)?;
        if let Some(entry) = self.db.entries.iter_mut().find(|e| e.url == url) {
            entry.visit_count += 1;
            entry.last_visit = ts.max(entry.last_visit);
            entry.first_visit = entry.first_visit.min(ts);
            if !title.is_empty() {
                entry.title = title;
            }
        } else {
            self.db.entries.push(Visit {
                url,
                title,
                visit_count: 1,
                first_visit: ts,
                last_visit: ts,
            });
            self.evict_if_needed();
        }
        self.persist()
    }

    /// Most recently visited entries first, capped at `limit`.
    pub fn list_recent(&self, limit: usize) -> Vec<&Visit> {
        let mut all: Vec<&Visit> = self.db.entries.iter().collect();
        all.sort_by_key(|v| std::cmp::Reverse(v.last_visit));
        all.truncate(limit);
        all
    }

    /// Case-insensitive substring search over URL and title, newest first.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&Visit> {
        let needle = query.to_lowercase();
        let mut hits: Vec<&Visit> = self
            .db
            .entries
            .iter()
            .filter(|e| {
                e.url.to_lowercase().contains(&needle) || e.title.to_lowercase().contains(&needle)
            })
            .collect();
        hits.sort_by_key(|v| std::cmp::Reverse(v.last_visit));
        hits.truncate(limit);
        hits
    }

    /// Delete entries whose `last_visit` falls within `[from, to]` (inclusive).
    pub fn delete_range(&mut self, from: i64, to: i64) -> Result<usize, HistoryError> {
        let before = self.db.entries.len();
        self.db
            .entries
            .retain(|e| e.last_visit < from || e.last_visit > to);
        let removed = before - self.db.entries.len();
        if removed > 0 && !self.ephemeral {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Remove every entry, persisting the empty document for persistent stores.
    pub fn clear(&mut self) -> Result<(), HistoryError> {
        self.db.entries.clear();
        if self.ephemeral {
            return Ok(());
        }
        self.persist()
    }

    /// Number of retained entries.
    pub fn len(&self) -> usize {
        self.db.entries.len()
    }

    /// True when no entries are retained.
    pub fn is_empty(&self) -> bool {
        self.db.entries.is_empty()
    }

    fn evict_if_needed(&mut self) {
        while self.db.entries.len() > self.max_entries {
            let oldest = self
                .db
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_visit)
                .map(|(i, _)| i);
            match oldest {
                Some(index) => {
                    self.db.entries.remove(index);
                }
                None => break,
            }
        }
    }

    fn persist(&self) -> Result<(), HistoryError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(&self.db)?;
        write_json_atomic(path, &bytes)?;
        Ok(())
    }
}

fn normalize_url(raw: &str) -> Result<String, HistoryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HistoryError::InvalidUrl("empty URL or control characters"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| HistoryError::InvalidUrl("malformed URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(HistoryError::InvalidUrl("scheme must be http or https"));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(HistoryError::InvalidUrl("URL must include a host"));
    }
    Ok(parsed.to_string())
}

fn normalize_title(title: &str) -> Result<String, HistoryError> {
    let trimmed = title.trim();
    if trimmed.chars().count() > MAX_TITLE_CHARS {
        return Err(HistoryError::TitleTooLong);
    }
    Ok(trimmed.to_string())
}

fn load_or_recover(path: &Path) -> Result<HistoryDb, HistoryError> {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<HistoryDb>(&bytes) {
            Ok(db) => Ok(db),
            Err(_) => {
                quarantine(path)?;
                Ok(HistoryDb::default())
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(HistoryDb::default()),
        Err(err) => Err(HistoryError::Io(err)),
    }
}

fn quarantine(path: &Path) -> Result<(), HistoryError> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "history.json".to_string());
    fs::rename(path, path.with_file_name(format!("{name}.corrupt-{stamp}")))?;
    Ok(())
}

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

    fn store() -> (tempfile::TempDir, HistoryStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn records_and_lists_recent() {
        let (_dir, mut store) = store();
        store.record_visit("https://a.example", "A", 10).unwrap();
        store.record_visit("https://b.example", "B", 20).unwrap();
        let recent = store.list_recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].url, "https://b.example/");
    }

    #[test]
    fn upserts_visit_count_and_last_visit() {
        let (_dir, mut store) = store();
        store.record_visit("https://a.example", "A", 10).unwrap();
        store.record_visit("https://a.example", "A2", 30).unwrap();
        assert_eq!(store.len(), 1);
        let entry = &store.list_recent(1)[0];
        assert_eq!(entry.visit_count, 2);
        assert_eq!(entry.first_visit, 10);
        assert_eq!(entry.last_visit, 30);
        assert_eq!(entry.title, "A2");
    }

    #[test]
    fn skips_non_http_schemes() {
        let (_dir, mut store) = store();
        for bad in [
            "javascript:alert(1)",
            "javascript://example.com/",
            "data:text/plain,x",
            "data://example.com/",
            "file:///etc/hosts",
            "file://example.com/etc/hosts",
        ] {
            store.record_visit(bad, "t", 1).unwrap();
        }
        assert!(store.is_empty());
    }

    #[test]
    fn skips_malformed_urls() {
        let (_dir, mut store) = store();
        store.record_visit("not a url", "t", 1).unwrap();
        store.record_visit("", "t", 1).unwrap();
        store.record_visit("https://", "t", 1).unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn accepts_http_and_https() {
        let (_dir, mut store) = store();
        store.record_visit("http://a.example", "A", 1).unwrap();
        store.record_visit("https://b.example", "B", 2).unwrap();
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn title_cap_is_enforced() {
        let (_dir, mut store) = store();
        let ok = "a".repeat(MAX_TITLE_CHARS);
        let too_long = "a".repeat(MAX_TITLE_CHARS + 1);
        assert!(store.record_visit("https://a.example", &ok, 1).is_ok());
        assert!(matches!(
            store.record_visit("https://b.example", &too_long, 2),
            Err(HistoryError::TitleTooLong)
        ));
    }

    #[test]
    fn ephemeral_record_is_noop() {
        let mut store = HistoryStore::ephemeral();
        assert!(store.is_ephemeral());
        store.record_visit("https://a.example", "A", 1).unwrap();
        assert!(store.is_empty());
        assert!(store.path().is_none());
    }

    #[test]
    fn ephemeral_clear_and_delete_are_safe() {
        let mut store = HistoryStore::ephemeral();
        store.record_visit("https://a.example", "A", 1).unwrap();
        assert_eq!(store.delete_range(0, 100).unwrap(), 0);
        store.clear().unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn delete_range_is_inclusive() {
        let (_dir, mut store) = store();
        store.record_visit("https://a.example", "A", 10).unwrap();
        store.record_visit("https://b.example", "B", 20).unwrap();
        store.record_visit("https://c.example", "C", 30).unwrap();
        assert_eq!(store.delete_range(15, 25).unwrap(), 1);
        assert_eq!(store.len(), 2);
        assert_eq!(store.list_recent(10)[1].url, "https://a.example/");
    }

    #[test]
    fn clear_empties_store() {
        let (_dir, mut store) = store();
        store.record_visit("https://a.example", "A", 1).unwrap();
        store.clear().unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn search_matches_url_and_title() {
        let (_dir, mut store) = store();
        store
            .record_visit("https://rust-lang.org", "The Book", 1)
            .unwrap();
        store
            .record_visit("https://example.com", "Other", 2)
            .unwrap();
        assert_eq!(store.search("rust", 10).len(), 1);
        assert_eq!(store.search("book", 10).len(), 1);
        assert_eq!(store.search("missing", 10).len(), 0);
    }

    #[test]
    fn search_and_recent_respect_limit() {
        let (_dir, mut store) = store();
        for i in 0..5 {
            store
                .record_visit(&format!("https://e{i}.example"), "x", i)
                .unwrap();
        }
        assert_eq!(store.list_recent(2).len(), 2);
        assert_eq!(store.search("example", 3).len(), 3);
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut store = HistoryStore::open(dir.path()).unwrap();
            store.record_visit("https://a.example", "A", 5).unwrap();
        }
        let reopened = HistoryStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.list_recent(1)[0].visit_count, 1);
    }

    #[test]
    fn recovers_from_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(HISTORY_FILE_NAME), b"garbage").unwrap();
        let store = HistoryStore::open(dir.path()).unwrap();
        assert!(store.is_empty());
        let quarantined = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(quarantined);
    }

    #[test]
    fn atomic_write_leaves_no_temp_file() {
        let (dir, mut store) = store();
        store.record_visit("https://a.example", "A", 1).unwrap();
        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftovers);
    }

    #[test]
    fn evicts_oldest_beyond_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HistoryStore::with_max_entries(dir.path(), 2).unwrap();
        store.record_visit("https://a.example", "A", 1).unwrap();
        store.record_visit("https://b.example", "B", 2).unwrap();
        store.record_visit("https://c.example", "C", 3).unwrap();
        assert_eq!(store.len(), 2);
        let urls: Vec<_> = store
            .list_recent(10)
            .iter()
            .map(|v| v.url.clone())
            .collect();
        assert!(!urls.contains(&"https://a.example".to_string()));
    }
}
