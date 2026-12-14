//! Per-profile browser settings store with strict field validation, per-field recovery from
//! invalid documents, and atomic JSON persistence.
//!
//! Persistence follows [`crate::bookmarks`]: one JSON document per profile, written through a
//! private `.tmp` staging file with `fsync` and a same-directory atomic rename, and an unparsable
//! document quarantined next to the original so the store can start from defaults instead of
//! refusing to run. A document that parses but holds an invalid *known* field is not discarded:
//! only that field falls back to its default, and the number of such recoveries is exposed through
//! [`SettingsStore::warning_count`].
//!
//! [`SettingsStore::ephemeral`] builds an in-memory store that never touches the filesystem, for
//! private windows and tests.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

/// Current on-disk settings schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// File name of the per-profile settings document.
pub const SETTINGS_FILE_NAME: &str = "settings.json";
/// Maximum homepage length, measured in Unicode scalar values.
pub const MAX_HOMEPAGE_CHARS: usize = 2048;
/// Maximum custom search template length, measured in Unicode scalar values.
pub const MAX_TEMPLATE_CHARS: usize = 512;
/// Maximum content-blocking list path length, measured in Unicode scalar values.
pub const MAX_LIST_PATH_CHARS: usize = 1024;
/// Default homepage.
pub const DEFAULT_HOMEPAGE: &str = "about:blank";

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid homepage ({0})")]
    InvalidHomepage(&'static str),
    #[error("invalid search template ({0})")]
    InvalidSearchTemplate(&'static str),
    #[error("invalid content blocking list path ({0})")]
    InvalidListPath(&'static str),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Search provider selection, with an optional user-supplied HTTPS template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", content = "url_template", rename_all = "snake_case")]
pub enum SearchEngine {
    #[default]
    #[serde(rename = "duckduckgo")]
    DuckDuckGo,
    #[serde(rename = "google")]
    Google,
    #[serde(rename = "bing")]
    Bing,
    #[serde(rename = "brave")]
    Brave,
    #[serde(rename = "custom")]
    Custom(String),
}

/// Versioned per-profile settings document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub schema: u32,
    pub homepage: String,
    pub search_engine: SearchEngine,
    pub content_blocking_enabled: bool,
    pub content_blocking_list_path: Option<PathBuf>,
    pub tab_governor_enabled: bool,
    pub restore_session: bool,
    pub do_not_track: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            homepage: DEFAULT_HOMEPAGE.to_string(),
            search_engine: SearchEngine::default(),
            content_blocking_enabled: false,
            content_blocking_list_path: None,
            tab_governor_enabled: false,
            restore_session: true,
            do_not_track: true,
        }
    }
}

impl Settings {
    /// Validate every field that carries a security or safety invariant.
    pub fn validate(&self) -> Result<(), SettingsError> {
        validate_homepage(&self.homepage)?;
        if let SearchEngine::Custom(template) = &self.search_engine {
            validate_template(template)?;
        }
        if let Some(path) = &self.content_blocking_list_path {
            validate_list_path(path)?;
        }
        Ok(())
    }
}

/// A settings document bound to one profile directory, or to memory alone when ephemeral.
#[derive(Debug, Clone)]
pub struct SettingsStore {
    path: Option<PathBuf>,
    settings: Settings,
    warnings: usize,
}

impl SettingsStore {
    /// Open (or create) the settings store for `profile_dir`.
    pub fn open(profile_dir: &Path) -> Result<Self, SettingsError> {
        fs::create_dir_all(profile_dir)?;
        let path = profile_dir.join(SETTINGS_FILE_NAME);
        let (settings, warnings) = load_or_recover(&path)?;
        if warnings > 0 {
            eprintln!(
                "rb-storage: {} invalid settings field(s) reset to defaults in {}",
                warnings,
                path.display()
            );
        }
        Ok(Self {
            path: Some(path),
            settings,
            warnings,
        })
    }

    /// Build an in-memory store. Nothing is ever read from or written to disk.
    pub fn ephemeral() -> Self {
        Self {
            path: None,
            settings: Settings::default(),
            warnings: 0,
        }
    }

    /// Backing document path, or `None` for an ephemeral store.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// True when this store is memory-only.
    pub fn is_ephemeral(&self) -> bool {
        self.path.is_none()
    }

    /// Number of invalid known fields recovered to defaults while loading.
    pub fn warning_count(&self) -> usize {
        self.warnings
    }

    /// Current settings.
    pub fn get(&self) -> &Settings {
        &self.settings
    }

    /// Mutate a candidate copy, validate it *after* the closure runs, and persist only when the
    /// result is valid. An invalid candidate leaves the previous settings untouched.
    pub fn update<F>(&mut self, f: F) -> Result<(), SettingsError>
    where
        F: FnOnce(&mut Settings),
    {
        let mut candidate = self.settings.clone();
        f(&mut candidate);
        candidate.schema = SCHEMA_VERSION;
        candidate.validate()?;
        self.persist(&candidate)?;
        self.settings = candidate;
        Ok(())
    }

    /// Restore every field to its default and persist the result.
    pub fn reset(&mut self) -> Result<(), SettingsError> {
        let fresh = Settings::default();
        self.persist(&fresh)?;
        self.settings = fresh;
        Ok(())
    }

    fn persist(&self, settings: &Settings) -> Result<(), SettingsError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(settings)?;
        write_json_atomic(path, &bytes)?;
        Ok(())
    }
}

fn has_control_chars(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_homepage(raw: &str) -> Result<(), SettingsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SettingsError::InvalidHomepage("homepage must not be empty"));
    }
    if trimmed.chars().count() > MAX_HOMEPAGE_CHARS {
        return Err(SettingsError::InvalidHomepage(
            "homepage exceeds the length cap",
        ));
    }
    if has_control_chars(trimmed) {
        return Err(SettingsError::InvalidHomepage(
            "homepage contains control characters",
        ));
    }
    if trimmed == DEFAULT_HOMEPAGE {
        return Ok(());
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        SettingsError::InvalidHomepage("homepage must be about:blank or an http/https URL")
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SettingsError::InvalidHomepage(
            "homepage scheme must be http or https",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(SettingsError::InvalidHomepage(
            "homepage must include a host",
        ));
    }
    Ok(())
}

fn validate_template(raw: &str) -> Result<(), SettingsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SettingsError::InvalidSearchTemplate(
            "template must not be empty",
        ));
    }
    if trimmed.chars().count() > MAX_TEMPLATE_CHARS {
        return Err(SettingsError::InvalidSearchTemplate(
            "template exceeds the length cap",
        ));
    }
    if has_control_chars(trimmed) {
        return Err(SettingsError::InvalidSearchTemplate(
            "template contains control characters",
        ));
    }
    if trimmed.matches("%s").count() != 1 {
        return Err(SettingsError::InvalidSearchTemplate(
            "template must contain exactly one %s placeholder",
        ));
    }
    let probe = trimmed.replace("%s", "rust-browser");
    let parsed = Url::parse(&probe)
        .map_err(|_| SettingsError::InvalidSearchTemplate("template is not a valid URL"))?;
    if parsed.scheme() != "https" {
        return Err(SettingsError::InvalidSearchTemplate(
            "template scheme must be https",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(SettingsError::InvalidSearchTemplate(
            "template must include a host",
        ));
    }
    Ok(())
}

fn validate_list_path(path: &Path) -> Result<(), SettingsError> {
    let Some(text) = path.to_str() else {
        return Err(SettingsError::InvalidListPath("path must be valid UTF-8"));
    };
    if text.chars().count() > MAX_LIST_PATH_CHARS {
        return Err(SettingsError::InvalidListPath(
            "path exceeds the length cap",
        ));
    }
    if has_control_chars(text) {
        return Err(SettingsError::InvalidListPath(
            "path contains control characters",
        ));
    }
    if !path.is_absolute() {
        return Err(SettingsError::InvalidListPath("path must be absolute"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SettingsError::InvalidListPath(
            "path must not contain `..` components",
        ));
    }
    Ok(())
}

fn field<T: DeserializeOwned>(obj: &Map<String, Value>, key: &str) -> Option<T> {
    obj.get(key)
        .and_then(|raw| serde_json::from_value(raw.clone()).ok())
}

/// Decode a parsed document field-by-field. Unknown keys are ignored; a known key that fails to
/// type-check or validate falls back to its default and increments the warning count.
fn settings_from_value(value: &Value) -> (Settings, usize) {
    let mut settings = Settings::default();
    let Some(obj) = value.as_object() else {
        return (settings, 0);
    };
    let mut warnings = 0usize;

    match obj.get("schema").and_then(|raw| raw.as_u64()) {
        Some(version) if version == u64::from(SCHEMA_VERSION) => {}
        Some(_) => warnings += 1,
        None if obj.contains_key("schema") => warnings += 1,
        None => {}
    }

    match field::<String>(obj, "homepage") {
        Some(homepage) if validate_homepage(&homepage).is_ok() => settings.homepage = homepage,
        Some(_) => warnings += 1,
        None if obj.contains_key("homepage") => warnings += 1,
        None => {}
    }

    match field::<SearchEngine>(obj, "search_engine") {
        Some(engine) => {
            let valid = match &engine {
                SearchEngine::Custom(template) => validate_template(template).is_ok(),
                _ => true,
            };
            if valid {
                settings.search_engine = engine;
            } else {
                warnings += 1;
            }
        }
        None if obj.contains_key("search_engine") => warnings += 1,
        None => {}
    }

    match field::<bool>(obj, "content_blocking_enabled") {
        Some(flag) => settings.content_blocking_enabled = flag,
        None if obj.contains_key("content_blocking_enabled") => warnings += 1,
        None => {}
    }

    if obj.contains_key("content_blocking_list_path")
        && !obj["content_blocking_list_path"].is_null()
    {
        match field::<PathBuf>(obj, "content_blocking_list_path") {
            Some(path) if validate_list_path(&path).is_ok() => {
                settings.content_blocking_list_path = Some(path);
            }
            _ => warnings += 1,
        }
    }

    for (key, slot) in [
        ("tab_governor_enabled", &mut settings.tab_governor_enabled),
        ("restore_session", &mut settings.restore_session),
        ("do_not_track", &mut settings.do_not_track),
    ] {
        match field::<bool>(obj, key) {
            Some(flag) => *slot = flag,
            None if obj.contains_key(key) => warnings += 1,
            None => {}
        }
    }

    (settings, warnings)
}

/// Load the document at `path`, quarantining an unreadable one and recovering defaults.
fn load_or_recover(path: &Path) -> Result<(Settings, usize), SettingsError> {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) if value.is_object() => Ok(settings_from_value(&value)),
            Ok(_) => {
                quarantine(path)?;
                Ok((Settings::default(), 1))
            }
            Err(_) => {
                quarantine(path)?;
                Ok((Settings::default(), 1))
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((Settings::default(), 0)),
        Err(err) => Err(SettingsError::Io(err)),
    }
}

/// Move a corrupt document aside so it is preserved but never re-read.
fn quarantine(path: &Path) -> Result<(), SettingsError> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| SETTINGS_FILE_NAME.to_string());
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

    fn store() -> (tempfile::TempDir, SettingsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::open(dir.path()).unwrap();
        (dir, store)
    }

    fn file_names(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn defaults_are_secure() {
        let settings = Settings::default();
        assert_eq!(settings.homepage, "about:blank");
        assert_eq!(settings.search_engine, SearchEngine::DuckDuckGo);
        assert!(!settings.content_blocking_enabled);
        assert_eq!(settings.content_blocking_list_path, None);
        assert!(!settings.tab_governor_enabled);
        assert!(settings.restore_session);
        assert!(settings.do_not_track);
        assert_eq!(settings.schema, SCHEMA_VERSION);
        settings.validate().unwrap();
    }

    #[test]
    fn schema_version_is_written() {
        let (dir, mut s) = store();
        s.update(|settings| settings.restore_session = false)
            .unwrap();
        let raw = fs::read_to_string(dir.path().join(SETTINGS_FILE_NAME)).unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["schema"].as_u64(), Some(u64::from(SCHEMA_VERSION)));
        assert_eq!(value["homepage"].as_str(), Some("about:blank"));
        assert_eq!(value["do_not_track"].as_bool(), Some(true));
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut s = SettingsStore::open(dir.path()).unwrap();
            s.update(|settings| {
                settings.homepage = "https://example.com/start".to_string();
                settings.search_engine = SearchEngine::Brave;
            })
            .unwrap();
        }
        let reopened = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get().homepage, "https://example.com/start");
        assert_eq!(reopened.get().search_engine, SearchEngine::Brave);
        assert_eq!(reopened.warning_count(), 0);
    }

    #[test]
    fn update_applies_and_returns_current_values() {
        let (_dir, mut s) = store();
        s.update(|settings| {
            settings.do_not_track = false;
            settings.tab_governor_enabled = true;
        })
        .unwrap();
        assert!(!s.get().do_not_track);
        assert!(s.get().tab_governor_enabled);
    }

    #[test]
    fn reset_restores_defaults() {
        let (dir, mut s) = store();
        s.update(|settings| {
            settings.homepage = "https://example.com".to_string();
            settings.restore_session = false;
        })
        .unwrap();
        s.reset().unwrap();
        assert_eq!(s.get(), &Settings::default());
        let reopened = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get(), &Settings::default());
    }

    #[test]
    fn accepts_http_homepage() {
        let (_dir, mut s) = store();
        s.update(|settings| settings.homepage = "http://example.com".to_string())
            .unwrap();
        assert_eq!(s.get().homepage, "http://example.com");
    }

    #[test]
    fn accepts_about_blank_homepage() {
        let (_dir, mut s) = store();
        s.update(|settings| settings.homepage = "about:blank".to_string())
            .unwrap();
        assert_eq!(s.get().homepage, "about:blank");
    }

    #[test]
    fn rejects_javascript_homepage() {
        let (_dir, mut s) = store();
        let err = s
            .update(|settings| settings.homepage = "javascript:alert(1)".to_string())
            .unwrap_err();
        assert!(matches!(err, SettingsError::InvalidHomepage(_)));
        assert_eq!(s.get().homepage, "about:blank");
    }

    #[test]
    fn rejects_file_homepage() {
        let (_dir, mut s) = store();
        let err = s
            .update(|settings| settings.homepage = "file:///etc/passwd".to_string())
            .unwrap_err();
        assert!(matches!(err, SettingsError::InvalidHomepage(_)));
        assert_eq!(s.get().homepage, "about:blank");
    }

    #[test]
    fn rejects_schemeless_and_emptied_homepages() {
        let (_dir, mut s) = store();
        for bad in ["example.com", "", "   ", "about:config"] {
            assert!(
                s.update(|settings| settings.homepage = bad.to_string())
                    .is_err()
            );
            assert_eq!(s.get().homepage, "about:blank");
        }
    }

    #[test]
    fn rejects_control_characters_in_homepage() {
        let (_dir, mut s) = store();
        assert!(
            s.update(|settings| settings.homepage = "https://exa\nmple.com".to_string())
                .is_err()
        );
    }

    #[test]
    fn homepage_length_cap_is_enforced() {
        let (_dir, mut s) = store();
        let base = "https://example.com/";
        let ok = format!(
            "{base}{}",
            "a".repeat(MAX_HOMEPAGE_CHARS - base.chars().count())
        );
        let too_long = format!("{ok}a");
        s.update(|settings| settings.homepage = ok).unwrap();
        assert!(s.update(|settings| settings.homepage = too_long).is_err());
    }

    #[test]
    fn accepts_https_custom_template() {
        let (_dir, mut s) = store();
        s.update(|settings| {
            settings.search_engine =
                SearchEngine::Custom("https://search.example/?q=%s".to_string())
        })
        .unwrap();
        assert_eq!(
            s.get().search_engine,
            SearchEngine::Custom("https://search.example/?q=%s".to_string())
        );
    }

    #[test]
    fn rejects_custom_template_without_placeholder() {
        let (_dir, mut s) = store();
        let err = s
            .update(|settings| {
                settings.search_engine = SearchEngine::Custom("https://search.example/".to_string())
            })
            .unwrap_err();
        assert!(matches!(err, SettingsError::InvalidSearchTemplate(_)));
        assert_eq!(s.get().search_engine, SearchEngine::DuckDuckGo);
    }

    #[test]
    fn rejects_custom_template_with_two_placeholders() {
        let (_dir, mut s) = store();
        assert!(
            s.update(|settings| {
                settings.search_engine =
                    SearchEngine::Custom("https://search.example/?a=%s&b=%s".to_string())
            })
            .is_err()
        );
        assert_eq!(s.get().search_engine, SearchEngine::DuckDuckGo);
    }

    #[test]
    fn rejects_http_custom_template() {
        let (_dir, mut s) = store();
        let err = s
            .update(|settings| {
                settings.search_engine =
                    SearchEngine::Custom("http://search.example/?q=%s".to_string())
            })
            .unwrap_err();
        assert!(matches!(err, SettingsError::InvalidSearchTemplate(_)));
    }

    #[test]
    fn custom_template_length_cap_is_enforced() {
        let (_dir, mut s) = store();
        let base = "https://example.com/?q=%s&x=";
        let too_long = format!("{base}{}", "a".repeat(MAX_TEMPLATE_CHARS));
        assert!(too_long.chars().count() > MAX_TEMPLATE_CHARS);
        assert!(
            s.update(|settings| settings.search_engine = SearchEngine::Custom(too_long))
                .is_err()
        );
    }

    #[test]
    fn accepts_absolute_list_path() {
        let (_dir, mut s) = store();
        let path = std::env::temp_dir().join("blocklist.txt");
        s.update(|settings| settings.content_blocking_list_path = Some(path.clone()))
            .unwrap();
        assert_eq!(s.get().content_blocking_list_path, Some(path));
    }

    #[test]
    fn rejects_relative_list_path() {
        let (_dir, mut s) = store();
        let err = s
            .update(|settings| {
                settings.content_blocking_list_path = Some(PathBuf::from("lists/blocklist.txt"));
            })
            .unwrap_err();
        assert!(matches!(err, SettingsError::InvalidListPath(_)));
        assert_eq!(s.get().content_blocking_list_path, None);
    }

    #[test]
    fn rejects_dotdot_list_path() {
        let (_dir, mut s) = store();
        assert!(
            s.update(|settings| {
                settings.content_blocking_list_path = Some(
                    std::env::temp_dir()
                        .join("tmp")
                        .join("..")
                        .join("etc")
                        .join("blocklist"),
                );
            })
            .is_err()
        );
    }

    #[test]
    fn list_path_length_cap_is_enforced() {
        let (_dir, mut s) = store();
        let too_long = std::env::temp_dir().join("a".repeat(MAX_LIST_PATH_CHARS));
        assert!(
            s.update(|settings| settings.content_blocking_list_path = Some(too_long))
                .is_err()
        );
    }

    #[test]
    fn corrupt_file_is_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SETTINGS_FILE_NAME), b"{ not json").unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get(), &Settings::default());
        assert!(
            file_names(dir.path())
                .iter()
                .any(|name| name.contains(".corrupt-"))
        );
    }

    #[test]
    fn non_object_document_is_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SETTINGS_FILE_NAME), b"[1, 2, 3]").unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get(), &Settings::default());
        assert!(
            file_names(dir.path())
                .iter()
                .any(|name| name.contains(".corrupt-"))
        );
    }

    #[test]
    fn atomic_write_leaves_no_temp_file() {
        let (dir, mut s) = store();
        s.update(|settings| settings.homepage = "https://example.com".to_string())
            .unwrap();
        assert!(
            !file_names(dir.path())
                .iter()
                .any(|name| name.ends_with(".tmp"))
        );
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(SETTINGS_FILE_NAME),
            r#"{"schema":1,"homepage":"https://example.com","future_flag":true,"nested":{"a":1}}"#,
        )
        .unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get().homepage, "https://example.com");
        assert_eq!(s.warning_count(), 0);
    }

    #[test]
    fn invalid_known_field_falls_back_per_field() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(SETTINGS_FILE_NAME),
            r#"{
                "schema": 1,
                "homepage": "javascript:alert(1)",
                "search_engine": {"provider": "custom", "url_template": "http://x/?q=%s"},
                "content_blocking_list_path": "relative/list.txt",
                "restore_session": false,
                "unknown": 1
            }"#,
        )
        .unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        // Each invalid field reverts to its own default; valid neighbours survive.
        assert_eq!(s.get().homepage, "about:blank");
        assert_eq!(s.get().search_engine, SearchEngine::DuckDuckGo);
        assert_eq!(s.get().content_blocking_list_path, None);
        assert!(!s.get().restore_session);
        assert_eq!(s.warning_count(), 3);
        assert!(s.get().validate().is_ok());
    }

    #[test]
    fn wrong_type_field_falls_back_to_default() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(SETTINGS_FILE_NAME),
            r#"{"schema":1,"homepage":42,"do_not_track":"yes"}"#,
        )
        .unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get().homepage, "about:blank");
        assert!(s.get().do_not_track);
        assert_eq!(s.warning_count(), 2);
    }

    #[test]
    fn null_list_path_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(SETTINGS_FILE_NAME),
            r#"{"schema":1,"content_blocking_list_path":null}"#,
        )
        .unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get().content_blocking_list_path, None);
        assert_eq!(s.warning_count(), 0);
    }

    #[test]
    fn ephemeral_never_touches_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = SettingsStore::ephemeral();
        assert!(s.is_ephemeral());
        assert_eq!(s.path(), None);
        s.update(|settings| settings.homepage = "https://example.com".to_string())
            .unwrap();
        s.reset().unwrap();
        assert!(file_names(dir.path()).is_empty());
        assert_eq!(s.get(), &Settings::default());
    }

    #[test]
    fn ephemeral_update_is_in_memory_only() {
        let mut s = SettingsStore::ephemeral();
        s.update(|settings| {
            settings.search_engine = SearchEngine::Custom("https://s.example/?q=%s".to_string());
            settings.content_blocking_enabled = true;
        })
        .unwrap();
        assert_eq!(
            s.get().search_engine,
            SearchEngine::Custom("https://s.example/?q=%s".to_string())
        );
        assert!(s.get().content_blocking_enabled);
    }

    #[test]
    fn update_keeps_old_values_on_invalid_candidate() {
        let (dir, mut s) = store();
        s.update(|settings| settings.restore_session = false)
            .unwrap();
        assert!(
            s.update(|settings| {
                settings.homepage = "file:///etc/passwd".to_string();
                settings.restore_session = true;
            })
            .is_err()
        );
        assert_eq!(s.get().homepage, "about:blank");
        assert!(!s.get().restore_session);
        let reopened = SettingsStore::open(dir.path()).unwrap();
        assert!(!reopened.get().restore_session);
    }

    #[test]
    fn update_ignores_schema_mutation() {
        let (_dir, mut s) = store();
        s.update(|settings| settings.schema = 99).unwrap();
        assert_eq!(s.get().schema, SCHEMA_VERSION);
    }

    #[test]
    fn unknown_schema_version_warns_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(SETTINGS_FILE_NAME),
            r#"{"schema":999,"homepage":"https://example.com"}"#,
        )
        .unwrap();
        let s = SettingsStore::open(dir.path()).unwrap();
        assert_eq!(s.get().schema, SCHEMA_VERSION);
        assert_eq!(s.get().homepage, "https://example.com");
        assert_eq!(s.warning_count(), 1);
    }

    /// Mutation proof #1: the `..` component check in [`validate_list_path`] is load-bearing.
    /// Deleting it lets an absolute path that escapes its root through, which the assertion
    /// below (the same path spelled without `..` is accepted) would then fail to distinguish.
    #[test]
    fn mutation_proof_dotdot_rejection_is_load_bearing() {
        let (_dir, mut s) = store();
        let dotdot = std::env::temp_dir()
            .join("tmp")
            .join("..")
            .join("etc")
            .join("blocklist");
        assert!(dotdot.is_absolute());
        assert!(validate_list_path(&dotdot).is_err());
        let clean = std::env::temp_dir()
            .join("tmp")
            .join("etc")
            .join("blocklist");
        s.update(|settings| settings.content_blocking_list_path = Some(clean.clone()))
            .unwrap();
        assert_eq!(s.get().content_blocking_list_path, Some(clean));
    }

    /// Mutation proof #2: validation-after-closure ordering in [`SettingsStore::update`] is
    /// load-bearing. A mutation that assigned the candidate before validating (or that dropped
    /// the clone) would leak the invalid homepage into memory; the assertions below require both
    /// the in-memory value and the on-disk document to stay at the previous values.
    #[test]
    fn mutation_proof_validate_before_commit_is_load_bearing() {
        let (dir, mut s) = store();
        s.update(|settings| settings.homepage = "https://example.com".to_string())
            .unwrap();
        assert!(
            s.update(|settings| settings.homepage = "javascript:alert(1)".to_string())
                .is_err()
        );
        assert_eq!(s.get().homepage, "https://example.com");
        let raw = fs::read_to_string(dir.path().join(SETTINGS_FILE_NAME)).unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["homepage"].as_str(), Some("https://example.com"));
    }
}
