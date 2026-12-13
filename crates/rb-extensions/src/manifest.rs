//! Strict Manifest V3 parser, Chromium match-pattern normalizer, fail-safe permission classifier,
//! and descriptor-relative (`openat` + `O_NOFOLLOW | O_NONBLOCK`) streaming SHA-256 digester /
//! atomic stager (C1, C2, M5).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(any(not(unix), test))]
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use thiserror::Error;

pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MAX_EXTENSION_FILES: usize = 4096;
pub const MAX_EXTENSION_DEPTH: usize = 32;
pub const MAX_EXTENSION_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const STREAM_BUF_BYTES: usize = 8192;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported manifest_version {0}; only Manifest V3 (3) is permitted")]
    UnsupportedManifestVersion(u32),
    #[error("missing or empty extension name/version")]
    MissingMetadata,
    #[error("invalid match pattern `{0}`")]
    InvalidMatchPattern(String),
    #[error("disallowed permission or match pattern `{0}` without explicit human approval")]
    DisallowedPermission(String),
    #[error("symlink detected inside extension directory at `{0}` (forbidden)")]
    SymlinkForbidden(String),
    #[error("special/non-regular file detected at `{0}` (forbidden)")]
    SpecialFileForbidden(String),
    #[error("invalid or non-UTF-8 entry name `{0}`")]
    InvalidEntryName(String),
    #[error("unmodeled content_scripts field `{0}`")]
    UnknownContentScriptField(String),
    #[error("extension directory exceeds safety limits ({0})")]
    QuotaExceeded(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContentScriptWorld {
    #[default]
    Isolated,
    Main,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentScriptRunAt {
    DocumentStart,
    DocumentEnd,
    #[default]
    DocumentIdle,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentScriptEntry {
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub exclude_matches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_frames: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub match_about_blank: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub match_origin_as_fallback: bool,
    #[serde(default, skip_serializing_if = "is_isolated")]
    pub world: ContentScriptWorld,
    #[serde(default, skip_serializing_if = "is_document_idle")]
    pub run_at: ContentScriptRunAt,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub js: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub css: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn is_isolated(value: &ContentScriptWorld) -> bool {
    *value == ContentScriptWorld::Isolated
}

fn is_document_idle(value: &ContentScriptRunAt) -> bool {
    *value == ContentScriptRunAt::DocumentIdle
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternallyConnectable {
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub ids: Vec<String>,
}

/// Complete permission-bearing MV3 manifest representation (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub manifest_version: u32,
    pub name: String,
    pub version: String,
    /// Optional base64-encoded DER SubjectPublicKeyInfo (`manifest.key`) binding Chromium unpacked
    /// `chrome.runtime.id` to the verified CRX3 developer key (PR #4 C1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub optional_permissions: Vec<String>,
    #[serde(default)]
    pub host_permissions: Vec<String>,
    #[serde(default)]
    pub optional_host_permissions: Vec<String>,
    #[serde(default)]
    pub content_scripts: Vec<ContentScriptEntry>,
    #[serde(default)]
    pub externally_connectable: Option<ExternallyConnectable>,
}

/// Per-script normalized content script scope `(matches, exclude_matches)` (M6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedContentScript {
    pub matches: BTreeSet<String>,
    pub exclude_matches: BTreeSet<String>,
    pub include_globs: BTreeSet<String>,
    pub exclude_globs: BTreeSet<String>,
    pub all_frames: bool,
    pub match_about_blank: bool,
    pub match_origin_as_fallback: bool,
    pub world: ContentScriptWorld,
    pub run_at: ContentScriptRunAt,
}

/// Independently normalized host/match-pattern & identity sets per MV3 category (C1, M6).
/// Preserves per-script `(matches, exclude_matches)` pairs AND Chrome's documented
/// `externally_connectable` default (`None` => `ids: {"*"}`) so effective scope expansions
/// are NEVER missed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategorizedHostPatterns {
    pub host_permissions: BTreeSet<String>,
    pub optional_host_permissions: BTreeSet<String>,
    pub content_script_matches: BTreeSet<String>,
    pub content_scripts: Vec<NormalizedContentScript>,
    pub externally_connectable_matches: BTreeSet<String>,
    /// Effective connectable extension IDs per Chrome docs: when `externally_connectable` is
    /// omitted (`None`), ANY extension (`"*"`) may connect; when present (`Some`), ONLY listed IDs.
    pub effective_externally_connectable_ids: BTreeSet<String>,
}

impl ExtensionManifest {
    pub fn categorized_host_patterns(&self) -> Result<CategorizedHostPatterns, ManifestError> {
        let mut host_permissions = BTreeSet::new();
        for p in &self.host_permissions {
            host_permissions.insert(normalize_match_pattern(p, true)?);
        }
        let mut optional_host_permissions = BTreeSet::new();
        for p in &self.optional_host_permissions {
            optional_host_permissions.insert(normalize_match_pattern(p, true)?);
        }
        let mut content_script_matches = BTreeSet::new();
        let mut content_scripts = Vec::with_capacity(self.content_scripts.len());
        for cs in &self.content_scripts {
            let mut m_set = BTreeSet::new();
            for m in &cs.matches {
                let norm = normalize_match_pattern(m, false)?;
                content_script_matches.insert(norm.clone());
                m_set.insert(norm);
            }
            let mut ex_set = BTreeSet::new();
            for ex in &cs.exclude_matches {
                ex_set.insert(normalize_match_pattern(ex, false)?);
            }
            content_scripts.push(NormalizedContentScript {
                matches: m_set,
                exclude_matches: ex_set,
                include_globs: cs.include_globs.iter().cloned().collect(),
                exclude_globs: cs.exclude_globs.iter().cloned().collect(),
                all_frames: cs.all_frames,
                match_about_blank: cs.match_about_blank,
                match_origin_as_fallback: cs.match_origin_as_fallback,
                world: cs.world,
                run_at: cs.run_at,
            });
        }
        let mut externally_connectable_matches = BTreeSet::new();
        let mut effective_externally_connectable_ids = BTreeSet::new();
        if let Some(ec) = &self.externally_connectable {
            for m in &ec.matches {
                externally_connectable_matches.insert(normalize_match_pattern(m, false)?);
            }
            for id in &ec.ids {
                let trimmed = id.trim();
                if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(ManifestError::InvalidMatchPattern(id.clone()));
                }
                effective_externally_connectable_ids.insert(trimmed.to_string());
            }
        } else {
            // Per Chrome docs, omitting `externally_connectable` defaults to allowing all extensions ("*").
            effective_externally_connectable_ids.insert("*".to_string());
        }
        Ok(CategorizedHostPatterns {
            host_permissions,
            optional_host_permissions,
            content_script_matches,
            content_scripts,
            externally_connectable_matches,
            effective_externally_connectable_ids,
        })
    }
}

/// Policy controlling which MV3 permissions are allowed without additional explicit approval.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ManifestPolicy {
    pub allow_native_messaging: bool,
    pub allow_broad_host_permissions: bool,
    pub allow_debugger: bool,
    pub allow_privileged_network_or_scripts: bool,
}

/// Normalize a Chrome extension match pattern per Chromium match-pattern semantics.
pub fn normalize_match_pattern(
    raw: &str,
    ignore_path_like_host_permission: bool,
) -> Result<String, ManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ManifestError::InvalidMatchPattern(raw.to_string()));
    }
    if trimmed.eq_ignore_ascii_case("<all_urls>") {
        return Ok("<all_urls>".to_string());
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(ManifestError::InvalidMatchPattern(raw.to_string()));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "*" | "http" | "https" | "ws" | "wss" | "ftp" | "file" | "urn"
    ) {
        return Err(ManifestError::InvalidMatchPattern(raw.to_string()));
    }
    let Some((host_raw, path_raw)) = rest.split_once('/') else {
        return Err(ManifestError::InvalidMatchPattern(raw.to_string()));
    };
    let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if scheme != "file" && host.is_empty() {
        return Err(ManifestError::InvalidMatchPattern(raw.to_string()));
    }
    if ignore_path_like_host_permission {
        Ok(format!("{scheme}://{host}/*"))
    } else {
        Ok(format!("{scheme}://{host}/{path_raw}"))
    }
}

/// Returns true if a normalized Chrome match pattern grants broad/wildcard-host or local-file access.
pub fn is_broad_host_pattern(raw: &str) -> bool {
    let Ok(norm) = normalize_match_pattern(raw, true) else {
        return true;
    };
    if norm == "<all_urls>" || norm.starts_with("file://") {
        return true;
    }
    let Some((_, rest)) = norm.split_once("://") else {
        return true;
    };
    let host = rest.split('/').next().unwrap_or("");
    host.is_empty() || host == "*" || (host.starts_with("*.") && !host[2..].contains('.'))
}

/// Fail-safe permission classification: ONLY explicitly enumerated low-risk APIs are non-sensitive.
pub fn is_low_risk_api_permission(perm: &str) -> bool {
    matches!(
        perm.trim(),
        "action"
            | "activeTab"
            | "alarms"
            | "commands"
            | "contextMenus"
            | "declarativeNetRequest"
            | "declarativeNetRequestFeedback"
            | "fontSettings"
            | "i18n"
            | "idle"
            | "notifications"
            | "offscreen"
            | "search"
            | "sidePanel"
            | "storage"
            | "unlimitedStorage"
    )
}

pub fn is_sensitive_api_permission(perm: &str) -> bool {
    !is_low_risk_api_permission(perm)
}

/// Per-category permission expansion diff (C1, M6).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiff {
    pub added_permissions: BTreeSet<String>,
    pub added_optional_permissions: BTreeSet<String>,
    pub added_host_permissions: BTreeSet<String>,
    pub added_optional_host_permissions: BTreeSet<String>,
    pub added_content_script_matches: BTreeSet<String>,
    #[serde(default)]
    pub removed_content_script_exclude_matches: BTreeSet<String>,
    pub added_externally_connectable_matches: BTreeSet<String>,
    #[serde(default)]
    pub added_externally_connectable_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub content_script_scope_changes: BTreeSet<String>,
}

impl PermissionDiff {
    pub fn between(
        old: &ExtensionManifest,
        new: &ExtensionManifest,
    ) -> Result<Self, ManifestError> {
        let old_p: BTreeSet<&str> = old.permissions.iter().map(String::as_str).collect();
        let old_opt: BTreeSet<&str> = old
            .optional_permissions
            .iter()
            .map(String::as_str)
            .collect();
        let old_c = old.categorized_host_patterns()?;
        let new_c = new.categorized_host_patterns()?;

        // Per-script effective content-script scope check (M6):
        // Every `(new_cs, m)` must be covered by some `old_cs` that matched `m` AND whose
        // `exclude_matches` is a subset of `new_cs.exclude_matches` (no loosened exclusions!).
        // Store unique dropped exclusion strings (NEVER Cartesian `(m, dropped)` pairs) and
        // deduplicate `old` scripts by index so output size is strictly linear in `old` manifest size.
        let mut old_by_match: std::collections::BTreeMap<&str, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (idx, old_cs) in old_c.content_scripts.iter().enumerate() {
            for m in &old_cs.matches {
                old_by_match.entry(m.as_str()).or_default().push(idx);
            }
        }
        let mut added_content_script_matches = BTreeSet::new();
        let mut removed_content_script_exclude_matches = BTreeSet::new();
        let mut content_script_scope_changes = BTreeSet::new();
        for new_cs in &new_c.content_scripts {
            // Scoped per `new_cs` and storing only `old_idx` so auxiliary memory is strictly O(|old|).
            let mut reported_old_indices: BTreeSet<usize> = BTreeSet::new();
            let mut reported_scope_fields = [false; 7];
            for m in &new_cs.matches {
                let Some(old_indices) = old_by_match.get(m.as_str()) else {
                    added_content_script_matches.insert(m.clone());
                    continue;
                };
                let covered_without_loosening = old_indices.iter().any(|&old_idx| {
                    old_c.content_scripts[old_idx]
                        .exclude_matches
                        .is_subset(&new_cs.exclude_matches)
                });
                if !covered_without_loosening {
                    for &old_idx in old_indices {
                        if reported_old_indices.insert(old_idx) {
                            for dropped in old_c.content_scripts[old_idx]
                                .exclude_matches
                                .difference(&new_cs.exclude_matches)
                            {
                                removed_content_script_exclude_matches.insert(dropped.clone());
                            }
                        }
                    }
                }
                for &old_idx in old_indices {
                    let old_scope = &old_c.content_scripts[old_idx];
                    if !reported_scope_fields[0] && old_scope.all_frames != new_cs.all_frames {
                        reported_scope_fields[0] = true;
                        content_script_scope_changes.insert(format!(
                            "all_frames: {} -> {}",
                            old_scope.all_frames, new_cs.all_frames
                        ));
                    }
                    if !reported_scope_fields[1]
                        && old_scope.match_about_blank != new_cs.match_about_blank
                    {
                        reported_scope_fields[1] = true;
                        content_script_scope_changes.insert(format!(
                            "match_about_blank: {} -> {}",
                            old_scope.match_about_blank, new_cs.match_about_blank
                        ));
                    }
                    if !reported_scope_fields[2]
                        && old_scope.match_origin_as_fallback != new_cs.match_origin_as_fallback
                    {
                        reported_scope_fields[2] = true;
                        content_script_scope_changes.insert(format!(
                            "match_origin_as_fallback: {} -> {}",
                            old_scope.match_origin_as_fallback, new_cs.match_origin_as_fallback
                        ));
                    }
                    if !reported_scope_fields[3] && old_scope.world != new_cs.world {
                        reported_scope_fields[3] = true;
                        content_script_scope_changes.insert(format!(
                            "world: {} -> {}",
                            world_label(old_scope.world),
                            world_label(new_cs.world)
                        ));
                    }
                    if !reported_scope_fields[4] && old_scope.run_at != new_cs.run_at {
                        reported_scope_fields[4] = true;
                        content_script_scope_changes.insert(format!(
                            "run_at: {:?} -> {:?}",
                            old_scope.run_at, new_cs.run_at
                        ));
                    }
                    if !reported_scope_fields[5] && old_scope.include_globs != new_cs.include_globs
                    {
                        reported_scope_fields[5] = true;
                        content_script_scope_changes.insert(format!(
                            "include_globs: {:?} -> {:?}",
                            old_scope.include_globs, new_cs.include_globs
                        ));
                    }
                    if !reported_scope_fields[6] && old_scope.exclude_globs != new_cs.exclude_globs
                    {
                        reported_scope_fields[6] = true;
                        content_script_scope_changes.insert(format!(
                            "exclude_globs: {:?} -> {:?}",
                            old_scope.exclude_globs, new_cs.exclude_globs
                        ));
                    }
                }
            }
        }

        // Effective externally_connectable.ids check (M6):
        // If old allowed "*", no new ID expands beyond "*"; otherwise any newly allowed ID
        // (including "*" when removing `externally_connectable`) triggers quarantine!
        let added_externally_connectable_ids: BTreeSet<String> =
            if old_c.effective_externally_connectable_ids.contains("*") {
                BTreeSet::new()
            } else {
                new_c
                    .effective_externally_connectable_ids
                    .difference(&old_c.effective_externally_connectable_ids)
                    .cloned()
                    .collect()
            };

        Ok(Self {
            added_permissions: new
                .permissions
                .iter()
                .filter(|p| !old_p.contains(p.as_str()))
                .cloned()
                .collect(),
            added_optional_permissions: new
                .optional_permissions
                .iter()
                .filter(|p| !old_opt.contains(p.as_str()))
                .cloned()
                .collect(),
            added_host_permissions: new_c
                .host_permissions
                .difference(&old_c.host_permissions)
                .cloned()
                .collect(),
            added_optional_host_permissions: new_c
                .optional_host_permissions
                .difference(&old_c.optional_host_permissions)
                .cloned()
                .collect(),
            added_content_script_matches,
            removed_content_script_exclude_matches,
            added_externally_connectable_matches: new_c
                .externally_connectable_matches
                .difference(&old_c.externally_connectable_matches)
                .cloned()
                .collect(),
            added_externally_connectable_ids,
            content_script_scope_changes,
        })
    }

    /// Returns true if the update expands ANY host/content-script/externally-connectable category,
    /// removes content-script exclusions, adds external connectable IDs, OR adds ANY
    /// sensitive/unclassified API permission (including optional -> required promotion!).
    pub fn requires_human_reapproval(&self) -> bool {
        !self.added_host_permissions.is_empty()
            || !self.added_optional_host_permissions.is_empty()
            || !self.added_content_script_matches.is_empty()
            || !self.removed_content_script_exclude_matches.is_empty()
            || !self.content_script_scope_changes.is_empty()
            || !self.added_externally_connectable_matches.is_empty()
            || !self.added_externally_connectable_ids.is_empty()
            || self
                .added_permissions
                .iter()
                .any(|p| is_sensitive_api_permission(p))
            || self
                .added_optional_permissions
                .iter()
                .any(|p| is_sensitive_api_permission(p))
    }
}

fn world_label(world: ContentScriptWorld) -> &'static str {
    match world {
        ContentScriptWorld::Isolated => "ISOLATED",
        ContentScriptWorld::Main => "MAIN",
    }
}

pub fn validate_manifest(
    manifest: &ExtensionManifest,
    policy: &ManifestPolicy,
) -> Result<(), ManifestError> {
    if manifest.manifest_version != 3 {
        return Err(ManifestError::UnsupportedManifestVersion(
            manifest.manifest_version,
        ));
    }
    if manifest.name.trim().is_empty() || manifest.version.trim().is_empty() {
        return Err(ManifestError::MissingMetadata);
    }

    for p in manifest
        .permissions
        .iter()
        .chain(manifest.optional_permissions.iter())
    {
        if p == "nativeMessaging" && !policy.allow_native_messaging {
            return Err(ManifestError::DisallowedPermission(p.clone()));
        }
        if p == "debugger" && !policy.allow_debugger {
            return Err(ManifestError::DisallowedPermission(p.clone()));
        }
        if matches!(
            p.as_str(),
            "proxy" | "webRequestBlocking" | "userScripts" | "declarativeNetRequestWithHostAccess"
        ) && !policy.allow_privileged_network_or_scripts
        {
            return Err(ManifestError::DisallowedPermission(p.clone()));
        }
        if p.contains("://") || p.eq_ignore_ascii_case("<all_urls>") {
            if !policy.allow_broad_host_permissions && is_broad_host_pattern(p) {
                return Err(ManifestError::DisallowedPermission(p.clone()));
            }
            let _ = normalize_match_pattern(p, true)?;
        }
    }

    let cats = manifest.categorized_host_patterns()?;
    for pattern in cats
        .host_permissions
        .iter()
        .chain(cats.optional_host_permissions.iter())
        .chain(cats.content_script_matches.iter())
        .chain(cats.externally_connectable_matches.iter())
    {
        if is_broad_host_pattern(pattern) && !policy.allow_broad_host_permissions {
            return Err(ManifestError::DisallowedPermission(pattern.clone()));
        }
    }

    Ok(())
}

/// Open a regular file without following symlinks and without blocking on FIFOs (`O_NOFOLLOW | O_NONBLOCK` on Unix — M5).
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, ManifestError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return ManifestError::SymlinkForbidden(path.display().to_string());
        }
        ManifestError::Io(e)
    })?;
    let md = file.metadata()?;
    if md.file_type().is_symlink() {
        return Err(ManifestError::SymlinkForbidden(path.display().to_string()));
    }
    if !md.is_file() {
        return Err(ManifestError::SpecialFileForbidden(
            path.display().to_string(),
        ));
    }
    Ok(file)
}

#[cfg(unix)]
struct DirGuard(*mut libc::DIR);

#[cfg(unix)]
impl Drop for DirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `fdopendir` and has not been closed yet.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

#[cfg(unix)]
#[inline]
fn clear_errno() {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    // SAFETY: thread-local errno pointer provided by libc on Apple/FreeBSD targets.
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(target_os = "linux")]
    // SAFETY: thread-local errno pointer provided by glibc/musl on Linux targets.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(target_os = "android", target_os = "openbsd", target_os = "netbsd"))]
    // SAFETY: thread-local errno pointer provided by Bionic/OpenBSD/NetBSD libc.
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    compile_error!("unsupported Unix target for strict POSIX readdir errno clearing");
}

#[cfg(unix)]
#[inline]
fn current_errno() -> i32 {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    // SAFETY: thread-local errno pointer provided by libc on Apple/FreeBSD targets.
    unsafe {
        *libc::__error()
    }
    #[cfg(target_os = "linux")]
    // SAFETY: thread-local errno pointer provided by glibc/musl on Linux targets.
    unsafe {
        *libc::__errno_location()
    }
    #[cfg(any(target_os = "android", target_os = "openbsd", target_os = "netbsd"))]
    // SAFETY: thread-local errno pointer provided by Bionic/OpenBSD/NetBSD libc.
    unsafe {
        *libc::__errno()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    compile_error!("unsupported Unix target for strict POSIX readdir errno inspection");
}

#[cfg(unix)]
pub(crate) fn validate_single_component(name: &str) -> Result<std::ffi::CString, ManifestError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ManifestError::InvalidEntryName(name.to_string()));
    }
    std::ffi::CString::new(name).map_err(|_| ManifestError::InvalidEntryName(name.to_string()))
}

#[cfg(unix)]
pub(crate) fn open_dir_nofollow_fd(path: &Path) -> Result<(OwnedFd, libc::stat), ManifestError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ManifestError::InvalidEntryName(path.display().to_string()))?;
    // SAFETY: valid NUL-terminated path; immediately wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(ManifestError::SymlinkForbidden(path.display().to_string()));
        }
        return Err(ManifestError::Io(e));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    Ok((owned, st))
}

#[cfg(unix)]
pub(crate) fn openat_dir_nofollow(
    parent_fd: &OwnedFd,
    name: &str,
) -> Result<(OwnedFd, libc::stat), ManifestError> {
    let cname = validate_single_component(name)?;
    // SAFETY: valid parent directory FD and single NUL-terminated component.
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(ManifestError::SymlinkForbidden(name.to_string()));
        }
        return Err(ManifestError::Io(e));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    Ok((owned, st))
}

#[cfg(unix)]
pub(crate) fn mkdirat_and_open_0700(
    parent_fd: &OwnedFd,
    name: &str,
) -> Result<OwnedFd, ManifestError> {
    let cname = validate_single_component(name)?;
    // SAFETY: valid parent directory FD and single NUL-terminated component.
    if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o700) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    let (dir_fd, _) = openat_dir_nofollow(parent_fd, name)?;
    Ok(dir_fd)
}

#[cfg(unix)]
pub(crate) fn openat_create_new_file_0600(
    parent_fd: &OwnedFd,
    name: &str,
) -> Result<File, ManifestError> {
    let cname = validate_single_component(name)?;
    // SAFETY: valid parent directory FD and single component; mode cast to `c_uint` for C varargs.
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(ManifestError::SymlinkForbidden(name.to_string()));
        }
        return Err(ManifestError::Io(e));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn fchmod_fd(fd: i32, mode: libc::mode_t) -> Result<(), ManifestError> {
    // SAFETY: `fd` is a valid open file/directory descriptor.
    if unsafe { libc::fchmod(fd, mode) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn fstat_fd(fd: &OwnedFd) -> Result<libc::stat, ManifestError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    Ok(st)
}

/// Descriptor-relative recursive removal strictly within `parent_fd` (NEVER follows symlinks
/// and NEVER calls path-based `set_permissions`).
#[cfg(unix)]
pub(crate) fn remove_tree_at_fd(parent_fd: &OwnedFd, name: &str) -> Result<(), ManifestError> {
    fn remove_inner(parent_fd: &OwnedFd, name: &str, depth: usize) -> Result<(), ManifestError> {
        if depth > MAX_EXTENSION_DEPTH + 2 {
            return Err(ManifestError::QuotaExceeded(
                "cleanup depth exceeded".into(),
            ));
        }
        let cname = validate_single_component(name)?;
        match openat_dir_nofollow(parent_fd, name) {
            Ok((dir_fd, _)) => {
                let _ = fchmod_fd(dir_fd.as_raw_fd(), 0o700);
                let entries = read_dir_entry_names(&dir_fd, MAX_EXTENSION_FILES + 16)?;
                for entry in entries {
                    let c_ent = validate_single_component(&entry)?;
                    match openat_entry_nofollow(&dir_fd, &entry) {
                        Ok((_, st)) if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR => {
                            remove_inner(&dir_fd, &entry, depth + 1)?;
                        }
                        Ok(_) | Err(ManifestError::SymlinkForbidden(_)) => {
                            // Unlink non-directory entry (regular file, symlink, etc.) relative to `dir_fd`.
                            let _ =
                                unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_ent.as_ptr(), 0) };
                        }
                        Err(e) => return Err(e),
                    }
                }
                drop(dir_fd);
                if unsafe {
                    libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR)
                } != 0
                {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::NotFound {
                        return Err(ManifestError::Io(e));
                    }
                }
                Ok(())
            }
            Err(ManifestError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    remove_inner(parent_fd, name, 0)
}

#[cfg(unix)]
fn openat_entry_nofollow(
    parent_fd: &OwnedFd,
    name: &str,
) -> Result<(OwnedFd, libc::stat), ManifestError> {
    let cname = validate_single_component(name)?;
    // SAFETY: valid parent directory FD and NUL-terminated single path component (no slashes).
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(ManifestError::SymlinkForbidden(name.to_string()));
        }
        return Err(ManifestError::Io(e));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    Ok((owned, st))
}

#[cfg(unix)]
pub(crate) fn read_dir_entry_names(
    dir_fd: &OwnedFd,
    max_remaining: usize,
) -> Result<Vec<String>, ManifestError> {
    // Dup the directory FD so `fdopendir` takes ownership of the dup without closing `dir_fd`.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return Err(ManifestError::Io(io::Error::last_os_error()));
    }
    // RAII guard ensures `closedir` runs ONLY AFTER any borrowed error strings are owned.
    let guard = DirGuard(dirp);
    // Rewind so reusing a pinned directory FD across empty-check and traversal always starts at offset 0.
    // SAFETY: `guard.0` is a valid open `DIR*`.
    unsafe {
        libc::rewinddir(guard.0);
    }
    let mut names = Vec::new();
    loop {
        clear_errno();
        // SAFETY: `guard.0` is a valid open `DIR*`.
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            let err = current_errno();
            if err != 0 {
                return Err(ManifestError::Io(io::Error::from_raw_os_error(err)));
            }
            break;
        }
        // SAFETY: `ent` is non-null and valid until the next `readdir` or `closedir` on drop.
        let cname = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let Ok(s) = cname.to_str() else {
            let owned = cname.to_string_lossy().into_owned();
            return Err(ManifestError::InvalidEntryName(owned));
        };
        if s == "." || s == ".." {
            continue;
        }
        if s.is_empty()
            || s.contains('/')
            || s.contains('\\')
            || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(ManifestError::InvalidEntryName(s.to_string()));
        }
        if names.len() >= max_remaining {
            return Err(ManifestError::QuotaExceeded(format!(
                "more than {MAX_EXTENSION_FILES} entries"
            )));
        }
        names.push(s.to_string());
    }
    drop(guard);
    names.sort();
    Ok(names)
}

/// Parse and validate `manifest.json` from `ext_dir` with bounded read and `O_NOFOLLOW | O_NONBLOCK`.
pub fn parse_and_validate_manifest(
    ext_dir: &Path,
    policy: &ManifestPolicy,
) -> Result<ExtensionManifest, ManifestError> {
    #[cfg(unix)]
    let file = {
        let (dir_fd, _) = open_dir_nofollow_fd(ext_dir)?;
        let (file_fd, st) = openat_entry_nofollow(&dir_fd, "manifest.json")?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(ManifestError::SpecialFileForbidden("manifest.json".into()));
        }
        File::from(file_fd)
    };
    #[cfg(not(unix))]
    let file = {
        let root_md = fs::symlink_metadata(ext_dir)?;
        if root_md.file_type().is_symlink() || !root_md.is_dir() {
            return Err(ManifestError::SymlinkForbidden(
                ext_dir.display().to_string(),
            ));
        }
        open_regular_nofollow(&ext_dir.join("manifest.json"))?
    };

    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(ManifestError::QuotaExceeded(format!(
            "manifest.json exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    reject_unknown_content_script_fields(&buf)?;
    let manifest: ExtensionManifest = serde_json::from_slice(&buf)?;
    validate_manifest(&manifest, policy)?;
    Ok(manifest)
}

fn reject_unknown_content_script_fields(bytes: &[u8]) -> Result<(), ManifestError> {
    const MODELED_FIELDS: &[&str] = &[
        "matches",
        "exclude_matches",
        "include_globs",
        "exclude_globs",
        "all_frames",
        "match_about_blank",
        "match_origin_as_fallback",
        "world",
        "run_at",
        "js",
        "css",
    ];
    let manifest: serde_json::Value = serde_json::from_slice(bytes)?;
    let Some(entries) = manifest
        .get("content_scripts")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(());
    };
    for entry in entries {
        let Some(fields) = entry.as_object() else {
            continue;
        };
        if let Some(field) = fields
            .keys()
            .find(|field| !MODELED_FIELDS.contains(&field.as_str()))
        {
            return Err(ManifestError::UnknownContentScriptField(field.clone()));
        }
    }
    Ok(())
}

#[cfg(unix)]
struct WalkState {
    hasher: Sha256,
    entry_count: usize,
    total_bytes: u64,
    capture_manifest: bool,
    manifest_bytes: Option<Vec<u8>>,
}

#[cfg(unix)]
fn traverse_dir_fd(
    src_dir_fd: &OwnedFd,
    dst_dir_fd: Option<&OwnedFd>,
    rel_prefix: &str,
    depth: usize,
    st: &mut WalkState,
) -> Result<(), ManifestError> {
    if depth > MAX_EXTENSION_DEPTH {
        return Err(ManifestError::QuotaExceeded(format!(
            "directory depth exceeded {MAX_EXTENSION_DEPTH}"
        )));
    }
    let remaining = MAX_EXTENSION_FILES.saturating_sub(st.entry_count);
    let names = read_dir_entry_names(src_dir_fd, remaining)?;
    let mut buf = [0u8; STREAM_BUF_BYTES];

    for name in names {
        st.entry_count += 1;
        if st.entry_count > MAX_EXTENSION_FILES {
            return Err(ManifestError::QuotaExceeded(format!(
                "more than {MAX_EXTENSION_FILES} entries"
            )));
        }
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };

        let (entry_fd, meta) = openat_entry_nofollow(src_dir_fd, &name)?;
        match meta.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                st.hasher.update(b"D");
                st.hasher.update((rel.len() as u64).to_le_bytes());
                st.hasher.update(rel.as_bytes());
                let child_dst = if let Some(parent_dst) = dst_dir_fd {
                    Some(mkdirat_and_open_0700(parent_dst, &name)?)
                } else {
                    None
                };
                traverse_dir_fd(&entry_fd, child_dst.as_ref(), &rel, depth + 1, st)?;
                if let Some(child_fd) = child_dst {
                    fchmod_fd(child_fd.as_raw_fd(), 0o500)?;
                }
            }
            libc::S_IFREG => {
                let mut f = File::from(entry_fd);
                let mut dst_file = if let Some(parent_dst) = dst_dir_fd {
                    Some(openat_create_new_file_0600(parent_dst, &name)?)
                } else {
                    None
                };

                st.hasher.update(b"F");
                st.hasher.update((rel.len() as u64).to_le_bytes());
                st.hasher.update(rel.as_bytes());

                let capture_manifest = st.capture_manifest && rel == "manifest.json";
                let mut captured = if capture_manifest {
                    Some(Vec::new())
                } else {
                    None
                };
                let mut actual_len = 0u64;
                let mut file_hasher = Sha256::new();
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    actual_len = actual_len.saturating_add(n as u64);
                    st.total_bytes = st.total_bytes.saturating_add(n as u64);
                    if st.total_bytes > MAX_EXTENSION_TOTAL_BYTES {
                        return Err(ManifestError::QuotaExceeded(format!(
                            "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
                        )));
                    }
                    if let Some(ref mut mb) = captured {
                        if actual_len > MAX_MANIFEST_BYTES {
                            return Err(ManifestError::QuotaExceeded(format!(
                                "manifest.json exceeds {MAX_MANIFEST_BYTES} bytes"
                            )));
                        }
                        mb.extend_from_slice(&buf[..n]);
                    }
                    if let Some(ref mut df) = dst_file {
                        df.write_all(&buf[..n])?;
                    }
                    file_hasher.update(&buf[..n]);
                }
                if let Some(df) = dst_file {
                    df.sync_all()?;
                    fchmod_fd(df.as_raw_fd(), 0o400)?;
                }
                st.hasher.update(actual_len.to_le_bytes());
                st.hasher.update(file_hasher.finalize());
                if let Some(mb) = captured {
                    st.manifest_bytes = Some(mb);
                }
            }
            libc::S_IFLNK => return Err(ManifestError::SymlinkForbidden(rel)),
            _ => return Err(ManifestError::SpecialFileForbidden(rel)),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn compute_extension_digest_fd(root_fd: &OwnedFd) -> Result<String, ManifestError> {
    let mut st = WalkState {
        hasher: Sha256::new(),
        entry_count: 0,
        total_bytes: 0,
        capture_manifest: false,
        manifest_bytes: None,
    };
    traverse_dir_fd(root_fd, None, "", 0, &mut st)?;
    Ok(hex::encode(st.hasher.finalize()))
}

/// Stream-hash an extension directory using descriptor-relative `openat` + `O_NOFOLLOW | O_NONBLOCK`
/// on Unix (and deterministic sorted walk on non-Unix) with fixed 8 KiB buffers.
pub fn compute_extension_digest(ext_dir: &Path) -> Result<String, ManifestError> {
    #[cfg(unix)]
    {
        let (root_fd, _) = open_dir_nofollow_fd(ext_dir)?;
        compute_extension_digest_fd(&root_fd)
    }
    #[cfg(not(unix))]
    {
        compute_or_stage_non_unix(ext_dir, None).map(|(_, d)| d)
    }
}

/// Single-pass descriptor-relative copy + stream-hash + manifest validation from a pinned source
/// directory descriptor into a pinned destination directory descriptor (eliminates TOCTOU on BOTH
/// source and destination — C2, M3).
#[cfg(unix)]
pub(crate) fn stage_and_verify_copy_from_fd(
    src_root_fd: &OwnedFd,
    dst_root_fd: &OwnedFd,
    policy: &ManifestPolicy,
) -> Result<(ExtensionManifest, String), ManifestError> {
    let mut st = WalkState {
        hasher: Sha256::new(),
        entry_count: 0,
        total_bytes: 0,
        capture_manifest: true,
        manifest_bytes: None,
    };
    traverse_dir_fd(src_root_fd, Some(dst_root_fd), "", 0, &mut st)?;
    let raw_manifest = st.manifest_bytes.ok_or_else(|| {
        ManifestError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "manifest.json missing from extension directory",
        ))
    })?;
    let digest = hex::encode(st.hasher.finalize());
    let manifest = parse_manifest_bytes(&raw_manifest)?;
    validate_manifest(&manifest, policy)?;
    fchmod_fd(dst_root_fd.as_raw_fd(), 0o500)?;
    Ok((manifest, digest))
}

fn parse_manifest_bytes(bytes: &[u8]) -> Result<ExtensionManifest, ManifestError> {
    reject_unknown_content_script_fields(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

/// Single-pass descriptor-relative copy + stream-hash + manifest validation into a pinned
/// destination directory descriptor (eliminates TOCTOU on BOTH source and destination — C2).
#[cfg(unix)]
pub(crate) fn stage_and_verify_copy_into_fd(
    src_dir: &Path,
    dst_root_fd: &OwnedFd,
    policy: &ManifestPolicy,
) -> Result<(ExtensionManifest, String), ManifestError> {
    let (src_root_fd, _) = open_dir_nofollow_fd(src_dir)?;
    stage_and_verify_copy_from_fd(&src_root_fd, dst_root_fd, policy)
}

/// Descriptor-relative copy + simultaneous streaming SHA-256 verification from a pinned golden
/// store directory into a fresh per-session runtime directory (`0o700` dirs so Chromium can write
/// `_metadata/generated_indexed_rulesets/`, `0o400` read-only extension files).
#[cfg(unix)]
pub(crate) fn copy_runtime_from_fd_and_digest(
    src_root_fd: &OwnedFd,
    dst_root_fd: &OwnedFd,
) -> Result<String, ManifestError> {
    fn copy_inner(
        src_dir_fd: &OwnedFd,
        dst_dir_fd: &OwnedFd,
        rel_prefix: &str,
        depth: usize,
        st: &mut WalkState,
    ) -> Result<(), ManifestError> {
        if depth > MAX_EXTENSION_DEPTH {
            return Err(ManifestError::QuotaExceeded(format!(
                "directory depth exceeded {MAX_EXTENSION_DEPTH}"
            )));
        }
        let remaining = MAX_EXTENSION_FILES.saturating_sub(st.entry_count);
        let names = read_dir_entry_names(src_dir_fd, remaining)?;
        let mut buf = [0u8; STREAM_BUF_BYTES];

        for name in names {
            st.entry_count += 1;
            if st.entry_count > MAX_EXTENSION_FILES {
                return Err(ManifestError::QuotaExceeded(format!(
                    "more than {MAX_EXTENSION_FILES} entries"
                )));
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let (entry_fd, meta) = openat_entry_nofollow(src_dir_fd, &name)?;
            match meta.st_mode & libc::S_IFMT {
                libc::S_IFDIR => {
                    st.hasher.update(b"D");
                    st.hasher.update((rel.len() as u64).to_le_bytes());
                    st.hasher.update(rel.as_bytes());
                    let child_dst = mkdirat_and_open_0700(dst_dir_fd, &name)?;
                    copy_inner(&entry_fd, &child_dst, &rel, depth + 1, st)?;
                }
                libc::S_IFREG => {
                    let mut f = File::from(entry_fd);
                    let mut dst_file = openat_create_new_file_0600(dst_dir_fd, &name)?;
                    st.hasher.update(b"F");
                    st.hasher.update((rel.len() as u64).to_le_bytes());
                    st.hasher.update(rel.as_bytes());
                    let mut actual_len = 0u64;
                    let mut file_hasher = Sha256::new();
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        actual_len = actual_len.saturating_add(n as u64);
                        st.total_bytes = st.total_bytes.saturating_add(n as u64);
                        if st.total_bytes > MAX_EXTENSION_TOTAL_BYTES {
                            return Err(ManifestError::QuotaExceeded(format!(
                                "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
                            )));
                        }
                        dst_file.write_all(&buf[..n])?;
                        file_hasher.update(&buf[..n]);
                    }
                    dst_file.sync_all()?;
                    fchmod_fd(dst_file.as_raw_fd(), 0o400)?;
                    st.hasher.update(actual_len.to_le_bytes());
                    st.hasher.update(file_hasher.finalize());
                }
                libc::S_IFLNK => return Err(ManifestError::SymlinkForbidden(rel)),
                _ => return Err(ManifestError::SpecialFileForbidden(rel)),
            }
        }
        Ok(())
    }

    let mut st = WalkState {
        hasher: Sha256::new(),
        entry_count: 0,
        total_bytes: 0,
        capture_manifest: false,
        manifest_bytes: None,
    };
    copy_inner(src_root_fd, dst_root_fd, "", 0, &mut st)?;
    Ok(hex::encode(st.hasher.finalize()))
}

#[cfg(not(unix))]
pub(crate) fn stage_and_verify_copy_non_unix(
    src_dir: &Path,
    dest_dir: &Path,
    policy: &ManifestPolicy,
) -> Result<(ExtensionManifest, String), ManifestError> {
    fs::create_dir_all(dest_dir)?;
    let (maybe_raw, digest) = compute_or_stage_non_unix(src_dir, Some(dest_dir))?;
    let raw_manifest = maybe_raw.ok_or_else(|| {
        ManifestError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "manifest.json missing from extension directory",
        ))
    })?;
    let manifest = parse_manifest_bytes(&raw_manifest)?;
    validate_manifest(&manifest, policy)?;
    Ok((manifest, digest))
}

#[cfg(not(unix))]
struct NonUnixWalkState<'a> {
    dest_root: Option<&'a Path>,
    hasher: Sha256,
    entry_count: usize,
    total_bytes: u64,
    manifest_bytes: Option<Vec<u8>>,
    buf: [u8; STREAM_BUF_BYTES],
}

#[cfg(not(unix))]
fn compute_or_stage_non_unix(
    src_dir: &Path,
    dest_root: Option<&Path>,
) -> Result<(Option<Vec<u8>>, String), ManifestError> {
    let root_md = fs::symlink_metadata(src_dir)?;
    if root_md.file_type().is_symlink() || !root_md.is_dir() {
        return Err(ManifestError::SymlinkForbidden(
            src_dir.display().to_string(),
        ));
    }
    let mut state = NonUnixWalkState {
        dest_root,
        hasher: Sha256::new(),
        entry_count: 0,
        total_bytes: 0,
        manifest_bytes: None,
        buf: [0u8; STREAM_BUF_BYTES],
    };

    fn visit(
        abs_dir: &Path,
        rel_prefix: &str,
        depth: usize,
        st: &mut NonUnixWalkState<'_>,
    ) -> Result<(), ManifestError> {
        if depth > MAX_EXTENSION_DEPTH {
            return Err(ManifestError::QuotaExceeded(format!(
                "directory depth exceeded {MAX_EXTENSION_DEPTH}"
            )));
        }
        let remaining = MAX_EXTENSION_FILES.saturating_sub(st.entry_count);
        let mut names = Vec::new();
        for entry in fs::read_dir(abs_dir)? {
            let entry = entry?;
            let raw = entry.file_name();
            let Some(s) = raw.to_str() else {
                return Err(ManifestError::InvalidEntryName(
                    raw.to_string_lossy().into_owned(),
                ));
            };
            if s.is_empty()
                || s == "."
                || s == ".."
                || s.contains('/')
                || s.contains('\\')
                || s.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(ManifestError::InvalidEntryName(s.to_string()));
            }
            if names.len() >= remaining {
                return Err(ManifestError::QuotaExceeded(format!(
                    "more than {MAX_EXTENSION_FILES} entries"
                )));
            }
            names.push(s.to_string());
        }
        names.sort();

        for name in names {
            st.entry_count += 1;
            if st.entry_count > MAX_EXTENSION_FILES {
                return Err(ManifestError::QuotaExceeded(format!(
                    "more than {MAX_EXTENSION_FILES} entries"
                )));
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let abs = abs_dir.join(&name);
            let md = fs::symlink_metadata(&abs)?;
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(ManifestError::SymlinkForbidden(rel));
            }
            if ft.is_dir() {
                st.hasher.update(b"D");
                st.hasher.update((rel.len() as u64).to_le_bytes());
                st.hasher.update(rel.as_bytes());
                if let Some(dr) = st.dest_root {
                    fs::create_dir_all(dr.join(&rel))?;
                }
                visit(&abs, &rel, depth + 1, st)?;
            } else if ft.is_file() {
                let mut f = open_regular_nofollow(&abs)?;
                let mut dst = if let Some(dr) = st.dest_root {
                    let dp = dr.join(&rel);
                    if let Some(p) = dp.parent() {
                        fs::create_dir_all(p)?;
                    }
                    Some(OpenOptions::new().write(true).create_new(true).open(&dp)?)
                } else {
                    None
                };
                st.hasher.update(b"F");
                st.hasher.update((rel.len() as u64).to_le_bytes());
                st.hasher.update(rel.as_bytes());
                let capture = st.dest_root.is_some() && rel == "manifest.json";
                let mut captured = if capture { Some(Vec::new()) } else { None };
                let mut actual_len = 0u64;
                let mut fh = Sha256::new();
                loop {
                    let n = f.read(&mut st.buf)?;
                    if n == 0 {
                        break;
                    }
                    actual_len = actual_len.saturating_add(n as u64);
                    st.total_bytes = st.total_bytes.saturating_add(n as u64);
                    if st.total_bytes > MAX_EXTENSION_TOTAL_BYTES {
                        return Err(ManifestError::QuotaExceeded(format!(
                            "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
                        )));
                    }
                    if let Some(ref mut mb) = captured {
                        if actual_len > MAX_MANIFEST_BYTES {
                            return Err(ManifestError::QuotaExceeded(format!(
                                "manifest.json exceeds {MAX_MANIFEST_BYTES} bytes"
                            )));
                        }
                        mb.extend_from_slice(&st.buf[..n]);
                    }
                    if let Some(ref mut df) = dst {
                        df.write_all(&st.buf[..n])?;
                    }
                    fh.update(&st.buf[..n]);
                }
                if let Some(df) = dst {
                    df.sync_all()?;
                }
                st.hasher.update(actual_len.to_le_bytes());
                st.hasher.update(fh.finalize());
                if let Some(mb) = captured {
                    st.manifest_bytes = Some(mb);
                }
            } else {
                return Err(ManifestError::SpecialFileForbidden(rel));
            }
        }
        Ok(())
    }

    visit(src_dir, "", 0, &mut state)?;
    Ok((state.manifest_bytes, hex::encode(state.hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_minimal_mv3_and_catches_optional_promotion_and_content_scripts() {
        let old = ExtensionManifest {
            manifest_version: 3,
            name: "Ext".into(),
            version: "1.0.0".into(),
            key: None,
            permissions: vec!["activeTab".into()],
            optional_permissions: vec![],
            host_permissions: vec![],
            optional_host_permissions: vec!["https://example.com/*".into()],
            content_scripts: vec![],
            externally_connectable: None,
        };
        // Promoting an optional host permission to a required host_permission MUST quarantine (C1)!
        let promoted = ExtensionManifest {
            version: "1.0.1".into(),
            host_permissions: vec!["https://example.com/*".into()],
            optional_host_permissions: vec![],
            ..old.clone()
        };
        let diff_promo = PermissionDiff::between(&old, &promoted).unwrap();
        assert!(
            diff_promo
                .added_host_permissions
                .contains("https://example.com/*")
        );
        assert!(diff_promo.requires_human_reapproval());

        // Adding content_scripts[].matches on an ALREADY-allowed host MUST quarantine (C1)!
        let added_cs = ExtensionManifest {
            version: "1.0.2".into(),
            content_scripts: vec![ContentScriptEntry {
                matches: vec!["https://example.com/*".into()],
                exclude_matches: vec!["https://example.com/admin/*".into()],
                ..Default::default()
            }],
            externally_connectable: Some(ExternallyConnectable {
                matches: vec![],
                ids: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            }),
            ..promoted.clone()
        };
        let diff_cs = PermissionDiff::between(&promoted, &added_cs).unwrap();
        assert!(
            diff_cs
                .added_content_script_matches
                .contains("https://example.com/*")
        );
        assert!(diff_cs.requires_human_reapproval());

        // Removing content_scripts[].exclude_matches from ONE script even when ANOTHER script
        // still lists the same exclusion MUST quarantine (M6 per-script scope)!
        let two_scripts = ExtensionManifest {
            version: "1.0.2".into(),
            content_scripts: vec![
                ContentScriptEntry {
                    matches: vec!["https://example.com/*".into()],
                    exclude_matches: vec!["https://example.com/admin/*".into()],
                    ..Default::default()
                },
                ContentScriptEntry {
                    matches: vec!["https://other.example/*".into()],
                    exclude_matches: vec!["https://example.com/admin/*".into()],
                    ..Default::default()
                },
            ],
            ..added_cs.clone()
        };
        let dropped_one_script_excl = ExtensionManifest {
            version: "1.0.3".into(),
            content_scripts: vec![
                ContentScriptEntry {
                    matches: vec!["https://example.com/*".into()],
                    exclude_matches: vec![],
                    ..Default::default()
                },
                ContentScriptEntry {
                    matches: vec!["https://other.example/*".into()],
                    exclude_matches: vec!["https://example.com/admin/*".into()],
                    ..Default::default()
                },
            ],
            ..two_scripts.clone()
        };
        let diff_excl = PermissionDiff::between(&two_scripts, &dropped_one_script_excl).unwrap();
        assert!(!diff_excl.removed_content_script_exclude_matches.is_empty());
        assert!(diff_excl.requires_human_reapproval());

        // Removing `externally_connectable` altogether restores Chrome's default ("*" = all extensions) -> MUST quarantine (M6)!
        let removed_ec = ExtensionManifest {
            version: "1.0.5".into(),
            externally_connectable: None,
            ..added_cs.clone()
        };
        let diff_rm_ec = PermissionDiff::between(&added_cs, &removed_ec).unwrap();
        assert!(diff_rm_ec.added_externally_connectable_ids.contains("*"));
        assert!(diff_rm_ec.requires_human_reapproval());

        // Adding externally_connectable.ids MUST quarantine (M6)!
        let added_ext_id = ExtensionManifest {
            version: "1.0.4".into(),
            externally_connectable: Some(ExternallyConnectable {
                matches: vec![],
                ids: vec![
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                ],
            }),
            ..added_cs.clone()
        };
        let diff_id = PermissionDiff::between(&added_cs, &added_ext_id).unwrap();
        assert!(
            diff_id
                .added_externally_connectable_ids
                .contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(diff_id.requires_human_reapproval());

        // Safe low-risk permission addition does NOT quarantine
        let safe = ExtensionManifest {
            version: "1.0.1".into(),
            permissions: vec!["activeTab".into(), "storage".into()],
            ..old.clone()
        };
        assert!(
            !PermissionDiff::between(&old, &safe)
                .unwrap()
                .requires_human_reapproval()
        );
    }

    #[test]
    fn content_script_scope_escalations_are_reported_and_unknown_fields_rejected() {
        let old = ExtensionManifest {
            manifest_version: 3,
            name: "Ext".into(),
            version: "1".into(),
            key: None,
            permissions: vec![],
            optional_permissions: vec![],
            host_permissions: vec![],
            optional_host_permissions: vec![],
            content_scripts: vec![ContentScriptEntry {
                matches: vec!["https://example.com/*".into()],
                exclude_globs: vec!["*admin*".into()],
                ..Default::default()
            }],
            externally_connectable: Some(ExternallyConnectable::default()),
        };
        let escalated = ExtensionManifest {
            version: "2".into(),
            content_scripts: vec![ContentScriptEntry {
                matches: vec!["https://example.com/*".into()],
                all_frames: true,
                world: ContentScriptWorld::Main,
                exclude_globs: vec![],
                ..Default::default()
            }],
            ..old.clone()
        };
        let diff = PermissionDiff::between(&old, &escalated).unwrap();
        assert!(diff.requires_human_reapproval());
        assert!(
            diff.content_script_scope_changes
                .contains("all_frames: false -> true")
        );
        assert!(
            diff.content_script_scope_changes
                .contains("world: ISOLATED -> MAIN")
        );
        assert!(
            diff.content_script_scope_changes
                .contains("exclude_globs: {\"*admin*\"} -> {}")
        );

        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"Ext","version":"1","content_scripts":[{"matches":["https://example.com/*"],"future_scope_flag":true}]}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(tmp.path(), &ManifestPolicy::default()),
            Err(ManifestError::UnknownContentScriptField(field)) if field == "future_scope_flag"
        ));
    }

    #[test]
    fn overlapping_content_scripts_have_linear_scope_diff_output() {
        let old = ExtensionManifest {
            manifest_version: 3,
            name: "Ext".into(),
            version: "1".into(),
            key: None,
            permissions: vec![],
            optional_permissions: vec![],
            host_permissions: vec![],
            optional_host_permissions: vec![],
            content_scripts: (0..50)
                .map(|_| ContentScriptEntry {
                    matches: vec!["https://example.com/*".into()],
                    exclude_globs: vec!["*admin*".into()],
                    ..Default::default()
                })
                .collect(),
            externally_connectable: None,
        };
        let new = ExtensionManifest {
            version: "2".into(),
            content_scripts: (0..50)
                .map(|_| ContentScriptEntry {
                    matches: vec!["https://example.com/*".into()],
                    all_frames: true,
                    world: ContentScriptWorld::Main,
                    ..Default::default()
                })
                .collect(),
            ..old.clone()
        };

        let diff = PermissionDiff::between(&old, &new).unwrap();
        assert!(diff.content_script_scope_changes.len() <= 7 * 50);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_named_manifest_json_does_not_hang_and_is_rejected() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let fifo_path = tmp.path().join("manifest.json");
        let cpath = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);

        let err = parse_and_validate_manifest(tmp.path(), &ManifestPolicy::default()).unwrap_err();
        assert!(
            matches!(err, ManifestError::SpecialFileForbidden(_)),
            "expected SpecialFileForbidden for FIFO, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_control_char_entry_name_without_uaf() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("bad\x07name"), "x").unwrap();
        let err = compute_extension_digest(tmp.path()).unwrap_err();
        assert!(
            matches!(err, ManifestError::InvalidEntryName(ref s) if s == "bad\x07name"),
            "expected InvalidEntryName, got {err:?}"
        );
    }
}
