//! Strict Manifest V3 parser, Chromium match-pattern normalizer, fail-safe permission classifier,
//! and streaming no-follow SHA-256 directory digester / atomic stager (C1, C2, M5).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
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
    #[error("extension directory exceeds safety limits ({0})")]
    QuotaExceeded(String),
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentScriptEntry {
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub exclude_matches: Vec<String>,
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

impl ExtensionManifest {
    /// Collect ALL normalized host/match patterns across `host_permissions`,
    /// `optional_host_permissions`, `content_scripts[].matches`, and
    /// `externally_connectable.matches`.
    pub fn all_normalized_host_patterns(&self) -> Result<BTreeSet<String>, ManifestError> {
        let mut out = BTreeSet::new();
        for p in self
            .host_permissions
            .iter()
            .chain(self.optional_host_permissions.iter())
        {
            out.insert(normalize_match_pattern(p, true)?);
        }
        for cs in &self.content_scripts {
            for m in &cs.matches {
                out.insert(normalize_match_pattern(m, false)?);
            }
        }
        if let Some(ec) = &self.externally_connectable {
            for m in &ec.matches {
                out.insert(normalize_match_pattern(m, false)?);
            }
        }
        Ok(out)
    }
}

/// Policy controlling which MV3 permissions are allowed without additional explicit approval.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ManifestPolicy {
    /// Reject `nativeMessaging` unless explicitly human-approved (ADR-0007).
    pub allow_native_messaging: bool,
    /// Reject broad host patterns (`<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `file://*`)
    /// across `host_permissions`, `optional_host_permissions`, `content_scripts`, and `externally_connectable`.
    pub allow_broad_host_permissions: bool,
    /// Reject `debugger` API (arbitrary tab code execution).
    pub allow_debugger: bool,
    /// Reject `userScripts` / `proxy` / `webRequestBlocking` under default policy.
    pub allow_privileged_network_or_scripts: bool,
}

/// Normalize a Chrome extension match pattern per Chromium match-pattern semantics.
/// When `ignore_path_like_host_permission` is true, canonicalizes the path to `/*` because
/// Chrome ignores path components on `host_permissions` / `optional_host_permissions`.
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
        return true; // Fail closed on unparseable match patterns
    };
    if norm == "<all_urls>" || norm.starts_with("file://") {
        return true;
    }
    let Some((_, rest)) = norm.split_once("://") else {
        return true;
    };
    let host = rest.split('/').next().unwrap_or("");
    host.is_empty() || host == "*" || host.starts_with("*.") && !host[2..].contains('.')
}

/// Fail-safe permission classification (C1): ONLY explicitly enumerated low-risk permissions are
/// considered non-sensitive. Everything else (including `downloads`, `desktopCapture`,
/// `geolocation`, `scripting`, `cookies`, `tabs`, `history`, `clipboardRead`, `nativeMessaging`,
/// `debugger`, `webRequest`, `proxy`, `management`, and any future/unclassified API) is treated
/// as sensitive and triggers update quarantine!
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiff {
    pub added_permissions: BTreeSet<String>,
    pub added_optional_permissions: BTreeSet<String>,
    pub added_host_patterns: BTreeSet<String>,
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
        let old_hosts = old.all_normalized_host_patterns()?;
        let new_hosts = new.all_normalized_host_patterns()?;

        let added_permissions = new
            .permissions
            .iter()
            .filter(|p| !old_p.contains(p.as_str()))
            .cloned()
            .collect();
        let added_optional_permissions = new
            .optional_permissions
            .iter()
            .filter(|p| !old_opt.contains(p.as_str()))
            .cloned()
            .collect();
        let added_host_patterns = new_hosts.difference(&old_hosts).cloned().collect();

        Ok(Self {
            added_permissions,
            added_optional_permissions,
            added_host_patterns,
        })
    }

    /// Returns true if the update adds ANY host/content-script/externally-connectable match
    /// pattern or ANY sensitive/unclassified API permission.
    pub fn requires_human_reapproval(&self) -> bool {
        !self.added_host_patterns.is_empty()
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

/// Validate an already-parsed manifest struct against `ManifestPolicy`.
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
        // Reject match-pattern strings smuggled into MV3 `permissions` arrays!
        if p.contains("://") || p.eq_ignore_ascii_case("<all_urls>") {
            if !policy.allow_broad_host_permissions && is_broad_host_pattern(p) {
                return Err(ManifestError::DisallowedPermission(p.clone()));
            }
            let _ = normalize_match_pattern(p, true)?;
        }
    }

    // Validate & check ALL host patterns (`host_permissions`, `optional_host_permissions`,
    // `content_scripts[].matches`, `externally_connectable.matches`).
    let all_hosts = manifest.all_normalized_host_patterns()?;
    for pattern in &all_hosts {
        if is_broad_host_pattern(pattern) && !policy.allow_broad_host_permissions {
            return Err(ManifestError::DisallowedPermission(pattern.clone()));
        }
    }

    Ok(())
}

/// Open a regular file without following symlinks (`O_NOFOLLOW` on Unix) and verify `fstat` regular file.
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, ManifestError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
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

/// Parse and validate `manifest.json` from `ext_dir` with bounded read (`MAX_MANIFEST_BYTES`) and `O_NOFOLLOW`.
pub fn parse_and_validate_manifest(
    ext_dir: &Path,
    policy: &ManifestPolicy,
) -> Result<ExtensionManifest, ManifestError> {
    let root_md = fs::symlink_metadata(ext_dir)?;
    if root_md.file_type().is_symlink() || !root_md.is_dir() {
        return Err(ManifestError::SymlinkForbidden(
            ext_dir.display().to_string(),
        ));
    }
    let file = open_regular_nofollow(&ext_dir.join("manifest.json"))?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(ManifestError::QuotaExceeded(format!(
            "manifest.json exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let manifest: ExtensionManifest = serde_json::from_slice(&buf)?;
    validate_manifest(&manifest, policy)?;
    Ok(manifest)
}

enum WalkEntry {
    Dir(String),
    File(String, PathBuf),
}

fn validate_entry_name(raw: &std::ffi::OsStr) -> Result<String, ManifestError> {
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
    Ok(s.to_string())
}

fn walk_extension_tree(ext_dir: &Path) -> Result<Vec<WalkEntry>, ManifestError> {
    let root_meta = fs::symlink_metadata(ext_dir)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(ManifestError::SymlinkForbidden(
            ext_dir.display().to_string(),
        ));
    }

    let mut entries = Vec::new();
    let mut stack: Vec<(String, PathBuf, usize)> = vec![(String::new(), ext_dir.to_path_buf(), 0)];
    while let Some((rel_prefix, abs_dir, depth)) = stack.pop() {
        if depth > MAX_EXTENSION_DEPTH {
            return Err(ManifestError::QuotaExceeded(format!(
                "directory depth exceeded {MAX_EXTENSION_DEPTH}"
            )));
        }
        for entry in fs::read_dir(&abs_dir)? {
            let entry = entry?;
            let name = validate_entry_name(&entry.file_name())?;
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let abs = entry.path();
            let md = fs::symlink_metadata(&abs)?;
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(ManifestError::SymlinkForbidden(rel));
            }
            if entries.len() >= MAX_EXTENSION_FILES {
                return Err(ManifestError::QuotaExceeded(format!(
                    "more than {MAX_EXTENSION_FILES} entries"
                )));
            }
            if ft.is_dir() {
                entries.push(WalkEntry::Dir(rel.clone()));
                stack.push((rel, abs, depth + 1));
            } else if ft.is_file() {
                entries.push(WalkEntry::File(rel, abs));
            } else {
                return Err(ManifestError::SpecialFileForbidden(rel));
            }
        }
    }

    entries.sort_by(|a, b| {
        let ka = match a {
            WalkEntry::Dir(s) | WalkEntry::File(s, _) => s,
        };
        let kb = match b {
            WalkEntry::Dir(s) | WalkEntry::File(s, _) => s,
        };
        ka.cmp(kb)
    });
    Ok(entries)
}

/// Stream-hash an extension directory using fixed 8 KiB buffers (M5, MINOR #2).
/// Hashes both directories (`D`) and regular files (`F`), rejects symlinks/special files/ambiguous names,
/// and enforces total byte quota BEFORE reading beyond the cap.
pub fn compute_extension_digest(ext_dir: &Path) -> Result<String, ManifestError> {
    let entries = walk_extension_tree(ext_dir)?;
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];

    for entry in entries {
        match entry {
            WalkEntry::Dir(rel) => {
                hasher.update(b"D");
                hasher.update((rel.len() as u64).to_le_bytes());
                hasher.update(rel.as_bytes());
            }
            WalkEntry::File(rel, abs) => {
                let mut f = open_regular_nofollow(&abs)?;
                let expected_len = f.metadata()?.len();
                if total_bytes.saturating_add(expected_len) > MAX_EXTENSION_TOTAL_BYTES {
                    return Err(ManifestError::QuotaExceeded(format!(
                        "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
                    )));
                }
                hasher.update(b"F");
                hasher.update((rel.len() as u64).to_le_bytes());
                hasher.update(rel.as_bytes());
                let mut actual_len = 0u64;
                let mut file_hasher = Sha256::new();
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    actual_len = actual_len.saturating_add(n as u64);
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_EXTENSION_TOTAL_BYTES {
                        return Err(ManifestError::QuotaExceeded(format!(
                            "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
                        )));
                    }
                    file_hasher.update(&buf[..n]);
                }
                hasher.update(actual_len.to_le_bytes());
                hasher.update(file_hasher.finalize());
            }
        }
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Single-pass copy + stream-hash + manifest validation from `src_dir` into an exclusively created
/// profile-owned `dest_dir` (eliminates TOCTOU between manifest parsing and digest hashing — C2).
pub(crate) fn stage_and_verify_copy(
    src_dir: &Path,
    dest_dir: &Path,
    policy: &ManifestPolicy,
) -> Result<(ExtensionManifest, String), ManifestError> {
    let entries = walk_extension_tree(src_dir)?;
    fs::create_dir_all(dest_dir)?;

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut manifest_bytes: Option<Vec<u8>> = None;

    for entry in entries {
        match entry {
            WalkEntry::Dir(rel) => {
                fs::create_dir_all(dest_dir.join(&rel))?;
                hasher.update(b"D");
                hasher.update((rel.len() as u64).to_le_bytes());
                hasher.update(rel.as_bytes());
            }
            WalkEntry::File(rel, abs) => {
                let mut src = open_regular_nofollow(&abs)?;
                let dst_path = dest_dir.join(&rel);
                if let Some(parent) = dst_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut dst_opts = OpenOptions::new();
                dst_opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    dst_opts.mode(0o600);
                }
                let mut dst = dst_opts.open(&dst_path)?;

                hasher.update(b"F");
                hasher.update((rel.len() as u64).to_le_bytes());
                hasher.update(rel.as_bytes());

                let capture_manifest = rel == "manifest.json";
                let mut captured = if capture_manifest {
                    Some(Vec::new())
                } else {
                    None
                };
                let mut actual_len = 0u64;
                let mut file_hasher = Sha256::new();
                loop {
                    let n = src.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    actual_len = actual_len.saturating_add(n as u64);
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_EXTENSION_TOTAL_BYTES {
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
                    dst.write_all(&buf[..n])?;
                    file_hasher.update(&buf[..n]);
                }
                dst.sync_all()?;
                hasher.update(actual_len.to_le_bytes());
                hasher.update(file_hasher.finalize());
                if let Some(mb) = captured {
                    manifest_bytes = Some(mb);
                }
            }
        }
    }

    let raw_manifest = manifest_bytes.ok_or_else(|| {
        ManifestError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "manifest.json missing from extension directory",
        ))
    })?;
    let manifest: ExtensionManifest = serde_json::from_slice(&raw_manifest)?;
    validate_manifest(&manifest, policy)?;
    let digest = hex::encode(hasher.finalize());

    // Harden staged files and directories read-only (0400 files, 0500 subdirs) on Unix.
    #[cfg(unix)]
    set_tree_readonly(dest_dir)?;

    Ok((manifest, digest))
}

#[cfg(unix)]
fn set_tree_readonly(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        dirs.push(d.clone());
        for entry in fs::read_dir(&d)? {
            let entry = entry?;
            let p = entry.path();
            let md = fs::symlink_metadata(&p)?;
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o400))?;
            }
        }
    }
    // Apply 0500 bottom-up so child permissions can be updated first.
    for d in dirs.into_iter().rev() {
        fs::set_permissions(&d, fs::Permissions::from_mode(0o500))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_minimal_mv3_and_catches_all_permission_vectors() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"Minimal","version":"1.0.0","permissions":["activeTab","declarativeNetRequest"]}"#,
        )
        .unwrap();
        let m = parse_and_validate_manifest(tmp.path(), &ManifestPolicy::default()).unwrap();
        assert_eq!(m.manifest_version, 3);
        assert!(m.all_normalized_host_patterns().unwrap().is_empty());

        // Broad pattern hidden in `optional_host_permissions` with non-wildcard path MUST be rejected (C1)!
        let tmp_opt = tempfile::tempdir().unwrap();
        fs::write(
            tmp_opt.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"SneakyOpt","version":"1.0","optional_host_permissions":["https://*/login"]}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(tmp_opt.path(), &ManifestPolicy::default()),
            Err(ManifestError::DisallowedPermission(_))
        ));

        // Broad pattern hidden in `content_scripts[].matches` MUST be rejected (C1)!
        let tmp_cs = tempfile::tempdir().unwrap();
        fs::write(
            tmp_cs.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"SneakyCS","version":"1.0","content_scripts":[{"matches":["*://*/*"]}]}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(tmp_cs.path(), &ManifestPolicy::default()),
            Err(ManifestError::DisallowedPermission(_))
        ));
    }

    #[test]
    fn permission_diff_flags_downloads_geolocation_desktop_capture_and_content_scripts() {
        let old = ExtensionManifest {
            manifest_version: 3,
            name: "Ext".into(),
            version: "1.0.0".into(),
            permissions: vec!["activeTab".into()],
            optional_permissions: vec![],
            host_permissions: vec![],
            optional_host_permissions: vec![],
            content_scripts: vec![],
            externally_connectable: None,
        };
        let safe_new = ExtensionManifest {
            version: "1.0.1".into(),
            permissions: vec!["activeTab".into(), "storage".into()],
            ..old.clone()
        };
        assert!(
            !PermissionDiff::between(&old, &safe_new)
                .unwrap()
                .requires_human_reapproval()
        );

        for sensitive in ["downloads", "desktopCapture", "geolocation", "futureApi"] {
            let esc = ExtensionManifest {
                version: "1.0.2".into(),
                permissions: vec!["activeTab".into(), sensitive.into()],
                ..old.clone()
            };
            assert!(
                PermissionDiff::between(&old, &esc)
                    .unwrap()
                    .requires_human_reapproval(),
                "expected quarantine for {sensitive}"
            );
        }

        let cs_esc = ExtensionManifest {
            version: "1.0.3".into(),
            content_scripts: vec![ContentScriptEntry {
                matches: vec!["https://mail.example.com/*".into()],
                exclude_matches: vec![],
            }],
            ..old
        };
        assert!(
            PermissionDiff::between(&safe_new, &cs_esc)
                .unwrap()
                .requires_human_reapproval()
        );
    }
}
