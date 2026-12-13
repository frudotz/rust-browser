//! Strict Manifest V3 parser, permission classifier, and symlink-safe SHA-256 directory digester.

use rb_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MAX_EXTENSION_FILES: usize = 4096;
pub const MAX_EXTENSION_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported manifest_version {0}; only Manifest V3 (3) is permitted")]
    UnsupportedManifestVersion(u32),
    #[error("missing or empty extension name/version")]
    MissingMetadata,
    #[error("disallowed permission `{0}` without explicit human approval")]
    DisallowedPermission(String),
    #[error("symlink detected inside extension directory at `{0}` (forbidden)")]
    SymlinkForbidden(String),
    #[error("extension directory exceeds safety limits ({0})")]
    QuotaExceeded(String),
}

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
}

/// Policy controlling which MV3 permissions are allowed without additional explicit approval.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ManifestPolicy {
    /// Reject `nativeMessaging` unless explicitly human-approved (ADR-0007).
    pub allow_native_messaging: bool,
    /// Reject `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*` unless explicitly human-approved.
    pub allow_broad_host_permissions: bool,
    /// Reject `debugger` API (arbitrary tab code execution).
    pub allow_debugger: bool,
}

pub fn is_broad_host_pattern(pattern: &str) -> bool {
    let p = pattern.trim();
    matches!(
        p,
        "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*." | "file:///*"
    ) || p.starts_with("file://")
}

pub fn is_sensitive_api_permission(perm: &str) -> bool {
    matches!(
        perm.trim(),
        "nativeMessaging"
            | "debugger"
            | "cookies"
            | "webRequest"
            | "webRequestBlocking"
            | "proxy"
            | "management"
            | "scripting"
            | "clipboardRead"
            | "tabs"
            | "history"
            | "bookmarks"
            | "privacy"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiff {
    pub added_permissions: BTreeSet<String>,
    pub added_optional_permissions: BTreeSet<String>,
    pub added_host_permissions: BTreeSet<String>,
}

impl PermissionDiff {
    pub fn between(old: &ExtensionManifest, new: &ExtensionManifest) -> Self {
        let old_p: BTreeSet<&str> = old.permissions.iter().map(String::as_str).collect();
        let old_opt: BTreeSet<&str> = old
            .optional_permissions
            .iter()
            .map(String::as_str)
            .collect();
        let old_h: BTreeSet<&str> = old.host_permissions.iter().map(String::as_str).collect();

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
        let added_host_permissions = new
            .host_permissions
            .iter()
            .filter(|h| !old_h.contains(h.as_str()))
            .cloned()
            .collect();

        Self {
            added_permissions,
            added_optional_permissions,
            added_host_permissions,
        }
    }

    /// Returns true if the update expands ANY host permission or sensitive API permission.
    pub fn requires_human_reapproval(&self) -> bool {
        !self.added_host_permissions.is_empty()
            || self
                .added_permissions
                .iter()
                .any(|p| is_sensitive_api_permission(p) || is_broad_host_pattern(p))
            || self
                .added_optional_permissions
                .iter()
                .any(|p| is_sensitive_api_permission(p) || is_broad_host_pattern(p))
    }
}

/// Parse and validate `manifest.json` inside `ext_dir` without modifying or broadening permissions.
pub fn parse_and_validate_manifest(
    ext_dir: &Path,
    policy: &ManifestPolicy,
) -> Result<ExtensionManifest, ManifestError> {
    let manifest_path = ext_dir.join("manifest.json");
    let meta = fs::symlink_metadata(&manifest_path)?;
    if meta.file_type().is_symlink() {
        return Err(ManifestError::SymlinkForbidden("manifest.json".into()));
    }
    let raw = fs::read(&manifest_path)?;
    let manifest: ExtensionManifest = serde_json::from_slice(&raw)?;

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
        if is_broad_host_pattern(p) && !policy.allow_broad_host_permissions {
            return Err(ManifestError::DisallowedPermission(p.clone()));
        }
    }
    for h in &manifest.host_permissions {
        if is_broad_host_pattern(h) && !policy.allow_broad_host_permissions {
            return Err(ManifestError::DisallowedPermission(h.clone()));
        }
    }

    Ok(manifest)
}

/// Compute a deterministic SHA-256 digest over all regular files inside `ext_dir`.
/// Strictly rejects symlinks and enforces file count and total byte quotas.
pub fn compute_extension_digest(ext_dir: &Path) -> Result<String, ManifestError> {
    let root_meta = fs::symlink_metadata(ext_dir)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(ManifestError::SymlinkForbidden(
            ext_dir.display().to_string(),
        ));
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut stack = vec![(PathBuf::new(), ext_dir.to_path_buf())];
    while let Some((rel_prefix, abs_dir)) = stack.pop() {
        for entry in fs::read_dir(&abs_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy().to_string();
            let rel = if rel_prefix.as_os_str().is_empty() {
                PathBuf::from(&name_str)
            } else {
                rel_prefix.join(&name_str)
            };
            let abs = entry.path();
            let md = fs::symlink_metadata(&abs)?;
            if md.file_type().is_symlink() {
                return Err(ManifestError::SymlinkForbidden(rel.display().to_string()));
            }
            if md.is_dir() {
                stack.push((rel, abs));
            } else if md.is_file() {
                if files.len() >= MAX_EXTENSION_FILES {
                    return Err(ManifestError::QuotaExceeded(format!(
                        "more than {MAX_EXTENSION_FILES} files"
                    )));
                }
                let canonical_rel = rel.to_string_lossy().replace('\\', "/");
                files.push((canonical_rel, abs));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_bytes = 0u64;
    let mut material = Vec::new();
    for (rel, abs) in files {
        let bytes = fs::read(&abs)?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_EXTENSION_TOTAL_BYTES {
            return Err(ManifestError::QuotaExceeded(format!(
                "exceeded {MAX_EXTENSION_TOTAL_BYTES} bytes"
            )));
        }
        material.extend_from_slice(&(rel.len() as u64).to_le_bytes());
        material.extend_from_slice(rel.as_bytes());
        material.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        material.extend_from_slice(&bytes);
    }

    Ok(sha256_hex(&material))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_minimal_mv3_and_rejects_mv2_and_broad_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"Minimal","version":"1.0.0","permissions":["activeTab","scripting"]}"#,
        )
        .unwrap();
        let m = parse_and_validate_manifest(tmp.path(), &ManifestPolicy::default()).unwrap();
        assert_eq!(m.manifest_version, 3);
        assert!(m.host_permissions.is_empty());

        // MV2 rejected
        let tmp_mv2 = tempfile::tempdir().unwrap();
        fs::write(
            tmp_mv2.path().join("manifest.json"),
            r#"{"manifest_version":2,"name":"Legacy","version":"1.0"}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(tmp_mv2.path(), &ManifestPolicy::default()),
            Err(ManifestError::UnsupportedManifestVersion(2))
        ));

        // nativeMessaging & <all_urls> rejected under default policy
        let tmp_broad = tempfile::tempdir().unwrap();
        fs::write(
            tmp_broad.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"Broad","version":"1.0","host_permissions":["<all_urls>"]}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_manifest(tmp_broad.path(), &ManifestPolicy::default()),
            Err(ManifestError::DisallowedPermission(_))
        ));
    }

    #[test]
    fn permission_diff_flags_new_host_or_sensitive_api_permissions() {
        let old = ExtensionManifest {
            manifest_version: 3,
            name: "Ext".into(),
            version: "1.0.0".into(),
            permissions: vec!["activeTab".into()],
            optional_permissions: vec![],
            host_permissions: vec![],
        };
        let safe_new = ExtensionManifest {
            version: "1.0.1".into(),
            permissions: vec!["activeTab".into(), "storage".into()],
            ..old.clone()
        };
        assert!(!PermissionDiff::between(&old, &safe_new).requires_human_reapproval());

        let escalated = ExtensionManifest {
            version: "1.0.2".into(),
            host_permissions: vec!["https://mail.example.com/*".into()],
            ..old.clone()
        };
        assert!(PermissionDiff::between(&old, &escalated).requires_human_reapproval());
    }
}
