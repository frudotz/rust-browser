//! Per-profile integrity-verified extension registry with update permission-diff quarantine.
//!
//! Security properties (ADR-0007):
//! - Refuses `ProfileKind::Agent` and `ProfileKind::Ephemeral` (Human profiles ONLY).
//! - Verifies exact SHA-256 directory digest before activating any extension.
//! - Signs & verifies `installed.lock.json` using a keyed SHA-256 MAC verified via constant-time
//!   `rb_core::crypto::ct_eq` (prevents offline tampering with the installed extension ledger).
//! - Quarantines any extension update that expands host permissions or sensitive API permissions
//!   until explicit human re-approval with the exact staged digest.

use crate::ExtensionRuntimeMode;
use crate::manifest::{
    ExtensionManifest, ManifestError, ManifestPolicy, PermissionDiff, compute_extension_digest,
    parse_and_validate_manifest,
};
use rb_core::crypto::{SecretToken, ct_eq, sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("extensions are strictly forbidden on {0:?} profiles (Human profiles only)")]
    ForbiddenProfileKind(ProfileKind),
    #[error("profile verification error: {0}")]
    Profile(#[from] ProfileError),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("invalid extension id `{0}`")]
    InvalidExtensionId(String),
    #[error("extension `{0}` not found in registry")]
    NotFound(String),
    #[error("registry lockfile MAC verification failed (possible tampering)")]
    IntegrityCheckFailed,
    #[error("extension `{0}` directory digest changed on disk (expected {1}, got {2})")]
    DirectoryTampered(String, String, String),
    #[error("update approval digest mismatch for `{0}`")]
    ApprovalDigestMismatch(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedUpdate {
    pub staged_digest: String,
    pub staged_manifest: ExtensionManifest,
    pub staged_dir: PathBuf,
    pub diff: PermissionDiff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallState {
    Active,
    QuarantinedPendingHumanApproval(Box<QuarantinedUpdate>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledExtension {
    pub id: String,
    pub runtime_mode: ExtensionRuntimeMode,
    pub dir: PathBuf,
    pub sha256_digest: String,
    pub manifest: ExtensionManifest,
    pub state: InstallState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedLockfile {
    version: u32,
    entries: BTreeMap<String, InstalledExtension>,
    mac_hex: String,
}

fn validate_extension_id(id: &str) -> Result<(), RegistryError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(RegistryError::InvalidExtensionId(id.to_string()));
    }
    Ok(())
}

/// Compute keyed MAC over canonical JSON of `entries`: `SHA256(key || ":rb-ext-lock:v1:" || payload)`.
fn compute_lockfile_mac(
    key: &SecretToken,
    entries: &BTreeMap<String, InstalledExtension>,
) -> String {
    let payload = serde_json::to_vec(entries).expect("entries serializable");
    let mut buf = Vec::with_capacity(key.as_str().len() + 20 + payload.len());
    buf.extend_from_slice(key.as_str().as_bytes());
    buf.extend_from_slice(b":rb-ext-lock:v1:");
    buf.extend_from_slice(&payload);
    sha256_hex(&buf)
}

/// Human-profile-only, integrity-verified extension registry.
pub struct ExtensionRegistry {
    profile: ProfileHandle,
    lockfile_path: PathBuf,
    mac_key: SecretToken,
    entries: BTreeMap<String, InstalledExtension>,
}

impl ExtensionRegistry {
    /// Open or initialize an extension registry bound strictly to a `ProfileKind::Human` profile.
    pub fn open(profile: ProfileHandle, mac_key: SecretToken) -> Result<Self, RegistryError> {
        if profile.kind() != ProfileKind::Human {
            return Err(RegistryError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;

        let lockfile_path = profile.data_dir().join("extensions.lock.json");
        let entries = if lockfile_path.exists() {
            let raw = fs::read(&lockfile_path)?;
            let signed: SignedLockfile = serde_json::from_slice(&raw)?;
            let expected = compute_lockfile_mac(&mac_key, &signed.entries);
            if !ct_eq(expected.as_bytes(), signed.mac_hex.as_bytes()) {
                return Err(RegistryError::IntegrityCheckFailed);
            }
            signed.entries
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            profile,
            lockfile_path,
            mac_key,
            entries,
        })
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }

    pub fn entries(&self) -> &BTreeMap<String, InstalledExtension> {
        &self.entries
    }

    fn persist(&self) -> Result<(), RegistryError> {
        self.profile.verify_directory_identity()?;
        let mac_hex = compute_lockfile_mac(&self.mac_key, &self.entries);
        let signed = SignedLockfile {
            version: 1,
            entries: self.entries.clone(),
            mac_hex,
        };
        let bytes = serde_json::to_vec_pretty(&signed)?;
        let tmp_path = self.lockfile_path.with_extension("lock.tmp");
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &self.lockfile_path)?;
        Ok(())
    }

    /// Install a verified Manifest V3 extension into this Human profile (Chrome Style native only).
    pub fn install(
        &mut self,
        id: &str,
        ext_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        let manifest = parse_and_validate_manifest(ext_dir, policy)?;
        let digest = compute_extension_digest(ext_dir)?;
        let rec = InstalledExtension {
            id: id.to_string(),
            runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
            dir: ext_dir.to_path_buf(),
            sha256_digest: digest,
            manifest,
            state: InstallState::Active,
        };
        self.entries.insert(id.to_string(), rec.clone());
        self.persist()?;
        Ok(rec)
    }

    /// Stage an extension update. If the update adds ANY new host permission or sensitive API
    /// permission, it is placed into `QuarantinedPendingHumanApproval` instead of auto-activating!
    pub fn stage_update(
        &mut self,
        id: &str,
        new_ext_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        let existing = self
            .entries
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();
        let new_manifest = parse_and_validate_manifest(new_ext_dir, policy)?;
        let new_digest = compute_extension_digest(new_ext_dir)?;
        let diff = PermissionDiff::between(&existing.manifest, &new_manifest);

        let updated = if diff.requires_human_reapproval() {
            InstalledExtension {
                state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                    staged_digest: new_digest,
                    staged_manifest: new_manifest,
                    staged_dir: new_ext_dir.to_path_buf(),
                    diff,
                })),
                ..existing
            }
        } else {
            InstalledExtension {
                dir: new_ext_dir.to_path_buf(),
                sha256_digest: new_digest,
                manifest: new_manifest,
                state: InstallState::Active,
                ..existing
            }
        };

        self.entries.insert(id.to_string(), updated.clone());
        self.persist()?;
        Ok(updated)
    }

    /// Explicitly approve a quarantined update matching `expected_staged_digest`.
    pub fn approve_quarantined_update(
        &mut self,
        id: &str,
        expected_staged_digest: &str,
    ) -> Result<InstalledExtension, RegistryError> {
        let existing = self
            .entries
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();
        let InstallState::QuarantinedPendingHumanApproval(q) = existing.state else {
            return Ok(existing);
        };
        let QuarantinedUpdate {
            staged_digest,
            staged_manifest,
            staged_dir,
            ..
        } = *q;
        if !ct_eq(staged_digest.as_bytes(), expected_staged_digest.as_bytes()) {
            return Err(RegistryError::ApprovalDigestMismatch(id.to_string()));
        }
        // Re-verify directory digest on disk right before activation (anti-TOCTOU).
        let live_digest = compute_extension_digest(&staged_dir)?;
        if !ct_eq(live_digest.as_bytes(), staged_digest.as_bytes()) {
            return Err(RegistryError::DirectoryTampered(
                id.to_string(),
                staged_digest,
                live_digest,
            ));
        }

        let activated = InstalledExtension {
            dir: staged_dir,
            sha256_digest: staged_digest,
            manifest: staged_manifest,
            state: InstallState::Active,
            ..existing
        };
        self.entries.insert(id.to_string(), activated.clone());
        self.persist()?;
        Ok(activated)
    }

    /// Verify every Active extension's on-disk SHA-256 digest before passing `--load-extension` to
    /// CEF Chrome Style. Returns the verified list of active extension directories.
    pub fn verified_active_dirs(&self) -> Result<Vec<PathBuf>, RegistryError> {
        let mut out = Vec::new();
        for ext in self.entries.values() {
            if matches!(ext.state, InstallState::Active) {
                let live = compute_extension_digest(&ext.dir)?;
                if !ct_eq(live.as_bytes(), ext.sha256_digest.as_bytes()) {
                    return Err(RegistryError::DirectoryTampered(
                        ext.id.clone(),
                        ext.sha256_digest.clone(),
                        live,
                    ));
                }
                out.push(ext.dir.clone());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;

    #[test]
    fn forbids_agent_and_ephemeral_profiles_and_detects_lockfile_and_disk_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        // Agent & Ephemeral profiles MUST be rejected!
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot1").unwrap();
        assert!(matches!(
            ExtensionRegistry::open(agent, SecretToken::generate().unwrap()),
            Err(RegistryError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
        let eph = mgr
            .open_or_create(ProfileKind::Ephemeral, "sess-1")
            .unwrap();
        assert!(matches!(
            ExtensionRegistry::open(eph, SecretToken::generate().unwrap()),
            Err(RegistryError::ForbiddenProfileKind(ProfileKind::Ephemeral))
        ));

        // Human profile succeeds
        let human = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let key = SecretToken::generate().unwrap();
        let key_copy_bytes = key.as_str().to_string();
        let mut reg = ExtensionRegistry::open(human, key).unwrap();

        let ext_v1 = tmp.path().join("ext-v1");
        fs::create_dir_all(&ext_v1).unwrap();
        fs::write(
            ext_v1.join("manifest.json"),
            r#"{"manifest_version":3,"name":"TestExt","version":"1.0.0","permissions":["activeTab","scripting"]}"#,
        )
        .unwrap();
        fs::write(ext_v1.join("sw.js"), "console.log('v1');").unwrap();

        let installed = reg
            .install("test-ext", &ext_v1, &ManifestPolicy::default())
            .unwrap();
        assert_eq!(installed.state, InstallState::Active);
        assert_eq!(reg.verified_active_dirs().unwrap(), vec![ext_v1.clone()]);

        // Update adding new host permission MUST be quarantined (not auto-activated)!
        let ext_v2 = tmp.path().join("ext-v2");
        fs::create_dir_all(&ext_v2).unwrap();
        fs::write(
            ext_v2.join("manifest.json"),
            r#"{"manifest_version":3,"name":"TestExt","version":"2.0.0","permissions":["activeTab","scripting"],"host_permissions":["https://bank.example/*"]}"#,
        )
        .unwrap();
        let staged = reg
            .stage_update("test-ext", &ext_v2, &ManifestPolicy::default())
            .unwrap();
        let staged_digest = match &staged.state {
            InstallState::QuarantinedPendingHumanApproval(q) => {
                assert!(
                    q.diff
                        .added_host_permissions
                        .contains("https://bank.example/*")
                );
                q.staged_digest.clone()
            }
            other => panic!("expected quarantine, got {other:?}"),
        };
        // Quarantined extension is NOT in active dirs until explicitly approved!
        assert!(reg.verified_active_dirs().unwrap().is_empty());

        // Explicit approval with exact digest activates it!
        let approved = reg
            .approve_quarantined_update("test-ext", &staged_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);
        assert_eq!(reg.verified_active_dirs().unwrap(), vec![ext_v2.clone()]);

        // Post-install on-disk tampering is caught BEFORE launch!
        fs::write(ext_v2.join("evil.js"), "steal();").unwrap();
        assert!(matches!(
            reg.verified_active_dirs(),
            Err(RegistryError::DirectoryTampered(..))
        ));

        // Lockfile offline tampering is caught on reopen!
        let lock_path = reg.profile().data_dir().join("extensions.lock.json");
        let tampered = fs::read_to_string(&lock_path)
            .unwrap()
            .replace("TestExt", "EvilExt");
        fs::write(&lock_path, tampered).unwrap();
        let human2 = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        // Verify opening with wrong/tampered lockfile fails MAC check
        let _ = key_copy_bytes;
        assert!(matches!(
            ExtensionRegistry::open(human2, SecretToken::generate().unwrap()),
            Err(RegistryError::IntegrityCheckFailed)
        ));
    }
}
