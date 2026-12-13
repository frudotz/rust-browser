//! Per-profile HMAC-SHA256-authenticated extension registry with profile-owned immutable staging
//! and update permission-diff quarantine (C2, C3, M1–M6).

use crate::ExtensionRuntimeMode;
use crate::manifest::{
    ExtensionManifest, ManifestError, ManifestPolicy, PermissionDiff, compute_extension_digest,
    open_regular_nofollow, stage_and_verify_copy,
};
use rb_core::crypto::{CryptoError, SecretToken, ct_eq, hmac_sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

pub const LOCKFILE_VERSION: u32 = 1;
const MAX_LOCKFILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("extensions are strictly forbidden on {0:?} profiles (Human profiles only)")]
    ForbiddenProfileKind(ProfileKind),
    #[error("profile verification error: {0}")]
    Profile(#[from] ProfileError),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid extension id `{0}`")]
    InvalidExtensionId(String),
    #[error("extension `{0}` is already installed; use stage_update() for updates")]
    AlreadyInstalled(String),
    #[error("extension `{0}` not found in registry")]
    NotFound(String),
    #[error("unsupported registry lockfile version {0}")]
    UnsupportedLockfileVersion(u32),
    #[error("registry lockfile HMAC-SHA256 verification failed (possible tampering)")]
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
    profile_binding: String,
    entries: BTreeMap<String, InstalledExtension>,
    hmac_sha256_hex: String,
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

fn profile_binding_string(profile: &ProfileHandle) -> String {
    format!("{:?}:{}", profile.kind(), profile.data_dir().display())
}

/// Compute RFC 2104 HMAC-SHA256 over version + profile binding + canonical entries JSON (M2, M3).
fn compute_lockfile_hmac(
    key: &SecretToken,
    version: u32,
    profile_binding: &str,
    entries: &BTreeMap<String, InstalledExtension>,
) -> String {
    let entries_json = serde_json::to_vec(entries).expect("entries serializable");
    let mut payload = Vec::with_capacity(32 + profile_binding.len() + entries_json.len());
    payload.extend_from_slice(b"rb-ext-lockfile-hmac-v1:");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    payload.extend_from_slice(profile_binding.as_bytes());
    payload.extend_from_slice(&entries_json);
    hmac_sha256_hex(key.as_key_bytes(), &payload)
}

/// Atomically write bytes to `dest` via a CSPRNG-named `0600` temp file with `create_new` + `sync_all` + rename (M1).
fn write_file_atomic_0600(dest: &Path, bytes: &[u8]) -> Result<(), RegistryError> {
    let parent = dest.parent().ok_or_else(|| {
        RegistryError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing parent directory",
        ))
    })?;
    let nonce = SecretToken::generate()?;
    let tmp = parent.join(format!(".rb-ext-tmp-{}.tmp", &nonce.as_str()[..16]));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Human-profile-only, HMAC-SHA256-authenticated, profile-staged extension registry.
pub struct ExtensionRegistry {
    profile: ProfileHandle,
    lockfile_path: PathBuf,
    store_root: PathBuf,
    mac_key: SecretToken,
    entries: BTreeMap<String, InstalledExtension>,
}

impl ExtensionRegistry {
    /// Load or atomically create a persistent `0600` per-profile HMAC key (M4).
    /// On macOS production builds this key is migrated to the app-specific OS Keychain;
    /// the `0600` no-follow keyfile provides a deterministic cross-platform persistence boundary.
    pub fn load_or_create_profile_key(
        profile: &ProfileHandle,
    ) -> Result<SecretToken, RegistryError> {
        if profile.kind() != ProfileKind::Human {
            return Err(RegistryError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;
        let key_path = profile.data_dir().join("extensions.mac.key");
        if key_path.exists() {
            let f = open_regular_nofollow(&key_path)?;
            let mut raw = String::new();
            f.take(128).read_to_string(&mut raw)?;
            let tok = SecretToken::from_hex_str(&raw);
            raw.zeroize();
            return Ok(tok?);
        }
        let fresh = SecretToken::generate()?;
        write_file_atomic_0600(&key_path, fresh.as_str().as_bytes())?;
        Ok(fresh)
    }

    /// Open or initialize an extension registry bound strictly to a `ProfileKind::Human` profile.
    pub fn open(profile: ProfileHandle, mac_key: SecretToken) -> Result<Self, RegistryError> {
        if profile.kind() != ProfileKind::Human {
            return Err(RegistryError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;

        let lockfile_path = profile.data_dir().join("extensions.lock.json");
        let store_root = profile.data_dir().join("extensions_store");
        fs::create_dir_all(&store_root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store_root, fs::Permissions::from_mode(0o700))?;
        }

        let binding = profile_binding_string(&profile);
        let entries = if lockfile_path.exists() {
            let f = open_regular_nofollow(&lockfile_path)?;
            let mut raw = Vec::new();
            f.take(MAX_LOCKFILE_BYTES + 1).read_to_end(&mut raw)?;
            if (raw.len() as u64) > MAX_LOCKFILE_BYTES {
                return Err(RegistryError::IntegrityCheckFailed);
            }
            let signed: SignedLockfile = serde_json::from_slice(&raw)?;
            if signed.version != LOCKFILE_VERSION {
                return Err(RegistryError::UnsupportedLockfileVersion(signed.version));
            }
            if signed.profile_binding != binding {
                return Err(RegistryError::IntegrityCheckFailed);
            }
            let expected =
                compute_lockfile_hmac(&mac_key, signed.version, &binding, &signed.entries);
            if !ct_eq(expected.as_bytes(), signed.hmac_sha256_hex.as_bytes()) {
                return Err(RegistryError::IntegrityCheckFailed);
            }
            signed.entries
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            profile,
            lockfile_path,
            store_root,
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

    fn persist_entries(
        &self,
        entries: &BTreeMap<String, InstalledExtension>,
    ) -> Result<(), RegistryError> {
        self.profile.verify_directory_identity()?;
        let binding = profile_binding_string(&self.profile);
        let hmac_sha256_hex =
            compute_lockfile_hmac(&self.mac_key, LOCKFILE_VERSION, &binding, entries);
        let signed = SignedLockfile {
            version: LOCKFILE_VERSION,
            profile_binding: binding,
            entries: entries.clone(),
            hmac_sha256_hex,
        };
        let bytes = serde_json::to_vec_pretty(&signed)?;
        write_file_atomic_0600(&self.lockfile_path, &bytes)
    }

    fn stage_into_profile_store(
        &self,
        id: &str,
        src_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<(PathBuf, ExtensionManifest, String), RegistryError> {
        let nonce = SecretToken::generate()?;
        let staging_dir = self
            .store_root
            .join(format!(".staging-{id}-{}", &nonce.as_str()[..12]));
        let res = stage_and_verify_copy(src_dir, &staging_dir, policy);
        let (manifest, digest) = match res {
            Ok(v) => v,
            Err(e) => {
                let _ = remove_readonly_tree(&staging_dir);
                return Err(RegistryError::Manifest(e));
            }
        };
        let final_dir = self.store_root.join(format!("{id}-{}", &digest[..16]));
        if final_dir.exists() {
            let _ = remove_readonly_tree(&staging_dir);
        } else {
            fs::rename(&staging_dir, &final_dir)?;
        }
        Ok((final_dir, manifest, digest))
    }

    /// Install a NEW verified Manifest V3 extension into this Human profile (C2, C3, M6).
    /// Rejects duplicate IDs with `AlreadyInstalled` so updates CANNOT bypass quarantine!
    pub fn install(
        &mut self,
        id: &str,
        src_ext_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        if self.entries.contains_key(id) {
            return Err(RegistryError::AlreadyInstalled(id.to_string()));
        }
        let (stored_dir, manifest, digest) =
            self.stage_into_profile_store(id, src_ext_dir, policy)?;
        let rec = InstalledExtension {
            id: id.to_string(),
            runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
            dir: stored_dir,
            sha256_digest: digest,
            manifest,
            state: InstallState::Active,
        };
        // Commit-after-persist (M6): mutate only AFTER lockfile persists cleanly.
        let mut next = self.entries.clone();
        next.insert(id.to_string(), rec.clone());
        self.persist_entries(&next)?;
        self.entries = next;
        Ok(rec)
    }

    /// Stage an update for an existing extension into profile-owned immutable storage.
    /// Any new host/content-script/externally-connectable pattern or sensitive/unclassified API
    /// permission forces `QuarantinedPendingHumanApproval` until explicit digest-bound approval!
    pub fn stage_update(
        &mut self,
        id: &str,
        new_src_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        let existing = self
            .entries
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();
        let (staged_dir, new_manifest, new_digest) =
            self.stage_into_profile_store(id, new_src_dir, policy)?;
        let diff = PermissionDiff::between(&existing.manifest, &new_manifest)?;

        let updated = if diff.requires_human_reapproval() {
            InstalledExtension {
                state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                    staged_digest: new_digest,
                    staged_manifest: new_manifest,
                    staged_dir,
                    diff,
                })),
                ..existing
            }
        } else {
            InstalledExtension {
                dir: staged_dir,
                sha256_digest: new_digest,
                manifest: new_manifest,
                state: InstallState::Active,
                ..existing
            }
        };

        let mut next = self.entries.clone();
        next.insert(id.to_string(), updated.clone());
        self.persist_entries(&next)?;
        self.entries = next;
        Ok(updated)
    }

    /// Explicitly approve a quarantined update matching `expected_staged_digest` (re-verifies digest).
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
        let mut next = self.entries.clone();
        next.insert(id.to_string(), activated.clone());
        self.persist_entries(&next)?;
        self.entries = next;
        Ok(activated)
    }

    /// Verify every Active extension lives inside the profile-owned immutable store AND matches
    /// its recorded SHA-256 digest before returning paths for `--load-extension`.
    pub fn verified_active_dirs(&self) -> Result<Vec<PathBuf>, RegistryError> {
        self.profile.verify_directory_identity()?;
        let mut out = Vec::new();
        for ext in self.entries.values() {
            if matches!(ext.state, InstallState::Active) {
                if !ext.dir.starts_with(&self.store_root) {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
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

fn remove_readonly_tree(root: &Path) -> std::io::Result<()> {
    if !root.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if let Ok(md) = fs::symlink_metadata(&p) {
                        if md.is_dir() {
                            stack.push(p);
                        } else {
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                        }
                    }
                }
            }
        }
    }
    fs::remove_dir_all(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;

    #[test]
    fn enforces_profile_isolation_staging_quarantine_hmac_and_reopen_with_same_key() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        // 1. Agent & Ephemeral profiles strictly forbidden
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot1").unwrap();
        assert!(matches!(
            ExtensionRegistry::load_or_create_profile_key(&agent),
            Err(RegistryError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
        let eph = mgr
            .open_or_create(ProfileKind::Ephemeral, "sess-1")
            .unwrap();
        assert!(matches!(
            ExtensionRegistry::open(eph, SecretToken::generate().unwrap()),
            Err(RegistryError::ForbiddenProfileKind(ProfileKind::Ephemeral))
        ));

        // 2. Human profile key persistence + install copies into immutable profile store (C2)
        let human = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human, key).unwrap();

        let ext_v1 = tmp.path().join("ext-v1");
        fs::create_dir_all(&ext_v1).unwrap();
        fs::write(
            ext_v1.join("manifest.json"),
            r#"{"manifest_version":3,"name":"TestExt","version":"1.0.0","permissions":["activeTab","declarativeNetRequest"]}"#,
        )
        .unwrap();
        fs::write(ext_v1.join("sw.js"), "console.log('v1');").unwrap();

        let installed = reg
            .install("test-ext", &ext_v1, &ManifestPolicy::default())
            .unwrap();
        assert_eq!(installed.state, InstallState::Active);
        assert_ne!(installed.dir, ext_v1, "must stage into profile-owned store");
        // Modifying original source dir does NOT affect the staged immutable copy!
        fs::write(ext_v1.join("sw.js"), "MUTATED_SOURCE").unwrap();
        assert_eq!(
            reg.verified_active_dirs().unwrap(),
            vec![installed.dir.clone()]
        );

        // 3. Duplicate install() is REJECTED so updates cannot bypass quarantine (C3)!
        assert!(matches!(
            reg.install("test-ext", &ext_v1, &ManifestPolicy::default()),
            Err(RegistryError::AlreadyInstalled(_))
        ));

        // 4. Update expanding host_permissions is QUARANTINED until explicit digest approval!
        let ext_v2 = tmp.path().join("ext-v2");
        fs::create_dir_all(&ext_v2).unwrap();
        fs::write(
            ext_v2.join("manifest.json"),
            r#"{"manifest_version":3,"name":"TestExt","version":"2.0.0","permissions":["activeTab","declarativeNetRequest"],"host_permissions":["https://bank.example/*"]}"#,
        )
        .unwrap();
        let staged = reg
            .stage_update("test-ext", &ext_v2, &ManifestPolicy::default())
            .unwrap();
        let staged_digest = match &staged.state {
            InstallState::QuarantinedPendingHumanApproval(q) => {
                assert!(
                    q.diff
                        .added_host_patterns
                        .contains("https://bank.example/*")
                );
                q.staged_digest.clone()
            }
            other => panic!("expected quarantine, got {other:?}"),
        };
        assert!(reg.verified_active_dirs().unwrap().is_empty());

        let approved = reg
            .approve_quarantined_update("test-ext", &staged_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);

        // 5. Reopening with the SAME persisted key succeeds (MINOR #1)!
        let human_reopen = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let same_key = ExtensionRegistry::load_or_create_profile_key(&human_reopen).unwrap();
        let reopened = ExtensionRegistry::open(human_reopen, same_key).unwrap();
        assert_eq!(
            reopened.verified_active_dirs().unwrap(),
            vec![approved.dir.clone()]
        );

        // 6. Wrong key against untouched lockfile fails HMAC verification!
        let human_wrong = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        assert!(matches!(
            ExtensionRegistry::open(human_wrong, SecretToken::generate().unwrap()),
            Err(RegistryError::IntegrityCheckFailed)
        ));

        // 7. Tampering with lockfile fails HMAC verification even with the SAME persisted key!
        let lock_path = reopened.profile().data_dir().join("extensions.lock.json");
        let tampered = fs::read_to_string(&lock_path)
            .unwrap()
            .replace("TestExt", "EvilExt");
        fs::write(&lock_path, tampered).unwrap();
        let human_tampered = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let same_key_2 = ExtensionRegistry::load_or_create_profile_key(&human_tampered).unwrap();
        assert!(matches!(
            ExtensionRegistry::open(human_tampered, same_key_2),
            Err(RegistryError::IntegrityCheckFailed)
        ));
    }
}
