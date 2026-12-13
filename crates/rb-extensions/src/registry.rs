//! Per-profile HMAC-SHA256-authenticated extension registry with OS file-lock serialization,
//! verified non-symlink store identity, atomic key creation, and update quarantine (C2, C3, M1–M6).

use crate::ExtensionRuntimeMode;
use crate::manifest::{
    ExtensionManifest, ManifestError, ManifestPolicy, PermissionDiff, compute_extension_digest,
    open_regular_nofollow, stage_and_verify_copy,
};
use rb_core::crypto::{CryptoError, SecretToken, ct_eq, hmac_sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

pub const LOCKFILE_VERSION: u32 = 1;
pub const MAX_LOCKFILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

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
    #[error("registry lockfile exceeds {MAX_LOCKFILE_BYTES} bytes limit")]
    LockfileTooLarge,
    #[error("registry lockfile HMAC-SHA256 verification failed or store containment violated")]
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

/// Exclusive per-profile lock guard serializing concurrent registry instances & key creation (C3, M4).
struct ProfileLockGuard {
    _file: File,
}

impl ProfileLockGuard {
    fn acquire(profile: &ProfileHandle) -> Result<Self, RegistryError> {
        profile.verify_directory_identity()?;
        let lock_path = profile.data_dir().join(".extensions.registry.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&lock_path)?;
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(RegistryError::IntegrityCheckFailed);
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: valid open file descriptor; released automatically when `_file` closes.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(RegistryError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(Self { _file: file })
    }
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

fn ensure_non_symlink_store_root(store_root: &Path) -> Result<(u64, u64), RegistryError> {
    match fs::symlink_metadata(store_root) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(RegistryError::IntegrityCheckFailed);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(store_root)?;
        }
        Err(e) => return Err(RegistryError::Io(e)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        fs::set_permissions(store_root, fs::Permissions::from_mode(0o700))?;
        let md = fs::symlink_metadata(store_root)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(RegistryError::IntegrityCheckFailed);
        }
        Ok((md.dev(), md.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok((0, 0))
    }
}

fn verify_store_root_identity(
    store_root: &Path,
    expected: (u64, u64),
) -> Result<(), RegistryError> {
    let md = fs::symlink_metadata(store_root)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (md.dev(), md.ino()) != expected {
            return Err(RegistryError::IntegrityCheckFailed);
        }
    }
    #[cfg(not(unix))]
    let _ = expected;
    Ok(())
}

fn verify_direct_child_in_store(
    ext_dir: &Path,
    store_root: &Path,
    expected_store_id: (u64, u64),
) -> Result<(), RegistryError> {
    verify_store_root_identity(store_root, expected_store_id)?;
    let ext_md = fs::symlink_metadata(ext_dir)?;
    if ext_md.file_type().is_symlink() || !ext_md.is_dir() {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    let Some(parent) = ext_dir.parent() else {
        return Err(RegistryError::IntegrityCheckFailed);
    };
    verify_store_root_identity(parent, expected_store_id)?;
    let canonical_store = fs::canonicalize(store_root)?;
    let canonical_ext = fs::canonicalize(ext_dir)?;
    if canonical_ext.parent() != Some(canonical_store.as_path()) {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    Ok(())
}

/// Human-profile-only, HMAC-SHA256-authenticated, lock-serialized extension registry.
pub struct ExtensionRegistry {
    profile: ProfileHandle,
    lockfile_path: PathBuf,
    store_root: PathBuf,
    store_root_id: (u64, u64),
    mac_key: SecretToken,
    entries: BTreeMap<String, InstalledExtension>,
}

impl ExtensionRegistry {
    /// Atomically create (via `O_CREAT | O_EXCL` under profile lock) or read the `0600` per-profile
    /// HMAC key (M4). Concurrent callers never overwrite or diverge on the key!
    pub fn load_or_create_profile_key(
        profile: &ProfileHandle,
    ) -> Result<SecretToken, RegistryError> {
        if profile.kind() != ProfileKind::Human {
            return Err(RegistryError::ForbiddenProfileKind(profile.kind()));
        }
        let _lock = ProfileLockGuard::acquire(profile)?;
        let key_path = profile.data_dir().join("extensions.mac.key");

        let fresh = SecretToken::generate()?;
        let mut create_opts = OpenOptions::new();
        create_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match create_opts.open(&key_path) {
            Ok(mut f) => {
                f.write_all(fresh.as_str().as_bytes())?;
                f.sync_all()?;
                Ok(fresh)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let f = open_regular_nofollow(&key_path)?;
                let mut raw = String::new();
                f.take(128).read_to_string(&mut raw)?;
                let tok = SecretToken::from_hex_str(&raw);
                raw.zeroize();
                Ok(tok?)
            }
            Err(e) => Err(RegistryError::Io(e)),
        }
    }

    fn load_entries_locked(
        profile: &ProfileHandle,
        lockfile_path: &Path,
        mac_key: &SecretToken,
    ) -> Result<BTreeMap<String, InstalledExtension>, RegistryError> {
        let binding = profile_binding_string(profile);
        match fs::symlink_metadata(lockfile_path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(RegistryError::Io(e)),
        }
        let f = open_regular_nofollow(lockfile_path)?;
        let mut raw = Vec::new();
        f.take(MAX_LOCKFILE_BYTES + 1).read_to_end(&mut raw)?;
        if (raw.len() as u64) > MAX_LOCKFILE_BYTES {
            return Err(RegistryError::LockfileTooLarge);
        }
        let signed: SignedLockfile = serde_json::from_slice(&raw)?;
        if signed.version != LOCKFILE_VERSION {
            return Err(RegistryError::UnsupportedLockfileVersion(signed.version));
        }
        if signed.profile_binding != binding {
            return Err(RegistryError::IntegrityCheckFailed);
        }
        let expected = compute_lockfile_hmac(mac_key, signed.version, &binding, &signed.entries);
        if !ct_eq(expected.as_bytes(), signed.hmac_sha256_hex.as_bytes()) {
            return Err(RegistryError::IntegrityCheckFailed);
        }
        Ok(signed.entries)
    }

    /// Open or initialize an extension registry bound strictly to a `ProfileKind::Human` profile.
    pub fn open(profile: ProfileHandle, mac_key: SecretToken) -> Result<Self, RegistryError> {
        if profile.kind() != ProfileKind::Human {
            return Err(RegistryError::ForbiddenProfileKind(profile.kind()));
        }
        let _lock = ProfileLockGuard::acquire(&profile)?;

        let lockfile_path = profile.data_dir().join("extensions.lock.json");
        let store_root = profile.data_dir().join("extensions_store");
        let store_root_id = ensure_non_symlink_store_root(&store_root)?;
        let entries = Self::load_entries_locked(&profile, &lockfile_path, &mac_key)?;

        Ok(Self {
            profile,
            lockfile_path,
            store_root,
            store_root_id,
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

    fn persist_entries_locked(
        &self,
        entries: &BTreeMap<String, InstalledExtension>,
    ) -> Result<(), RegistryError> {
        self.profile.verify_directory_identity()?;
        verify_store_root_identity(&self.store_root, self.store_root_id)?;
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
        if (bytes.len() as u64) > MAX_LOCKFILE_BYTES {
            return Err(RegistryError::LockfileTooLarge);
        }
        write_file_atomic_0600(&self.lockfile_path, &bytes)
    }

    fn stage_into_profile_store_locked(
        &self,
        id: &str,
        src_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<(PathBuf, ExtensionManifest, String), RegistryError> {
        verify_store_root_identity(&self.store_root, self.store_root_id)?;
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
        match fs::symlink_metadata(&final_dir) {
            Ok(_) => {
                let _ = remove_readonly_tree(&staging_dir);
                verify_direct_child_in_store(&final_dir, &self.store_root, self.store_root_id)?;
                let existing_digest = compute_extension_digest(&final_dir)?;
                if !ct_eq(existing_digest.as_bytes(), digest.as_bytes()) {
                    return Err(RegistryError::DirectoryTampered(
                        id.to_string(),
                        digest,
                        existing_digest,
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::rename(&staging_dir, &final_dir)?;
            }
            Err(e) => {
                let _ = remove_readonly_tree(&staging_dir);
                return Err(RegistryError::Io(e));
            }
        }
        Ok((final_dir, manifest, digest))
    }

    /// Install a NEW verified MV3 extension (serialized under profile lock; reloads fresh persisted
    /// state before duplicate check so concurrent registries CANNOT overwrite each other — C3).
    pub fn install(
        &mut self,
        id: &str,
        src_ext_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        if latest.contains_key(id) {
            self.entries = latest;
            return Err(RegistryError::AlreadyInstalled(id.to_string()));
        }
        let (stored_dir, manifest, digest) =
            self.stage_into_profile_store_locked(id, src_ext_dir, policy)?;
        let rec = InstalledExtension {
            id: id.to_string(),
            runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
            dir: stored_dir,
            sha256_digest: digest,
            manifest,
            state: InstallState::Active,
        };
        latest.insert(id.to_string(), rec.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(rec)
    }

    /// Stage an update under the exclusive profile lock, comparing against the latest persisted manifest.
    pub fn stage_update(
        &mut self,
        id: &str,
        new_src_dir: &Path,
        policy: &ManifestPolicy,
    ) -> Result<InstalledExtension, RegistryError> {
        validate_extension_id(id)?;
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let existing = latest
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();
        let (staged_dir, new_manifest, new_digest) =
            self.stage_into_profile_store_locked(id, new_src_dir, policy)?;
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

        latest.insert(id.to_string(), updated.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(updated)
    }

    /// Explicitly approve a quarantined update matching `expected_staged_digest` under the profile lock.
    pub fn approve_quarantined_update(
        &mut self,
        id: &str,
        expected_staged_digest: &str,
    ) -> Result<InstalledExtension, RegistryError> {
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let existing = latest
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();
        let InstallState::QuarantinedPendingHumanApproval(q) = existing.state else {
            self.entries = latest;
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
        verify_direct_child_in_store(&staged_dir, &self.store_root, self.store_root_id)?;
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
        latest.insert(id.to_string(), activated.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(activated)
    }

    /// Reload and verify every Active extension under the profile lock (checking store identity,
    /// direct-child non-symlink containment, and streaming SHA-256 digest).
    pub fn verified_active_dirs(&self) -> Result<Vec<PathBuf>, RegistryError> {
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        verify_store_root_identity(&self.store_root, self.store_root_id)?;
        let latest = Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let mut out = Vec::new();
        for ext in latest.values() {
            if matches!(ext.state, InstallState::Active) {
                verify_direct_child_in_store(&ext.dir, &self.store_root, self.store_root_id)?;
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
    fn enforces_profile_isolation_staging_quarantine_hmac_and_concurrent_registry_serialization() {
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

        // 2. Open TWO independent registry instances on the SAME Human profile before any install!
        let h1 = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let k1 = ExtensionRegistry::load_or_create_profile_key(&h1).unwrap();
        let mut reg1 = ExtensionRegistry::open(h1, k1).unwrap();

        let h2 = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let k2 = ExtensionRegistry::load_or_create_profile_key(&h2).unwrap();
        let mut reg2 = ExtensionRegistry::open(h2, k2).unwrap();

        let ext_v1 = tmp.path().join("ext-v1");
        fs::create_dir_all(&ext_v1).unwrap();
        fs::write(
            ext_v1.join("manifest.json"),
            r#"{"manifest_version":3,"name":"TestExt","version":"1.0.0","permissions":["activeTab","declarativeNetRequest"]}"#,
        )
        .unwrap();
        fs::write(ext_v1.join("sw.js"), "console.log('v1');").unwrap();

        let installed = reg1
            .install("test-ext", &ext_v1, &ManifestPolicy::default())
            .unwrap();
        assert_eq!(installed.state, InstallState::Active);

        // 3. Second independently opened registry MUST see the persisted install and reject duplicate (C3)!
        assert!(matches!(
            reg2.install("test-ext", &ext_v1, &ManifestPolicy::default()),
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
        let staged = reg1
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
        assert!(reg2.verified_active_dirs().unwrap().is_empty());

        let approved = reg2
            .approve_quarantined_update("test-ext", &staged_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);
        assert_eq!(
            reg1.verified_active_dirs().unwrap(),
            vec![approved.dir.clone()]
        );

        // 5. Wrong key against untouched lockfile fails HMAC verification!
        let h_wrong = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        assert!(matches!(
            ExtensionRegistry::open(h_wrong, SecretToken::generate().unwrap()),
            Err(RegistryError::IntegrityCheckFailed)
        ));

        // 6. Tampering with lockfile fails HMAC verification even with the SAME persisted key!
        let lock_path = reg1.profile().data_dir().join("extensions.lock.json");
        let tampered = fs::read_to_string(&lock_path)
            .unwrap()
            .replace("TestExt", "EvilExt");
        fs::write(&lock_path, tampered).unwrap();
        let h_tampered = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let k_same = ExtensionRegistry::load_or_create_profile_key(&h_tampered).unwrap();
        assert!(matches!(
            ExtensionRegistry::open(h_tampered, k_same),
            Err(RegistryError::IntegrityCheckFailed)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_preexisting_symlink_store_root() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let h = mgr.open_or_create(ProfileKind::Human, "symtest").unwrap();
        let key = ExtensionRegistry::load_or_create_profile_key(&h).unwrap();
        let external = tmp.path().join("external_store");
        fs::create_dir_all(&external).unwrap();
        std::os::unix::fs::symlink(&external, h.data_dir().join("extensions_store")).unwrap();

        assert!(matches!(
            ExtensionRegistry::open(h, key),
            Err(RegistryError::IntegrityCheckFailed)
        ));
    }
}
