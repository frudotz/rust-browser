//! Per-profile HMAC-SHA256-authenticated extension registry with OS file-lock serialization,
//! verified non-symlink store identity, atomic key creation, and update quarantine (C2, C3, M1–M6).

use crate::ExtensionRuntimeMode;
#[cfg(unix)]
use crate::crx3::extract_verified_crx3_zip_into_fd;
#[cfg(not(unix))]
use crate::crx3::extract_verified_crx3_zip_with_key_binding;
use crate::crx3::{Crx3Error, Crx3VerifyPolicy, VerifiedCrx3, verify_crx3_file};
use crate::manifest::{
    ContentScriptEntry, ExtensionManifest, ExternallyConnectable, ManifestError, ManifestPolicy,
    PermissionDiff, open_regular_nofollow, parse_and_validate_manifest,
};
#[cfg(not(unix))]
use crate::manifest::{compute_extension_digest, stage_and_verify_copy_non_unix};
#[cfg(unix)]
use crate::manifest::{
    compute_extension_digest_fd, copy_runtime_from_fd_and_digest, fstat_fd, mkdirat_and_open_0700,
    open_dir_nofollow_fd, openat_dir_nofollow, remove_tree_at_fd, stage_and_verify_copy_from_fd,
    stage_and_verify_copy_into_fd, validate_single_component,
};
use rb_core::crypto::{CryptoError, SecretToken, ct_eq, hmac_sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

pub const LOCKFILE_VERSION_V1: u32 = 1;
pub const LOCKFILE_VERSION: u32 = 2;
pub const MAX_LOCKFILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("extensions are strictly forbidden on {0:?} profiles (Human profiles only)")]
    ForbiddenProfileKind(ProfileKind),
    #[error("profile verification error: {0}")]
    Profile(#[from] ProfileError),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("CRX3 verification/extraction error: {0}")]
    Crx3(#[from] Crx3Error),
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
    #[error("extension `{0}` has no pending quarantined update to approve")]
    NoPendingQuarantinedUpdate(String),
    #[error("extension `{0}` is not approved for its active digest")]
    MissingDigestBoundApproval(String),
    #[error(
        "extension `{0}` was installed from a signed CRX3 and cannot be updated via unsigned unpacked path"
    )]
    SignedUpdateRequired(String),
    #[error("verified runtime materialization unsupported on this platform: {0}")]
    UnsupportedPlatform(String),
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
    Blocked,
    QuarantinedPendingHumanApproval(Box<QuarantinedUpdate>),
}

/// Authenticated signing provenance persisted inside the HMAC-SHA256 lockfile (M2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallProvenance {
    UnpackedLocal,
    SignedCrx3 {
        developer_spki_sha256_hex: String,
        required_publisher_key_hashes_hex: Vec<String>,
    },
}

fn default_provenance() -> InstallProvenance {
    InstallProvenance::UnpackedLocal
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledExtension {
    pub id: String,
    pub runtime_mode: ExtensionRuntimeMode,
    #[serde(default = "default_provenance")]
    pub provenance: InstallProvenance,
    pub dir: PathBuf,
    pub sha256_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_digest: Option<String>,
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

// --- Legacy Lockfile v1 Schema (PR #3) for authenticated v1 -> v2 migration ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExtensionManifestV1 {
    manifest_version: u32,
    name: String,
    version: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    optional_permissions: Vec<String>,
    #[serde(default)]
    host_permissions: Vec<String>,
    #[serde(default)]
    optional_host_permissions: Vec<String>,
    #[serde(default)]
    content_scripts: Vec<ContentScriptEntry>,
    #[serde(default)]
    externally_connectable: Option<ExternallyConnectable>,
}

impl From<ExtensionManifestV1> for ExtensionManifest {
    fn from(v1: ExtensionManifestV1) -> Self {
        Self {
            manifest_version: v1.manifest_version,
            name: v1.name,
            version: v1.version,
            key: None,
            permissions: v1.permissions,
            optional_permissions: v1.optional_permissions,
            host_permissions: v1.host_permissions,
            optional_host_permissions: v1.optional_host_permissions,
            content_scripts: v1.content_scripts,
            externally_connectable: v1.externally_connectable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermissionDiffV1 {
    added_permissions: std::collections::BTreeSet<String>,
    added_optional_permissions: std::collections::BTreeSet<String>,
    added_host_permissions: std::collections::BTreeSet<String>,
    added_optional_host_permissions: std::collections::BTreeSet<String>,
    added_content_script_matches: std::collections::BTreeSet<String>,
    added_externally_connectable_matches: std::collections::BTreeSet<String>,
}

impl From<PermissionDiffV1> for PermissionDiff {
    fn from(v1: PermissionDiffV1) -> Self {
        Self {
            added_permissions: v1.added_permissions,
            added_optional_permissions: v1.added_optional_permissions,
            added_host_permissions: v1.added_host_permissions,
            added_optional_host_permissions: v1.added_optional_host_permissions,
            added_content_script_matches: v1.added_content_script_matches,
            removed_content_script_exclude_matches: std::collections::BTreeSet::new(),
            added_externally_connectable_matches: v1.added_externally_connectable_matches,
            added_externally_connectable_ids: std::collections::BTreeSet::new(),
            content_script_scope_changes: std::collections::BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantinedUpdateV1 {
    staged_digest: String,
    staged_manifest: ExtensionManifestV1,
    staged_dir: PathBuf,
    diff: PermissionDiffV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum InstallStateV1 {
    Active,
    QuarantinedPendingHumanApproval(Box<QuarantinedUpdateV1>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledExtensionV1 {
    id: String,
    runtime_mode: ExtensionRuntimeMode,
    dir: PathBuf,
    sha256_digest: String,
    manifest: ExtensionManifestV1,
    state: InstallStateV1,
}

impl From<InstalledExtensionV1> for InstalledExtension {
    fn from(v1: InstalledExtensionV1) -> Self {
        let state = match v1.state {
            InstallStateV1::Active => InstallState::Active,
            InstallStateV1::QuarantinedPendingHumanApproval(q) => {
                InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                    staged_digest: q.staged_digest,
                    staged_manifest: q.staged_manifest.into(),
                    staged_dir: q.staged_dir,
                    diff: q.diff.into(),
                }))
            }
        };
        Self {
            id: v1.id,
            runtime_mode: v1.runtime_mode,
            provenance: InstallProvenance::UnpackedLocal,
            dir: v1.dir,
            sha256_digest: v1.sha256_digest,
            approved_digest: None,
            manifest: v1.manifest.into(),
            state,
        }
    }
}

fn empty_baseline(manifest: &ExtensionManifest) -> ExtensionManifest {
    ExtensionManifest {
        manifest_version: 3,
        name: manifest.name.clone(),
        version: "uninstalled".into(),
        key: None,
        permissions: vec![],
        optional_permissions: vec![],
        host_permissions: vec![],
        optional_host_permissions: vec![],
        content_scripts: vec![],
        externally_connectable: Some(ExternallyConnectable::default()),
    }
}

fn quarantine_unapproved_active(
    entries: &mut BTreeMap<String, InstalledExtension>,
) -> Result<bool, RegistryError> {
    let mut migrated = false;
    for extension in entries.values_mut() {
        if matches!(extension.state, InstallState::Active)
            && extension.approved_digest.as_deref() != Some(extension.sha256_digest.as_str())
        {
            let manifest = parse_and_validate_manifest(
                &extension.dir,
                &ManifestPolicy {
                    allow_native_messaging: true,
                    allow_broad_host_permissions: true,
                    allow_debugger: true,
                    allow_privileged_network_or_scripts: true,
                },
            )?;
            extension.manifest = manifest.clone();
            extension.state =
                InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                    staged_digest: extension.sha256_digest.clone(),
                    staged_manifest: manifest,
                    staged_dir: extension.dir.clone(),
                    diff: PermissionDiff::default(),
                }));
            migrated = true;
        }
    }
    Ok(migrated)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedLockfileV1 {
    version: u32,
    profile_binding: String,
    entries: BTreeMap<String, InstalledExtensionV1>,
    hmac_sha256_hex: String,
}

#[derive(Debug, Deserialize)]
struct LockfileVersionProbe {
    version: u32,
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
        // Cross-platform exclusive OS file lock (Unix `flock(LOCK_EX)` & Windows `LockFileEx`,
        // stable in Rust >= 1.89); released automatically when `_file` is dropped.
        file.lock()?;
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

fn compute_lockfile_hmac_raw(
    key: &SecretToken,
    version: u32,
    profile_binding: &str,
    entries_json: &[u8],
) -> String {
    let mut payload = Vec::with_capacity(32 + profile_binding.len() + entries_json.len());
    payload.extend_from_slice(b"rb-ext-lockfile-hmac-v1:");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    payload.extend_from_slice(profile_binding.as_bytes());
    payload.extend_from_slice(entries_json);
    hmac_sha256_hex(key.as_key_bytes(), &payload)
}

fn compute_lockfile_hmac<T: Serialize>(
    key: &SecretToken,
    version: u32,
    profile_binding: &str,
    entries: &BTreeMap<String, T>,
) -> String {
    let entries_json = serde_json::to_vec(entries).expect("entries serializable");
    compute_lockfile_hmac_raw(key, version, profile_binding, &entries_json)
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
        let (dir_fd, st) =
            open_dir_nofollow_fd(store_root).map_err(|_| RegistryError::IntegrityCheckFailed)?;
        // SAFETY: `dir_fd` is a valid open directory descriptor opened with `O_DIRECTORY | O_NOFOLLOW`.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700) } != 0 {
            return Err(RegistryError::Io(std::io::Error::last_os_error()));
        }
        #[allow(clippy::unnecessary_cast)]
        Ok((st.st_dev as u64, st.st_ino as u64))
    }
    #[cfg(not(unix))]
    {
        Ok((0, 0))
    }
}

#[cfg(not(unix))]
fn verify_store_root_identity(
    store_root: &Path,
    _expected: (u64, u64),
) -> Result<(), RegistryError> {
    let md = fs::symlink_metadata(store_root)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    Ok(())
}

#[cfg(not(unix))]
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

fn extract_direct_child_name<'a>(
    ext_dir: &'a Path,
    store_root: &Path,
) -> Result<&'a str, RegistryError> {
    let Some(parent) = ext_dir.parent() else {
        return Err(RegistryError::IntegrityCheckFailed);
    };
    if parent != store_root {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    let Some(name) = ext_dir.file_name().and_then(|n| n.to_str()) else {
        return Err(RegistryError::IntegrityCheckFailed);
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || ext_dir != store_root.join(name)
    {
        return Err(RegistryError::IntegrityCheckFailed);
    }
    Ok(name)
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
        let probe: LockfileVersionProbe = serde_json::from_slice(&raw)?;
        match probe.version {
            LOCKFILE_VERSION => {
                let signed: SignedLockfile = serde_json::from_slice(&raw)?;
                if signed.profile_binding != binding {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
                let expected =
                    compute_lockfile_hmac(mac_key, signed.version, &binding, &signed.entries);
                if !ct_eq(expected.as_bytes(), signed.hmac_sha256_hex.as_bytes()) {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
                Ok(signed.entries)
            }
            LOCKFILE_VERSION_V1 => {
                // Authenticated v1 -> v2 migration: verify exact PR #3 v1 HMAC before upgrading!
                let signed_v1: SignedLockfileV1 = serde_json::from_slice(&raw)?;
                if signed_v1.profile_binding != binding {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
                let expected =
                    compute_lockfile_hmac(mac_key, signed_v1.version, &binding, &signed_v1.entries);
                if !ct_eq(expected.as_bytes(), signed_v1.hmac_sha256_hex.as_bytes()) {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
                Ok(signed_v1
                    .entries
                    .into_iter()
                    .map(|(k, v)| (k, InstalledExtension::from(v)))
                    .collect())
            }
            other => Err(RegistryError::UnsupportedLockfileVersion(other)),
        }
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
        let mut entries = Self::load_entries_locked(&profile, &lockfile_path, &mac_key)?;
        let migrated = quarantine_unapproved_active(&mut entries)?;
        let registry = Self {
            profile,
            lockfile_path,
            store_root,
            store_root_id,
            mac_key,
            entries,
        };
        if migrated {
            registry.persist_entries_locked(&registry.entries)?;
        }
        Ok(registry)
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }

    pub fn entries(&self) -> &BTreeMap<String, InstalledExtension> {
        &self.entries
    }

    #[cfg(unix)]
    fn open_verified_store_fd(&self) -> Result<OwnedFd, RegistryError> {
        self.profile.verify_directory_identity()?;
        let (store_fd, st) = open_dir_nofollow_fd(&self.store_root)
            .map_err(|_| RegistryError::IntegrityCheckFailed)?;
        #[allow(clippy::unnecessary_cast)]
        let actual = (st.st_dev as u64, st.st_ino as u64);
        if actual != self.store_root_id {
            return Err(RegistryError::IntegrityCheckFailed);
        }
        Ok(store_fd)
    }

    fn verify_and_digest_child_locked(&self, ext_dir: &Path) -> Result<String, RegistryError> {
        let child_name = extract_direct_child_name(ext_dir, &self.store_root)?;
        #[cfg(unix)]
        {
            let store_fd = self.open_verified_store_fd()?;
            let (child_fd, _) = openat_dir_nofollow(&store_fd, child_name)
                .map_err(|_| RegistryError::IntegrityCheckFailed)?;
            Ok(compute_extension_digest_fd(&child_fd)?)
        }
        #[cfg(not(unix))]
        {
            let _ = child_name;
            verify_direct_child_in_store(ext_dir, &self.store_root, self.store_root_id)?;
            Ok(compute_extension_digest(ext_dir)?)
        }
    }

    fn persist_entries_locked(
        &self,
        entries: &BTreeMap<String, InstalledExtension>,
    ) -> Result<(), RegistryError> {
        #[cfg(unix)]
        let _store_fd = self.open_verified_store_fd()?;
        #[cfg(not(unix))]
        {
            self.profile.verify_directory_identity()?;
            verify_store_root_identity(&self.store_root, self.store_root_id)?;
        }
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
        let nonce = SecretToken::generate()?;
        let staging_name = format!(".staging-{id}-{}", &nonce.as_str()[..12]);

        #[cfg(unix)]
        {
            let store_fd = self.open_verified_store_fd()?;
            let staging_fd = mkdirat_and_open_0700(&store_fd, &staging_name)?;
            let (manifest, digest) =
                match stage_and_verify_copy_into_fd(src_dir, &staging_fd, policy) {
                    Ok(v) => v,
                    Err(e) => {
                        drop(staging_fd);
                        let _ = remove_tree_at_fd(&store_fd, &staging_name);
                        return Err(RegistryError::Manifest(e));
                    }
                };
            let staged_st = match fstat_fd(&staging_fd) {
                Ok(st) => st,
                Err(e) => {
                    drop(staging_fd);
                    let _ = remove_tree_at_fd(&store_fd, &staging_name);
                    return Err(RegistryError::Manifest(e));
                }
            };
            #[allow(clippy::unnecessary_cast)]
            let staged_id = (staged_st.st_dev as u64, staged_st.st_ino as u64);
            drop(staging_fd);
            let final_name = format!("{id}-{}", &digest[..16]);
            let final_dir = self.store_root.join(&final_name);

            match openat_dir_nofollow(&store_fd, &final_name) {
                Ok((existing_fd, _)) => {
                    let _ = remove_tree_at_fd(&store_fd, &staging_name);
                    let existing_digest = compute_extension_digest_fd(&existing_fd)?;
                    if !ct_eq(existing_digest.as_bytes(), digest.as_bytes()) {
                        return Err(RegistryError::DirectoryTampered(
                            id.to_string(),
                            digest,
                            existing_digest,
                        ));
                    }
                }
                Err(ManifestError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    let c_staging = validate_single_component(&staging_name)?;
                    let c_final = validate_single_component(&final_name)?;
                    // SAFETY: `store_fd` is verified; both names are single NUL-terminated components.
                    if unsafe {
                        libc::renameat(
                            store_fd.as_raw_fd(),
                            c_staging.as_ptr(),
                            store_fd.as_raw_fd(),
                            c_final.as_ptr(),
                        )
                    } != 0
                    {
                        let err = std::io::Error::last_os_error();
                        let _ = remove_tree_at_fd(&store_fd, &staging_name);
                        return Err(RegistryError::Io(err));
                    }
                    // Verify published child identity matches `staged_id` and expected digest before persistence!
                    let (published_fd, pub_st) = openat_dir_nofollow(&store_fd, &final_name)
                        .map_err(|_| RegistryError::IntegrityCheckFailed)?;
                    #[allow(clippy::unnecessary_cast)]
                    let pub_id = (pub_st.st_dev as u64, pub_st.st_ino as u64);
                    if pub_id != staged_id {
                        return Err(RegistryError::IntegrityCheckFailed);
                    }
                    let pub_digest = compute_extension_digest_fd(&published_fd)?;
                    if !ct_eq(pub_digest.as_bytes(), digest.as_bytes()) {
                        return Err(RegistryError::DirectoryTampered(
                            id.to_string(),
                            digest,
                            pub_digest,
                        ));
                    }
                }
                Err(_) => {
                    let _ = remove_tree_at_fd(&store_fd, &staging_name);
                    return Err(RegistryError::IntegrityCheckFailed);
                }
            }
            Ok((final_dir, manifest, digest))
        }

        #[cfg(not(unix))]
        {
            verify_store_root_identity(&self.store_root, self.store_root_id)?;
            let staging_dir = self.store_root.join(&staging_name);
            let res = stage_and_verify_copy_non_unix(src_dir, &staging_dir, policy);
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
    }

    #[cfg(unix)]
    fn publish_staged_dir_locked(
        &self,
        store_fd: &OwnedFd,
        id: &str,
        staging_name: &str,
        staging_fd: OwnedFd,
        manifest: ExtensionManifest,
        digest: String,
    ) -> Result<(PathBuf, ExtensionManifest, String), RegistryError> {
        let staged_st = match fstat_fd(&staging_fd) {
            Ok(st) => st,
            Err(e) => {
                drop(staging_fd);
                let _ = remove_tree_at_fd(store_fd, staging_name);
                return Err(RegistryError::Manifest(e));
            }
        };
        #[allow(clippy::unnecessary_cast)]
        let staged_id = (staged_st.st_dev as u64, staged_st.st_ino as u64);
        drop(staging_fd);
        let final_name = format!("{id}-{}", &digest[..16]);
        let final_dir = self.store_root.join(&final_name);

        match openat_dir_nofollow(store_fd, &final_name) {
            Ok((existing_fd, _)) => {
                let _ = remove_tree_at_fd(store_fd, staging_name);
                let existing_digest = compute_extension_digest_fd(&existing_fd)?;
                if !ct_eq(existing_digest.as_bytes(), digest.as_bytes()) {
                    return Err(RegistryError::DirectoryTampered(
                        id.to_string(),
                        digest,
                        existing_digest,
                    ));
                }
            }
            Err(ManifestError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                let c_staging = validate_single_component(staging_name)?;
                let c_final = validate_single_component(&final_name)?;
                // SAFETY: `store_fd` is verified; both names are single NUL-terminated components.
                if unsafe {
                    libc::renameat(
                        store_fd.as_raw_fd(),
                        c_staging.as_ptr(),
                        store_fd.as_raw_fd(),
                        c_final.as_ptr(),
                    )
                } != 0
                {
                    let err = std::io::Error::last_os_error();
                    let _ = remove_tree_at_fd(store_fd, staging_name);
                    return Err(RegistryError::Io(err));
                }
                let (published_fd, pub_st) = openat_dir_nofollow(store_fd, &final_name)
                    .map_err(|_| RegistryError::IntegrityCheckFailed)?;
                #[allow(clippy::unnecessary_cast)]
                let pub_id = (pub_st.st_dev as u64, pub_st.st_ino as u64);
                if pub_id != staged_id {
                    return Err(RegistryError::IntegrityCheckFailed);
                }
                let pub_digest = compute_extension_digest_fd(&published_fd)?;
                if !ct_eq(pub_digest.as_bytes(), digest.as_bytes()) {
                    return Err(RegistryError::DirectoryTampered(
                        id.to_string(),
                        digest,
                        pub_digest,
                    ));
                }
            }
            Err(_) => {
                let _ = remove_tree_at_fd(store_fd, staging_name);
                return Err(RegistryError::IntegrityCheckFailed);
            }
        }
        Ok((final_dir, manifest, digest))
    }

    fn stage_crx3_zip_into_store_locked(
        &self,
        id: &str,
        zip_bytes: &[u8],
        dev_spki_b64: &str,
        policy: &ManifestPolicy,
    ) -> Result<(PathBuf, ExtensionManifest, String), RegistryError> {
        let nonce = SecretToken::generate()?;
        #[cfg(unix)]
        {
            let store_fd = self.open_verified_store_fd()?;
            let extract_name = format!(".crx3-extract-{id}-{}", &nonce.as_str()[..12]);
            let staging_name = format!(".staging-{id}-{}", &nonce.as_str()[12..24]);
            let extract_fd = mkdirat_and_open_0700(&store_fd, &extract_name)?;
            if let Err(e) =
                extract_verified_crx3_zip_into_fd(zip_bytes, &extract_fd, Some(dev_spki_b64))
            {
                drop(extract_fd);
                let _ = remove_tree_at_fd(&store_fd, &extract_name);
                return Err(RegistryError::Crx3(e));
            }
            let staging_fd = match mkdirat_and_open_0700(&store_fd, &staging_name) {
                Ok(fd) => fd,
                Err(e) => {
                    drop(extract_fd);
                    let _ = remove_tree_at_fd(&store_fd, &extract_name);
                    return Err(RegistryError::Manifest(e));
                }
            };
            // Stage directly from pinned `extract_fd` into pinned `staging_fd` — zero pathname reopen (M3)!
            let res = stage_and_verify_copy_from_fd(&extract_fd, &staging_fd, policy);
            drop(extract_fd);
            let _ = remove_tree_at_fd(&store_fd, &extract_name);
            let (manifest, digest) = match res {
                Ok(v) => v,
                Err(e) => {
                    drop(staging_fd);
                    let _ = remove_tree_at_fd(&store_fd, &staging_name);
                    return Err(RegistryError::Manifest(e));
                }
            };
            self.publish_staged_dir_locked(
                &store_fd,
                id,
                &staging_name,
                staging_fd,
                manifest,
                digest,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = nonce;
            let tmp_extract = tempfile::Builder::new()
                .prefix(".rb-crx3-extract-")
                .tempdir_in(self.profile.data_dir())?;
            extract_verified_crx3_zip_with_key_binding(
                zip_bytes,
                tmp_extract.path(),
                Some(dev_spki_b64),
            )?;
            self.stage_into_profile_store_locked(id, tmp_extract.path(), policy)
        }
    }

    /// Interactive installs and updates always require a digest-bound decision, including
    /// updates without permission changes. Never publish a transient Active record.
    pub fn stage_for_review(&mut self, id: &str, src: &Path) -> Result<(), RegistryError> {
        validate_extension_id(id)?;
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        if latest
            .get(id)
            .is_some_and(|e| matches!(e.provenance, InstallProvenance::SignedCrx3 { .. }))
        {
            return Err(RegistryError::SignedUpdateRequired(id.into()));
        }
        let (dir, manifest, digest) =
            self.stage_into_profile_store_locked(id, src, &ManifestPolicy::default())?;
        let baseline = ExtensionManifest {
            manifest_version: 3,
            name: manifest.name.clone(),
            version: "uninstalled".into(),
            key: None,
            permissions: vec![],
            optional_permissions: vec![],
            host_permissions: vec![],
            optional_host_permissions: vec![],
            content_scripts: vec![],
            externally_connectable: Some(ExternallyConnectable::default()),
        };
        let entry = latest
            .entry(id.into())
            .or_insert_with(|| InstalledExtension {
                id: id.into(),
                runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
                provenance: InstallProvenance::UnpackedLocal,
                dir: dir.clone(),
                sha256_digest: digest.clone(),
                approved_digest: None,
                manifest: baseline.clone(),
                state: InstallState::Blocked,
            });
        let prior = if matches!(entry.state, InstallState::Blocked) {
            &baseline
        } else {
            &entry.manifest
        };
        let diff = PermissionDiff::between(prior, &manifest)?;
        entry.state = InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
            staged_dir: dir,
            staged_manifest: manifest,
            staged_digest: digest,
            diff,
        }));
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(())
    }

    /// A stale panel cannot revoke a different version or reject a replacement candidate.
    pub fn block_extension(
        &mut self,
        id: &str,
        expected: &InstallState,
        digest: &str,
    ) -> Result<(), RegistryError> {
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let entry = latest
            .get_mut(id)
            .ok_or_else(|| RegistryError::NotFound(id.into()))?;
        if &entry.state != expected || entry.sha256_digest != digest {
            return Err(RegistryError::ApprovalDigestMismatch(id.into()));
        }
        if let InstallState::QuarantinedPendingHumanApproval(q) = &entry.state {
            entry.dir = q.staged_dir.clone();
            entry.manifest = q.staged_manifest.clone();
            entry.sha256_digest = q.staged_digest.clone();
        }
        entry.state = InstallState::Blocked;
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(())
    }

    /// Install a NEW verified MV3 extension from an unpacked local directory (serialized under
    /// profile lock; reloads fresh persisted state before duplicate check — C3).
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
        let baseline = empty_baseline(&manifest);
        let diff = PermissionDiff::between(&baseline, &manifest)?;
        let rec = InstalledExtension {
            id: id.to_string(),
            runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
            provenance: InstallProvenance::UnpackedLocal,
            dir: stored_dir.clone(),
            sha256_digest: digest.clone(),
            approved_digest: None,
            manifest: baseline,
            state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                staged_dir: stored_dir,
                staged_manifest: manifest,
                staged_digest: digest,
                diff,
            })),
        };
        latest.insert(id.to_string(), rec.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(rec)
    }

    /// Stage an update for an `UnpackedLocal` extension under the exclusive profile lock.
    /// Rejects extensions originally installed via signed CRX3 (`SignedUpdateRequired` — M2).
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
        if matches!(existing.provenance, InstallProvenance::SignedCrx3 { .. }) {
            return Err(RegistryError::SignedUpdateRequired(id.to_string()));
        }
        let (staged_dir, new_manifest, new_digest) =
            self.stage_into_profile_store_locked(id, new_src_dir, policy)?;
        let diff = PermissionDiff::between(&existing.manifest, &new_manifest)?;

        let updated = InstalledExtension {
            state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                staged_digest: new_digest,
                staged_manifest: new_manifest,
                staged_dir,
                diff,
            })),
            ..existing
        };

        latest.insert(id.to_string(), updated.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok(updated)
    }

    /// Cryptographically verify a CRX3 package, bind `manifest.key` to the verified developer SPKI
    /// (C1), extract and stage descriptor-relative under the profile lock (M3), and persist signed
    /// provenance + publisher policy in the HMAC-SHA256 lockfile (M2).
    pub fn install_crx3(
        &mut self,
        crx_path: &Path,
        crx_policy: &Crx3VerifyPolicy,
        manifest_policy: &ManifestPolicy,
    ) -> Result<(VerifiedCrx3, InstalledExtension), RegistryError> {
        let (verified, zip_bytes) = verify_crx3_file(crx_path, crx_policy)?;
        let id = verified.extension_id.clone();
        validate_extension_id(&id)?;
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        if latest.contains_key(&id) {
            self.entries = latest;
            return Err(RegistryError::AlreadyInstalled(id));
        }
        let (stored_dir, manifest, digest) = self.stage_crx3_zip_into_store_locked(
            &id,
            &zip_bytes,
            &verified.developer_public_key_spki_base64,
            manifest_policy,
        )?;
        let provenance = InstallProvenance::SignedCrx3 {
            developer_spki_sha256_hex: verified.developer_public_key_sha256_hex.clone(),
            required_publisher_key_hashes_hex: crx_policy
                .required_publisher_key_hashes
                .iter()
                .map(hex::encode)
                .collect(),
        };
        let baseline = empty_baseline(&manifest);
        let diff = PermissionDiff::between(&baseline, &manifest)?;
        let rec = InstalledExtension {
            id: id.clone(),
            runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
            provenance,
            dir: stored_dir.clone(),
            sha256_digest: digest.clone(),
            approved_digest: None,
            manifest: baseline,
            state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                staged_dir: stored_dir,
                staged_manifest: manifest,
                staged_digest: digest,
                diff,
            })),
        };
        latest.insert(id, rec.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok((verified, rec))
    }

    /// Cryptographically verify a CRX3 update pinned strictly to `id` AND the extension's persisted
    /// signing provenance & publisher key hashes (M2), bind `manifest.key` (C1), extract/stage
    /// descriptor-relative under the profile lock (M3), and route through the quarantine gate.
    pub fn stage_update_crx3(
        &mut self,
        id: &str,
        crx_path: &Path,
        crx_policy: &Crx3VerifyPolicy,
        manifest_policy: &ManifestPolicy,
    ) -> Result<(VerifiedCrx3, InstalledExtension), RegistryError> {
        validate_extension_id(id)?;
        // Never silently overwrite a conflicting caller-provided `expected_extension_id` (M2)!
        if let Some(caller_expected) = &crx_policy.expected_extension_id
            && caller_expected != id
        {
            return Err(RegistryError::Crx3(Crx3Error::UnexpectedExtensionId {
                expected: caller_expected.clone(),
                actual: id.to_string(),
            }));
        }

        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        let mut latest =
            Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let existing = latest
            .get(id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?
            .clone();

        // Enforce caller policy AND persisted provenance policy INDEPENDENTLY (never union-weaken — M2)!
        let mut caller_policy = crx_policy.clone();
        caller_policy.expected_extension_id = Some(id.to_string());
        let (verified, zip_bytes) = verify_crx3_file(crx_path, &caller_policy)?;

        let persisted_publisher_hashes_hex: Vec<String> = match &existing.provenance {
            InstallProvenance::SignedCrx3 {
                developer_spki_sha256_hex,
                required_publisher_key_hashes_hex,
            } => {
                if !ct_eq(
                    verified.developer_public_key_sha256_hex.as_bytes(),
                    developer_spki_sha256_hex.as_bytes(),
                ) {
                    return Err(RegistryError::Crx3(Crx3Error::CrxIdMismatch));
                }
                // Independently enforce persisted publisher pin set (cannot be bypassed by caller hashes!).
                if !required_publisher_key_hashes_hex.is_empty() {
                    let matches_persisted_pub = verified.verified_proofs.iter().any(|proof| {
                        required_publisher_key_hashes_hex.iter().any(|req_hex| {
                            ct_eq(proof.public_key_sha256_hex.as_bytes(), req_hex.as_bytes())
                        })
                    });
                    if !matches_persisted_pub {
                        return Err(RegistryError::Crx3(
                            Crx3Error::MissingRequiredPublisherProof,
                        ));
                    }
                }
                // Never widen a persisted non-empty publisher allowlist; if persisted was empty
                // and caller pinned a publisher, adopt the stricter caller policy.
                if !required_publisher_key_hashes_hex.is_empty() {
                    required_publisher_key_hashes_hex.clone()
                } else {
                    caller_policy
                        .required_publisher_key_hashes
                        .iter()
                        .map(hex::encode)
                        .collect()
                }
            }
            InstallProvenance::UnpackedLocal => caller_policy
                .required_publisher_key_hashes
                .iter()
                .map(hex::encode)
                .collect(),
        };

        let (staged_dir, new_manifest, new_digest) = self.stage_crx3_zip_into_store_locked(
            id,
            &zip_bytes,
            &verified.developer_public_key_spki_base64,
            manifest_policy,
        )?;
        let diff = PermissionDiff::between(&existing.manifest, &new_manifest)?;

        let new_provenance = InstallProvenance::SignedCrx3 {
            developer_spki_sha256_hex: verified.developer_public_key_sha256_hex.clone(),
            required_publisher_key_hashes_hex: persisted_publisher_hashes_hex,
        };

        let updated = InstalledExtension {
            state: InstallState::QuarantinedPendingHumanApproval(Box::new(QuarantinedUpdate {
                staged_digest: new_digest,
                staged_manifest: new_manifest,
                staged_dir,
                diff,
            })),
            provenance: new_provenance,
            ..existing
        };

        latest.insert(id.to_string(), updated.clone());
        self.persist_entries_locked(&latest)?;
        self.entries = latest;
        Ok((verified, updated))
    }

    /// Explicitly approve a quarantined update matching `expected_staged_digest` under the profile lock.
    /// Fails closed with `NoPendingQuarantinedUpdate` if the extension is not currently quarantined (MINOR #5).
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
            return Err(RegistryError::NoPendingQuarantinedUpdate(id.to_string()));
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
        let live_digest = self.verify_and_digest_child_locked(&staged_dir)?;
        if !ct_eq(live_digest.as_bytes(), staged_digest.as_bytes()) {
            return Err(RegistryError::DirectoryTampered(
                id.to_string(),
                staged_digest,
                live_digest,
            ));
        }
        let reviewed_manifest = parse_and_validate_manifest(
            &staged_dir,
            &ManifestPolicy {
                allow_native_messaging: true,
                allow_broad_host_permissions: true,
                allow_debugger: true,
                allow_privileged_network_or_scripts: true,
            },
        )?;
        if reviewed_manifest != staged_manifest {
            return Err(RegistryError::IntegrityCheckFailed);
        }

        let activated = InstalledExtension {
            dir: staged_dir,
            sha256_digest: staged_digest.clone(),
            approved_digest: Some(staged_digest),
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
    /// descriptor-pinned direct-child containment, and streaming SHA-256 digest).
    pub fn verified_active_dirs(&self) -> Result<Vec<PathBuf>, RegistryError> {
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        #[cfg(unix)]
        let _store_fd = self.open_verified_store_fd()?;
        #[cfg(not(unix))]
        verify_store_root_identity(&self.store_root, self.store_root_id)?;
        let latest = Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let mut out = Vec::new();
        for ext in latest.values() {
            if matches!(ext.state, InstallState::Active) {
                if ext.approved_digest.as_deref() != Some(ext.sha256_digest.as_str()) {
                    return Err(RegistryError::MissingDigestBoundApproval(ext.id.clone()));
                }
                let live = self.verify_and_digest_child_locked(&ext.dir)?;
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

    /// Materialize a fresh, profile-owned per-session runtime copy of every Active extension under
    /// `<profile>/runtime_extensions/session-<nonce>/` so CEF/Chromium can safely write
    /// `_metadata/generated_indexed_rulesets/` (0700 dirs, 0400 immutable extension files) WITHOUT
    /// mutating the `0500/0400` immutable golden store.
    ///
    /// Every file is copied and simultaneously SHA-256 verified against the HMAC-authenticated
    /// lockfile digest via descriptor-relative `openat` on Unix; any mismatch fails closed and
    /// cleans up the session directory.
    pub fn materialize_verified_runtime_extensions(
        &self,
    ) -> Result<(Option<PathBuf>, Vec<PathBuf>), RegistryError> {
        let _lock = ProfileLockGuard::acquire(&self.profile)?;
        #[cfg(unix)]
        let store_fd = self.open_verified_store_fd()?;
        #[cfg(not(unix))]
        verify_store_root_identity(&self.store_root, self.store_root_id)?;

        let latest = Self::load_entries_locked(&self.profile, &self.lockfile_path, &self.mac_key)?;
        let active: Vec<&InstalledExtension> = latest
            .values()
            .filter(|e| matches!(e.state, InstallState::Active))
            .collect();
        if let Some(ext) = active
            .iter()
            .find(|e| e.approved_digest.as_deref() != Some(e.sha256_digest.as_str()))
        {
            return Err(RegistryError::MissingDigestBoundApproval(ext.id.clone()));
        }
        if active.is_empty() {
            return Ok((None, Vec::new()));
        }

        let runtime_root = self.profile.data_dir().join("runtime_extensions");
        let _ = ensure_non_symlink_store_root(&runtime_root)?;
        let nonce = SecretToken::generate()?;
        let session_name = format!("session-{}", &nonce.as_str()[..16]);
        let session_dir = runtime_root.join(&session_name);

        #[cfg(unix)]
        {
            let (rt_fd, _) = open_dir_nofollow_fd(&runtime_root)
                .map_err(|_| RegistryError::IntegrityCheckFailed)?;
            let session_fd = mkdirat_and_open_0700(&rt_fd, &session_name)?;
            let mut out = Vec::with_capacity(active.len());

            for ext in active {
                let child_name = match extract_direct_child_name(&ext.dir, &self.store_root) {
                    Ok(n) => n,
                    Err(e) => {
                        drop(session_fd);
                        let _ = remove_tree_at_fd(&rt_fd, &session_name);
                        return Err(e);
                    }
                };
                let (golden_fd, _) = match openat_dir_nofollow(&store_fd, child_name) {
                    Ok(v) => v,
                    Err(_) => {
                        drop(session_fd);
                        let _ = remove_tree_at_fd(&rt_fd, &session_name);
                        return Err(RegistryError::IntegrityCheckFailed);
                    }
                };
                let dst_ext_fd = match mkdirat_and_open_0700(&session_fd, &ext.id) {
                    Ok(v) => v,
                    Err(e) => {
                        drop(session_fd);
                        let _ = remove_tree_at_fd(&rt_fd, &session_name);
                        return Err(RegistryError::Manifest(e));
                    }
                };
                let live_digest = match copy_runtime_from_fd_and_digest(&golden_fd, &dst_ext_fd) {
                    Ok(d) => d,
                    Err(e) => {
                        drop(dst_ext_fd);
                        drop(session_fd);
                        let _ = remove_tree_at_fd(&rt_fd, &session_name);
                        return Err(RegistryError::Manifest(e));
                    }
                };
                if !ct_eq(live_digest.as_bytes(), ext.sha256_digest.as_bytes()) {
                    drop(dst_ext_fd);
                    drop(session_fd);
                    let _ = remove_tree_at_fd(&rt_fd, &session_name);
                    return Err(RegistryError::DirectoryTampered(
                        ext.id.clone(),
                        ext.sha256_digest.clone(),
                        live_digest,
                    ));
                }
                out.push(session_dir.join(&ext.id));
            }
            Ok((Some(session_dir), out))
        }

        #[cfg(not(unix))]
        {
            let _ = (&session_dir, &active);
            Err(RegistryError::UnsupportedPlatform(
                "descriptor-pinned runtime materialization with 0700/0400 isolation requires Unix openat/fchmod semantics".into(),
            ))
        }
    }
}

#[cfg(not(unix))]
fn remove_readonly_tree(root: &Path) -> std::io::Result<()> {
    if !root.exists() {
        return Ok(());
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
        let approval_digest = match &installed.state {
            InstallState::QuarantinedPendingHumanApproval(q) => q.staged_digest.clone(),
            other => panic!("expected initial install quarantine, got {other:?}"),
        };
        reg1.approve_quarantined_update("test-ext", &approval_digest)
            .unwrap();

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
        assert!(matches!(
            reg2.approve_quarantined_update("test-ext", "not-the-staged-digest"),
            Err(RegistryError::ApprovalDigestMismatch(_))
        ));

        let approved = reg2
            .approve_quarantined_update("test-ext", &staged_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);
        assert_eq!(
            approved.approved_digest.as_deref(),
            Some(approved.sha256_digest.as_str())
        );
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

    #[test]
    fn installs_verified_crx3_and_pins_extension_id_on_quarantined_update() {
        use crate::crx3::{build_signed_crx3, extension_id_from_spki_der, spki_sha256};
        use p256::ecdsa::SigningKey as P256SigningKey;
        use p256::pkcs8::EncodePublicKey as _;
        use std::io::Cursor;
        use zip::write::SimpleFileOptions;

        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "crxtest").unwrap();
        let mac_key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human, mac_key).unwrap();

        let make_key = || {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap();
            P256SigningKey::from_bytes(&seed.into()).unwrap()
        };
        let dev_key = make_key();
        let pub_key = make_key();
        let other_key = make_key();

        let dev_spki = dev_key.verifying_key().to_public_key_der().unwrap();
        let pub_spki = pub_key.verifying_key().to_public_key_der().unwrap();
        let other_spki = other_key.verifying_key().to_public_key_der().unwrap();
        let expected_id = extension_id_from_spki_der(dev_spki.as_bytes());
        let pub_hash = spki_sha256(pub_spki.as_bytes());

        let pack = |manifest: &str| {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                zw.start_file("manifest.json", SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(manifest.as_bytes()).unwrap();
                zw.finish().unwrap();
            }

            buf.into_inner()
        };

        let zip_v1 = pack(
            r#"{"manifest_version":3,"name":"CrxExt","version":"1.0.0","permissions":["declarativeNetRequest"]}"#,
        );
        let crx_v1 =
            build_signed_crx3(&zip_v1, &[], &[&dev_key, &pub_key], dev_spki.as_bytes()).unwrap();
        let crx_v1_path = tmp.path().join("ext-v1.crx");
        fs::write(&crx_v1_path, &crx_v1).unwrap();

        let crx_policy = Crx3VerifyPolicy {
            required_publisher_key_hashes: vec![pub_hash],
            expected_extension_id: None,
        };
        let (verified, installed) = reg
            .install_crx3(&crx_v1_path, &crx_policy, &ManifestPolicy::default())
            .unwrap();
        assert_eq!(verified.extension_id, expected_id);
        assert_eq!(installed.id, expected_id);
        let install_digest = match &installed.state {
            InstallState::QuarantinedPendingHumanApproval(q) => q.staged_digest.clone(),
            other => panic!("expected CRX3 install quarantine, got {other:?}"),
        };
        assert!(reg.verified_active_dirs().unwrap().is_empty());
        let approved = reg
            .approve_quarantined_update(&expected_id, &install_digest)
            .unwrap();
        assert_eq!(
            approved.approved_digest.as_deref(),
            Some(install_digest.as_str())
        );
        assert_eq!(
            approved.manifest.key.as_deref(),
            Some(verified.developer_public_key_spki_base64.as_str())
        );

        // Stale approval on an already-approved extension MUST fail closed!
        assert!(matches!(
            reg.approve_quarantined_update(&expected_id, &install_digest),
            Err(RegistryError::NoPendingQuarantinedUpdate(_))
        ));

        let (_, same_permissions_update) = reg
            .stage_update_crx3(
                &expected_id,
                &crx_v1_path,
                &crx_policy,
                &ManifestPolicy::default(),
            )
            .unwrap();
        let same_update_digest = match &same_permissions_update.state {
            InstallState::QuarantinedPendingHumanApproval(q) => {
                assert!(!q.diff.requires_human_reapproval());
                q.staged_digest.clone()
            }
            other => panic!("expected unchanged-permission update quarantine, got {other:?}"),
        };
        reg.approve_quarantined_update(&expected_id, &same_update_digest)
            .unwrap();

        // Unsigned unpacked `stage_update` MUST fail closed on a SignedCrx3 extension (M2)!
        let unsigned_dir = tmp.path().join("unsigned-v2");
        fs::create_dir_all(&unsigned_dir).unwrap();
        fs::write(
            unsigned_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"CrxExt","version":"2.0.0","permissions":["declarativeNetRequest"]}"#,
        )
        .unwrap();
        assert!(matches!(
            reg.stage_update(&expected_id, &unsigned_dir, &ManifestPolicy::default()),
            Err(RegistryError::SignedUpdateRequired(_))
        ));

        // Conflicting caller expected_extension_id MUST fail closed instead of being overwritten (M2)!
        assert!(matches!(
            reg.stage_update_crx3(
                &expected_id,
                &crx_v1_path,
                &Crx3VerifyPolicy {
                    required_publisher_key_hashes: vec![pub_hash],
                    expected_extension_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                },
                &ManifestPolicy::default()
            ),
            Err(RegistryError::Crx3(Crx3Error::UnexpectedExtensionId { .. }))
        ));

        // Signed update missing the persisted publisher proof MUST fail closed EVEN IF caller omits publisher pin (M2)!
        let zip_v2 = pack(
            r#"{"manifest_version":3,"name":"CrxExt","version":"2.0.0","permissions":["declarativeNetRequest"],"host_permissions":["https://example.com/*"]}"#,
        );
        let crx_no_pub = build_signed_crx3(&zip_v2, &[], &[&dev_key], dev_spki.as_bytes()).unwrap();
        let crx_no_pub_path = tmp.path().join("ext-no-pub.crx");
        fs::write(&crx_no_pub_path, &crx_no_pub).unwrap();
        assert!(matches!(
            reg.stage_update_crx3(
                &expected_id,
                &crx_no_pub_path,
                &Crx3VerifyPolicy::default(),
                &ManifestPolicy::default()
            ),
            Err(RegistryError::Crx3(
                Crx3Error::MissingRequiredPublisherProof
            ))
        ));

        // Caller passing a DIFFERENT publisher pin MUST NOT weaken persisted publisher pin (M2)!
        let attacker_pub = make_key();
        let attacker_pub_spki = attacker_pub.verifying_key().to_public_key_der().unwrap();
        let attacker_pub_hash = spki_sha256(attacker_pub_spki.as_bytes());
        let crx_attacker_pub = build_signed_crx3(
            &zip_v2,
            &[],
            &[&dev_key, &attacker_pub],
            dev_spki.as_bytes(),
        )
        .unwrap();
        let crx_attacker_pub_path = tmp.path().join("ext-attacker-pub.crx");
        fs::write(&crx_attacker_pub_path, &crx_attacker_pub).unwrap();
        assert!(matches!(
            reg.stage_update_crx3(
                &expected_id,
                &crx_attacker_pub_path,
                &Crx3VerifyPolicy {
                    required_publisher_key_hashes: vec![attacker_pub_hash],
                    expected_extension_id: None,
                },
                &ManifestPolicy::default()
            ),
            Err(RegistryError::Crx3(
                Crx3Error::MissingRequiredPublisherProof
            ))
        ));

        // Update signed by a DIFFERENT developer key MUST be rejected (key/ID pinning)!
        let crx_wrong_dev =
            build_signed_crx3(&zip_v2, &[], &[&other_key, &pub_key], other_spki.as_bytes())
                .unwrap();
        let crx_wrong_path = tmp.path().join("ext-wrong.crx");
        fs::write(&crx_wrong_path, &crx_wrong_dev).unwrap();
        assert!(matches!(
            reg.stage_update_crx3(
                &expected_id,
                &crx_wrong_path,
                &crx_policy,
                &ManifestPolicy::default()
            ),
            Err(RegistryError::Crx3(Crx3Error::UnexpectedExtensionId { .. }))
        ));

        // Update signed by the SAME developer + publisher expanding host_permissions -> QUARANTINED!
        let crx_v2 =
            build_signed_crx3(&zip_v2, &[], &[&dev_key, &pub_key], dev_spki.as_bytes()).unwrap();
        let crx_v2_path = tmp.path().join("ext-v2.crx");
        fs::write(&crx_v2_path, &crx_v2).unwrap();
        let (_, staged) = reg
            .stage_update_crx3(
                &expected_id,
                &crx_v2_path,
                &crx_policy,
                &ManifestPolicy::default(),
            )
            .unwrap();
        assert!(matches!(
            staged.state,
            InstallState::QuarantinedPendingHumanApproval(_)
        ));
    }

    #[test]
    fn active_extension_without_matching_approval_cannot_materialize() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr
            .open_or_create(ProfileKind::Human, "approval-mismatch")
            .unwrap();
        let key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human, key).unwrap();
        let source = tmp.path().join("extension");
        fs::create_dir_all(&source).unwrap();
        fs::write(
            source.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Approved","version":"1"}"#,
        )
        .unwrap();
        let staged = reg
            .install("approved-ext", &source, &ManifestPolicy::default())
            .unwrap();
        let digest = match staged.state {
            InstallState::QuarantinedPendingHumanApproval(q) => q.staged_digest.clone(),
            other => panic!("expected quarantine, got {other:?}"),
        };
        reg.approve_quarantined_update("approved-ext", &digest)
            .unwrap();
        reg.entries.get_mut("approved-ext").unwrap().approved_digest = Some("00".repeat(32));
        reg.persist_entries_locked(&reg.entries).unwrap();
        assert!(matches!(
            reg.verified_active_dirs(),
            Err(RegistryError::MissingDigestBoundApproval(id)) if id == "approved-ext"
        ));
        assert!(matches!(
            reg.materialize_verified_runtime_extensions(),
            Err(RegistryError::MissingDigestBoundApproval(id)) if id == "approved-ext"
        ));
    }

    #[test]
    fn migrates_authenticated_v1_lockfile_without_rejecting_existing_registries() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "legacy-v1").unwrap();
        let mac_key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let store_root = human.data_dir().join("extensions_store");
        fs::create_dir_all(&store_root).unwrap();

        let ext_dir = store_root.join("legacy-ext-0123456789abcdef");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(
            ext_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Legacy","version":"1.0.0","permissions":["activeTab"],"content_scripts":[{"matches":["https://example.com/*"],"js":["content.js"]}]}"#,
        )
        .unwrap();
        fs::write(ext_dir.join("content.js"), "console.log('legacy');").unwrap();
        let digest = crate::manifest::compute_extension_digest(&ext_dir).unwrap();

        let mut v1_entries = BTreeMap::new();
        v1_entries.insert(
            "legacy-ext".to_string(),
            InstalledExtensionV1 {
                id: "legacy-ext".into(),
                runtime_mode: ExtensionRuntimeMode::CefChromeStyleNative,
                dir: ext_dir.clone(),
                sha256_digest: digest,
                manifest: ExtensionManifestV1 {
                    manifest_version: 3,
                    name: "Legacy".into(),
                    version: "1.0.0".into(),
                    permissions: vec!["activeTab".into()],
                    optional_permissions: vec![],
                    host_permissions: vec![],
                    optional_host_permissions: vec![],
                    content_scripts: vec![],
                    externally_connectable: None,
                },
                state: InstallStateV1::Active,
            },
        );
        let binding = profile_binding_string(&human);
        let v1_hmac = compute_lockfile_hmac(&mac_key, LOCKFILE_VERSION_V1, &binding, &v1_entries);
        let signed_v1 = SignedLockfileV1 {
            version: LOCKFILE_VERSION_V1,
            profile_binding: binding,
            entries: v1_entries,
            hmac_sha256_hex: v1_hmac,
        };
        let lock_path = human.data_dir().join("extensions.lock.json");
        fs::write(&lock_path, serde_json::to_vec_pretty(&signed_v1).unwrap()).unwrap();

        // Opening an authenticated PR #3 v1 lockfile MUST succeed cleanly!
        let mut reg = ExtensionRegistry::open(human, mac_key).unwrap();
        assert_eq!(reg.entries().len(), 1);
        assert_eq!(
            reg.entries()["legacy-ext"].provenance,
            InstallProvenance::UnpackedLocal
        );
        let approval_digest = match &reg.entries()["legacy-ext"].state {
            InstallState::QuarantinedPendingHumanApproval(q) => {
                assert_eq!(q.staged_manifest.content_scripts[0].js, ["content.js"]);
                q.staged_digest.clone()
            }
            other => panic!("expected legacy extension quarantine, got {other:?}"),
        };
        assert!(reg.verified_active_dirs().unwrap().is_empty());
        let approved = reg
            .approve_quarantined_update("legacy-ext", &approval_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);
        let persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&lock_path).unwrap()).unwrap();
        assert_eq!(persisted["version"], LOCKFILE_VERSION);
    }
}
