//! Per-profile `XChaCha20-Poly1305` AEAD credential vault with `HKDF-SHA256` subkey derivation,
//! canonical AAD binding, WHATWG exact-origin `(scheme, host, port)` isolation, full-envelope
//! `HMAC-SHA256` tamper/truncation authentication, descriptor-pinned storage operations,
//! `File::lock()` serialization, and zeroized secret handling.
//!
//! ## Threat Model & Explicit Limitations
//! - **Protected:** Cross-profile credential leakage (`Human` only), cross-origin / subdomain /
//!   port / HTTP-to-HTTPS / trailing-dot origin confusion, silent ciphertext or record tampering,
//!   record deletion or partial truncation within an envelope, and plaintext secret leakage via
//!   `Debug` or error strings.
//! - **Explicit Limitations (not prevented without external OS/TPM state):** Whole-file rollback
//!   or replay of a previously valid authenticated snapshot, wholesale deletion of the vault file
//!   (which appears identical to an uninitialized store), and compromise by another process running
//!   under the same OS UID with direct access to `storage.master.key`.

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rb_core::crypto::{CryptoError, SecretToken, ct_eq, hmac_sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(not(unix))]
use std::path::PathBuf;
use thiserror::Error;
use url::{Host, Origin, Url};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_VERSION: u32 = 1;
pub const MAX_VAULT_ENTRIES: usize = 4096;
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
pub const MAX_SECRET_BYTES: usize = 16 * 1024; // 16 KiB per credential payload
const MASTER_KEY_HEX_LEN: usize = 64;
const VAULT_FILE_NAME: &str = "credentials.vault.json";
const VAULT_LOCK_NAME: &str = ".credentials.vault.lock";
const MASTER_KEY_FILE_NAME: &str = "storage.master.key";
const MASTER_KEY_LOCK_NAME: &str = ".storage.masterkey.lock";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("credential vault is strictly forbidden on {0:?} profiles (Human profiles only)")]
    ForbiddenProfileKind(ProfileKind),
    #[error("profile verification error: {0}")]
    Profile(#[from] ProfileError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("OS CSPRNG failure")]
    RngFailed,
    #[error("invalid or disallowed origin ({0})")]
    InvalidOrigin(&'static str),
    #[error("invalid credential username or secret ({0})")]
    InvalidCredential(&'static str),
    #[error("storage entry limit or file size limit exceeded")]
    QuotaExceeded,
    #[error("unsupported storage schema version {0}")]
    UnsupportedVersion(u32),
    #[error("storage integrity, HMAC, key metadata, or AEAD authentication failed")]
    IntegrityCheckFailed,
    #[error("malformed or invalid storage format")]
    MalformedStorageFormat,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl VaultError {
    /// Stable, redacted error category safe for public logs and CLI responses (never echoes secrets/URLs).
    pub fn redacted_category(&self) -> &'static str {
        match self {
            Self::ForbiddenProfileKind(_) => "forbidden_profile_kind",
            Self::Profile(_) => "profile_boundary_violation",
            Self::Crypto(_) => "crypto_error",
            Self::RngFailed => "rng_failed",
            Self::InvalidOrigin(_) => "invalid_origin",
            Self::InvalidCredential(_) => "invalid_credential",
            Self::QuotaExceeded => "quota_exceeded",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::IntegrityCheckFailed => "integrity_check_failed",
            Self::MalformedStorageFormat => "malformed_storage_format",
            Self::Io(_) => "io_error",
        }
    }
}

/// 256-bit profile master key (zeroized on drop, redacted `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    pub fn generate() -> Result<Self, VaultError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| VaultError::RngFailed)?;
        Ok(Self(raw))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a strict 64-character ASCII hex master key (exact length, zeroized intermediate buffer).
    pub fn from_hex_str(hex_str: &str) -> Result<Self, VaultError> {
        if hex_str.len() != MASTER_KEY_HEX_LEN || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let decoded =
            Zeroizing::new(hex::decode(hex_str).map_err(|_| VaultError::IntegrityCheckFailed)?);
        if decoded.len() != 32 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&decoded);
        Ok(Self(raw))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a domain-separated 256-bit subkey via RFC 5869 `HKDF-SHA256`, returned in a
    /// `Zeroizing` wrapper so every caller automatically wipes key material on drop or error.
    pub(crate) fn derive_subkey(&self, salt: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(salt), &self.0);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut *okm)
            .expect("32-byte HKDF-SHA256 output is always valid");
        okm
    }
}

/// Abstraction for profile master key storage (OS Keychain / hardened `0600` keyfile / ephemeral).
pub trait MasterKeyProvider {
    /// Load an existing master key or atomically create a new one for a `Human` profile.
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError>;

    /// Genuinely read-only lookup for an existing master key (creates no files, keys, or locks).
    fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError>;
}

fn read_exact_key_file(file: File) -> Result<MasterKey, VaultError> {
    let md = file.metadata()?;
    if md.len() != MASTER_KEY_HEX_LEN as u64 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(MASTER_KEY_HEX_LEN + 2));
    file.take((MASTER_KEY_HEX_LEN + 2) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() != MASTER_KEY_HEX_LEN {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let hex_str = std::str::from_utf8(&buf).map_err(|_| VaultError::IntegrityCheckFailed)?;
    MasterKey::from_hex_str(hex_str)
}

/// Hardened crash-safe `0600` per-profile master key file provider using descriptor-pinned
/// atomic no-replace publication (`openat` + `sync_all` + `linkat` + `fsync` on Unix;
/// exclusive `share_mode(0)` temp + `sync_all` + `hard_link` on Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProfileKeyFileProvider;

impl MasterKeyProvider for ProfileKeyFileProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        let dir = PinnedProfileDir::open(profile)?;
        let _lock = dir.acquire_lock(MASTER_KEY_LOCK_NAME)?;

        if let Some(existing_file) = dir.open_regular_read(MASTER_KEY_FILE_NAME, true)? {
            return read_exact_key_file(existing_file);
        }

        let fresh = MasterKey::generate()?;
        let hex_buf = Zeroizing::new(hex::encode(fresh.as_bytes()));
        let created = dir.publish_atomic_no_replace(MASTER_KEY_FILE_NAME, hex_buf.as_bytes())?;
        drop(hex_buf);
        if created {
            return Ok(fresh);
        }

        // Another writer published concurrently; reload and validate metadata + exact key length.
        let existing_file = dir
            .open_regular_read(MASTER_KEY_FILE_NAME, true)?
            .ok_or(VaultError::IntegrityCheckFailed)?;
        read_exact_key_file(existing_file)
    }

    fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        let dir = PinnedProfileDir::open(profile)?;
        match dir.open_regular_read(MASTER_KEY_FILE_NAME, true)? {
            Some(file) => Ok(Some(read_exact_key_file(file)?)),
            None => Ok(None),
        }
    }
}

/// Ephemeral in-memory key provider for isolated tests without touching disk keyfiles.
pub struct EphemeralMemoryKeyProvider(MasterKey);

impl EphemeralMemoryKeyProvider {
    pub fn generate() -> Result<Self, VaultError> {
        Ok(Self(MasterKey::generate()?))
    }
}

impl MasterKeyProvider for EphemeralMemoryKeyProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        Ok(self.0.clone())
    }

    fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        Ok(Some(self.0.clone()))
    }
}

/// Zeroized credential secret value with redacted `Debug` (never serialized in plaintext).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoredSecret(String);

impl std::fmt::Debug for StoredSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredSecret(<redacted>)")
    }
}

impl StoredSecret {
    pub fn new(raw: impl Into<String>) -> Result<Self, VaultError> {
        let s = raw.into();
        if s.is_empty() || s.len() > MAX_SECRET_BYTES {
            return Err(VaultError::InvalidCredential(
                "secret length must be 1..=16384 bytes",
            ));
        }
        Ok(Self(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Shared WHATWG URL origin canonicalization (`(scheme, host, port)` tuple).
/// Preserves exact WHATWG domain spelling including trailing dots (e.g. `https://bank.example.`
/// and `https://bank.example` remain strictly distinct browser origins per WHATWG URL Standard).
pub(crate) fn canonicalize_http_or_https_origin(
    raw_url: &str,
    allow_http: bool,
    loopback_only_http: bool,
) -> Result<String, VaultError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VaultError::InvalidOrigin("empty or control characters"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| VaultError::InvalidOrigin("malformed URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VaultError::InvalidOrigin("userinfo forbidden in origin"));
    }
    let Origin::Tuple(scheme, host, port) = parsed.origin() else {
        return Err(VaultError::InvalidOrigin("opaque origin disallowed"));
    };
    match scheme.as_str() {
        "https" => {}
        "http" if allow_http => {
            if loopback_only_http {
                let is_loopback = match &host {
                    Host::Ipv4(ip) => ip.is_loopback(),
                    Host::Ipv6(ip) => ip.is_loopback(),
                    Host::Domain(d) => d == "localhost",
                };
                if !is_loopback {
                    return Err(VaultError::InvalidOrigin(
                        "non-loopback http origin disallowed",
                    ));
                }
            }
        }
        _ => {
            return Err(VaultError::InvalidOrigin("disallowed URL scheme"));
        }
    }
    Ok(format!("{scheme}://{host}:{port}"))
}

/// Canonical WHATWG exact origin `(scheme, host, port)` enforcing strict origin isolation for
/// credentials. HTTPS is required for all public & deserialized origins; loopback HTTP is only
/// constructible via the explicit [`OriginKey::parse_allowing_loopback_http`] dev/test constructor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OriginKey {
    canonical: String,
}

impl Serialize for OriginKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for OriginKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        // Deserialization ALWAYS enforces strict HTTPS origin validation (never allows http://).
        Self::parse_https(&raw).map_err(serde::de::Error::custom)
    }
}

impl OriginKey {
    /// Parse a strict `https://` WHATWG origin (rejecting `http://`, `file://`, userinfo, and
    /// control chars; preserving trailing hostname dots as distinct origins).
    pub fn parse_https(raw_url: &str) -> Result<Self, VaultError> {
        Ok(Self {
            canonical: canonicalize_http_or_https_origin(raw_url, false, false)?,
        })
    }

    /// Explicit development/test constructor allowing `http://` ONLY on loopback
    /// (`127.0.0.1`, `[::1]`, or exact `localhost`). Never reachable via `Deserialize`.
    pub fn parse_allowing_loopback_http(raw_url: &str) -> Result<Self, VaultError> {
        Ok(Self {
            canonical: canonicalize_http_or_https_origin(raw_url, true, true)?,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

/// Decrypted credential returned only on exact `OriginKey` match (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedCredential {
    pub entry_id: String,
    pub origin: String,
    pub username: String,
    pub secret: StoredSecret,
}

impl std::fmt::Debug for DecryptedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedCredential")
            .field("entry_id", &self.entry_id)
            .field("origin", &self.origin)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Public non-secret metadata for UI listing (never contains plaintext secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialMetadata {
    pub entry_id: String,
    pub origin: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedRecord {
    entry_id: String,
    origin: String,
    username: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Internal plaintext credential structure: intentionally NO `Debug` impl, zeroized on drop.
#[derive(Clone, Serialize, Deserialize)]
struct PlaintextPayload {
    username: String,
    secret: String,
}

impl Drop for PlaintextPayload {
    fn drop(&mut self) {
        self.username.zeroize();
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    profile_binding: String,
    salt_hex: String,
    records: BTreeMap<String, EncryptedRecord>,
    envelope_hmac_sha256_hex: String,
}

/// Exclusive cross-platform OS file lock guard (`std::fs::File::lock`, Unix `flock` & Windows `LockFileEx`).
pub(crate) struct StorageLockGuard {
    _file: File,
}

/// Descriptor-pinned (Unix) or identity-verified (Windows) profile storage directory handle.
/// Eliminates path-replacement TOCTOU between directory verification and file opens/renames/links.
pub(crate) struct PinnedProfileDir {
    #[cfg(unix)]
    dir_fd: OwnedFd,
    #[cfg(not(unix))]
    dir_path: PathBuf,
}

#[cfg(unix)]
fn c_filename(name: &str) -> Result<std::ffi::CString, VaultError> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(VaultError::IntegrityCheckFailed);
    }
    std::ffi::CString::new(name).map_err(|_| VaultError::IntegrityCheckFailed)
}

#[cfg(unix)]
fn fsync_dir_fd(dir_fd: &OwnedFd) -> Result<(), VaultError> {
    let rc = unsafe { libc::fsync(dir_fd.as_raw_fd()) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // Some special filesystems return EINVAL for fsync on a directory FD; surface real I/O errors.
    if err.raw_os_error() == Some(libc::EINVAL) {
        return Ok(());
    }
    Err(VaultError::Io(err))
}

#[cfg(unix)]
fn safe_unlinkat_if_same_inode(
    dir_fd: i32,
    cname: &std::ffi::CString,
    expected_dev: u64,
    expected_ino: u64,
) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
        && (st.st_dev as u64) == expected_dev
        && (st.st_ino as u64) == expected_ino
    {
        unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) };
    }
}

impl PinnedProfileDir {
    #[cfg(unix)]
    pub(crate) fn open(profile: &ProfileHandle) -> Result<Self, VaultError> {
        let dir_fd = profile.open_verified_dir_fd()?;
        Ok(Self { dir_fd })
    }

    #[cfg(not(unix))]
    pub(crate) fn open(profile: &ProfileHandle) -> Result<Self, VaultError> {
        profile.verify_directory_identity()?;
        Ok(Self {
            dir_path: profile.data_dir().to_path_buf(),
        })
    }

    #[cfg(unix)]
    pub(crate) fn acquire_lock(&self, lock_name: &str) -> Result<StorageLockGuard, VaultError> {
        let cname = c_filename(lock_name)?;
        let fd = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(VaultError::IntegrityCheckFailed);
            }
            return Err(VaultError::Io(err));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let euid = unsafe { libc::geteuid() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_uid != euid
            || st.st_nlink != 1
        {
            return Err(VaultError::IntegrityCheckFailed);
        }
        file.lock()?;
        Ok(StorageLockGuard { _file: file })
    }

    #[cfg(not(unix))]
    pub(crate) fn acquire_lock(&self, lock_name: &str) -> Result<StorageLockGuard, VaultError> {
        let lock_path = self.dir_path.join(lock_name);
        if let Ok(md) = fs::symlink_metadata(&lock_path)
            && (md.file_type().is_symlink() || !md.is_file())
        {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&lock_path)?;
        if !file.metadata()?.is_file() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        file.lock()?;
        Ok(StorageLockGuard { _file: file })
    }

    #[cfg(unix)]
    pub(crate) fn open_regular_read(
        &self,
        name: &str,
        strict_key_checks: bool,
    ) -> Result<Option<File>, VaultError> {
        let cname = c_filename(name)?;
        let fd = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0 as libc::c_uint,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(VaultError::IntegrityCheckFailed);
            }
            return Err(VaultError::Io(err));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let euid = unsafe { libc::geteuid() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_uid != euid
        {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if strict_key_checks && (st.st_nlink != 1 || (st.st_mode & 0o077) != 0) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(Some(file))
    }

    #[cfg(not(unix))]
    pub(crate) fn open_regular_read(
        &self,
        name: &str,
        strict_key_checks: bool,
    ) -> Result<Option<File>, VaultError> {
        let path = self.dir_path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(VaultError::IntegrityCheckFailed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(VaultError::Io(e)),
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            if strict_key_checks {
                opts.share_mode(0);
            }
        }
        let _ = strict_key_checks;
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(VaultError::Io(e)),
        };
        let md = file.metadata()?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(Some(file))
    }

    /// Crash-safe atomic no-replace publication: writes & syncs a CSPRNG `0600` temp file, then
    /// publishes via `linkat` (Unix) or `hard_link` (Windows) so an existing target is NEVER
    /// overwritten and a partial write can NEVER appear at `final_name`.
    /// Returns `Ok(true)` if newly published, or `Ok(false)` if `final_name` already existed.
    #[cfg(unix)]
    pub(crate) fn publish_atomic_no_replace(
        &self,
        final_name: &str,
        bytes: &[u8],
    ) -> Result<bool, VaultError> {
        let cfinal = c_filename(final_name)?;
        let nonce = SecretToken::generate()?;
        let tmp_name = format!(".rb-storage-key-{}.tmp", &nonce.as_str()[..16]);
        let ctmp = c_filename(&tmp_name)?;

        let fd = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                ctmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(VaultError::Io(io::Error::last_os_error()));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            let err = io::Error::last_os_error();
            drop(f);
            unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), ctmp.as_ptr(), 0) };
            return Err(VaultError::Io(err));
        }
        let (dev, ino) = (st.st_dev as u64, st.st_ino as u64);

        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            safe_unlinkat_if_same_inode(self.dir_fd.as_raw_fd(), &ctmp, dev, ino);
            return Err(VaultError::Io(e));
        }
        drop(f);

        let link_rc = unsafe {
            libc::linkat(
                self.dir_fd.as_raw_fd(),
                ctmp.as_ptr(),
                self.dir_fd.as_raw_fd(),
                cfinal.as_ptr(),
                0,
            )
        };
        if link_rc == 0 {
            safe_unlinkat_if_same_inode(self.dir_fd.as_raw_fd(), &ctmp, dev, ino);
            fsync_dir_fd(&self.dir_fd)?;
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        safe_unlinkat_if_same_inode(self.dir_fd.as_raw_fd(), &ctmp, dev, ino);
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        Err(VaultError::Io(err))
    }

    #[cfg(not(unix))]
    pub(crate) fn publish_atomic_no_replace(
        &self,
        final_name: &str,
        bytes: &[u8],
    ) -> Result<bool, VaultError> {
        let nonce = SecretToken::generate()?;
        let tmp = self
            .dir_path
            .join(format!(".rb-storage-key-{}.tmp", &nonce.as_str()[..16]));
        let dest = self.dir_path.join(final_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Io(e));
        }
        drop(f);

        match fs::hard_link(&tmp, &dest) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Ok(false)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(VaultError::Io(e))
            }
        }
    }

    /// Descriptor-pinned atomic replacement (`openat` `0600` temp + `sync_all` + `renameat` + dir `fsync`).
    #[cfg(unix)]
    pub(crate) fn write_atomic_replace(
        &self,
        final_name: &str,
        bytes: &[u8],
    ) -> Result<(), VaultError> {
        let cfinal = c_filename(final_name)?;
        let nonce = SecretToken::generate()?;
        let tmp_name = format!(".rb-storage-tmp-{}.tmp", &nonce.as_str()[..16]);
        let ctmp = c_filename(&tmp_name)?;

        let fd = unsafe {
            libc::openat(
                self.dir_fd.as_raw_fd(),
                ctmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(VaultError::Io(io::Error::last_os_error()));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            let err = io::Error::last_os_error();
            drop(f);
            unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), ctmp.as_ptr(), 0) };
            return Err(VaultError::Io(err));
        }
        let (dev, ino) = (st.st_dev as u64, st.st_ino as u64);

        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            safe_unlinkat_if_same_inode(self.dir_fd.as_raw_fd(), &ctmp, dev, ino);
            return Err(VaultError::Io(e));
        }
        drop(f);

        let rc = unsafe {
            libc::renameat(
                self.dir_fd.as_raw_fd(),
                ctmp.as_ptr(),
                self.dir_fd.as_raw_fd(),
                cfinal.as_ptr(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            safe_unlinkat_if_same_inode(self.dir_fd.as_raw_fd(), &ctmp, dev, ino);
            return Err(VaultError::Io(err));
        }
        fsync_dir_fd(&self.dir_fd)
    }

    #[cfg(not(unix))]
    pub(crate) fn write_atomic_replace(
        &self,
        final_name: &str,
        bytes: &[u8],
    ) -> Result<(), VaultError> {
        let nonce = SecretToken::generate()?;
        let tmp = self
            .dir_path
            .join(format!(".rb-storage-tmp-{}.tmp", &nonce.as_str()[..16]));
        let dest = self.dir_path.join(final_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Io(e));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Io(e));
        }
        Ok(())
    }
}

pub(crate) fn profile_binding_string(profile: &ProfileHandle) -> String {
    format!("{:?}:{}", profile.kind(), profile.data_dir().display())
}

fn build_record_aad(
    profile_binding: &str,
    origin: &str,
    entry_id: &str,
    username: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        48 + profile_binding.len() + origin.len() + entry_id.len() + username.len(),
    );
    aad.extend_from_slice(b"rb-vault-aead-v1:");
    aad.extend_from_slice(&VAULT_VERSION.to_le_bytes());
    aad.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    aad.extend_from_slice(profile_binding.as_bytes());
    aad.extend_from_slice(&(origin.len() as u64).to_le_bytes());
    aad.extend_from_slice(origin.as_bytes());
    aad.extend_from_slice(&(entry_id.len() as u64).to_le_bytes());
    aad.extend_from_slice(entry_id.as_bytes());
    aad.extend_from_slice(&(username.len() as u64).to_le_bytes());
    aad.extend_from_slice(username.as_bytes());
    aad
}

fn compute_envelope_hmac(
    mac_key: &[u8; 32],
    version: u32,
    profile_binding: &str,
    salt_hex: &str,
    records: &BTreeMap<String, EncryptedRecord>,
) -> String {
    let records_json = serde_json::to_vec(records).expect("records serializable");
    let mut payload =
        Vec::with_capacity(32 + profile_binding.len() + salt_hex.len() + records_json.len());
    payload.extend_from_slice(b"rb-vault-envelope-hmac-v1:");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    payload.extend_from_slice(profile_binding.as_bytes());
    payload.extend_from_slice(&(salt_hex.len() as u64).to_le_bytes());
    payload.extend_from_slice(salt_hex.as_bytes());
    payload.extend_from_slice(&records_json);
    hmac_sha256_hex(mac_key, &payload)
}

fn load_and_verify_envelope(
    dir: &PinnedProfileDir,
    profile: &ProfileHandle,
    master_key: &MasterKey,
) -> Result<([u8; 32], BTreeMap<String, EncryptedRecord>), VaultError> {
    let binding = profile_binding_string(profile);
    let Some(f) = dir.open_regular_read(VAULT_FILE_NAME, false)? else {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::RngFailed)?;
        return Ok((salt, BTreeMap::new()));
    };
    let mut raw = Vec::new();
    f.take(MAX_VAULT_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::QuotaExceeded);
    }
    let env: VaultEnvelope =
        serde_json::from_slice(&raw).map_err(|_| VaultError::MalformedStorageFormat)?;
    if env.version != VAULT_VERSION {
        return Err(VaultError::UnsupportedVersion(env.version));
    }
    if env.records.len() > MAX_VAULT_ENTRIES {
        return Err(VaultError::QuotaExceeded);
    }
    if env.profile_binding != binding {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let salt_vec = hex::decode(&env.salt_hex).map_err(|_| VaultError::IntegrityCheckFailed)?;
    if salt_vec.len() != 32 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&salt_vec);
    let mac_key = master_key.derive_subkey(&salt, b"rb-storage-vault-envelope-hmac-v1");
    let expected_mac =
        compute_envelope_hmac(&mac_key, env.version, &binding, &env.salt_hex, &env.records);
    if !ct_eq(
        expected_mac.as_bytes(),
        env.envelope_hmac_sha256_hex.as_bytes(),
    ) {
        return Err(VaultError::IntegrityCheckFailed);
    }
    Ok((salt, env.records))
}

/// Human-profile-only encrypted credential vault using `XChaCha20-Poly1305` + `HKDF-SHA256` + `HMAC-SHA256`.
pub struct CredentialVault {
    profile: ProfileHandle,
    master_key: MasterKey,
}

impl CredentialVault {
    /// Open or initialize the encrypted vault for a `ProfileKind::Human` profile.
    pub fn open(
        profile: ProfileHandle,
        provider: &dyn MasterKeyProvider,
    ) -> Result<Self, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;
        let master_key = provider.load_or_create(&profile)?;
        let vault = Self {
            profile,
            master_key,
        };
        let dir = PinnedProfileDir::open(&vault.profile)?;
        let _lock = dir.acquire_lock(VAULT_LOCK_NAME)?;
        let _ = load_and_verify_envelope(&dir, &vault.profile, &vault.master_key)?;
        Ok(vault)
    }

    /// Genuinely read-only inspection returning the authenticated credential count without
    /// creating directories, keyfiles, lockfiles, or decrypting secrets.
    pub fn inspect_readonly_count(
        profile: &ProfileHandle,
        provider: &dyn MasterKeyProvider,
    ) -> Result<usize, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        let dir = PinnedProfileDir::open(profile)?;
        let Some(f) = dir.open_regular_read(VAULT_FILE_NAME, false)? else {
            return Ok(0);
        };
        drop(f);
        let Some(master_key) = provider.load_existing(profile)? else {
            return Err(VaultError::IntegrityCheckFailed);
        };
        let (_, records) = load_and_verify_envelope(&dir, profile, &master_key)?;
        Ok(records.len())
    }

    fn persist_envelope_locked(
        &self,
        dir: &PinnedProfileDir,
        salt: &[u8; 32],
        records: &BTreeMap<String, EncryptedRecord>,
    ) -> Result<(), VaultError> {
        if records.len() > MAX_VAULT_ENTRIES {
            return Err(VaultError::QuotaExceeded);
        }
        let binding = profile_binding_string(&self.profile);
        let salt_hex = hex::encode(salt);
        let mac_key = self
            .master_key
            .derive_subkey(salt, b"rb-storage-vault-envelope-hmac-v1");
        let envelope_hmac_sha256_hex =
            compute_envelope_hmac(&mac_key, VAULT_VERSION, &binding, &salt_hex, records);
        let env = VaultEnvelope {
            version: VAULT_VERSION,
            profile_binding: binding,
            salt_hex,
            records: records.clone(),
            envelope_hmac_sha256_hex,
        };
        let bytes =
            serde_json::to_vec_pretty(&env).map_err(|_| VaultError::MalformedStorageFormat)?;
        if (bytes.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        dir.write_atomic_replace(VAULT_FILE_NAME, &bytes)
    }

    /// Encrypt and persist a credential strictly bound to `(profile, origin, username)`.
    /// Preserves exact `username` bytes (no silent trimming) and checks for `entry_id` collision.
    pub fn put(
        &self,
        origin: &OriginKey,
        username: &str,
        secret: &StoredSecret,
    ) -> Result<CredentialMetadata, VaultError> {
        if username.is_empty()
            || username.len() > 256
            || username.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(VaultError::InvalidCredential(
                "username must be 1..=256 printable bytes",
            ));
        }

        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(VAULT_LOCK_NAME)?;
        let (salt, mut records) = load_and_verify_envelope(&dir, &self.profile, &self.master_key)?;

        // Deterministic composite key per (origin, exact username) with explicit collision verification.
        let mut id_hasher = sha2::Sha256::new();
        use sha2::Digest as _;
        id_hasher.update(origin.as_str().as_bytes());
        id_hasher.update(b"\0");
        id_hasher.update(username.as_bytes());
        let entry_id = hex::encode(&id_hasher.finalize()[..16]);

        if let Some(existing) = records.get(&entry_id) {
            if existing.origin != origin.as_str() || existing.username != username {
                return Err(VaultError::IntegrityCheckFailed);
            }
        } else if records.len() >= MAX_VAULT_ENTRIES {
            return Err(VaultError::QuotaExceeded);
        }

        let binding = profile_binding_string(&self.profile);
        let aad = build_record_aad(&binding, origin.as_str(), &entry_id, username);
        let aead_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-vault-xchacha20poly1305-v1");
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());

        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes).map_err(|_| VaultError::RngFailed)?;
        let nonce = XNonce::from(nonce_bytes);

        let pt_struct = PlaintextPayload {
            username: username.to_string(),
            secret: secret.expose().to_string(),
        };
        let pt_bytes = Zeroizing::new(
            serde_json::to_vec(&pt_struct).map_err(|_| VaultError::MalformedStorageFormat)?,
        );
        drop(pt_struct);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &pt_bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::IntegrityCheckFailed)?;
        drop(pt_bytes);

        let rec = EncryptedRecord {
            entry_id: entry_id.clone(),
            origin: origin.as_str().to_string(),
            username: username.to_string(),
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        };
        records.insert(entry_id.clone(), rec);
        self.persist_envelope_locked(&dir, &salt, &records)?;

        Ok(CredentialMetadata {
            entry_id,
            origin: origin.as_str().to_string(),
            username: username.to_string(),
        })
    }

    /// Retrieve and decrypt ALL credentials matching the EXACT WHATWG `origin` `(scheme, host, port)`.
    /// NEVER matches subdomains, trailing-dot variants, different ports, or `http://` vs `https://`.
    pub fn get_for_exact_origin(
        &self,
        origin: &OriginKey,
    ) -> Result<Vec<DecryptedCredential>, VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(VAULT_LOCK_NAME)?;
        let (salt, records) = load_and_verify_envelope(&dir, &self.profile, &self.master_key)?;
        let binding = profile_binding_string(&self.profile);
        let aead_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-vault-xchacha20poly1305-v1");
        let cipher = XChaCha20Poly1305::new((&*aead_key).into());

        let mut out = Vec::new();
        for rec in records.values() {
            if rec.origin != origin.as_str() {
                continue;
            }
            let nonce_vec = base64::engine::general_purpose::STANDARD
                .decode(&rec.nonce_b64)
                .map_err(|_| VaultError::IntegrityCheckFailed)?;
            if nonce_vec.len() != 24 {
                return Err(VaultError::IntegrityCheckFailed);
            }
            let mut nonce_arr = [0u8; 24];
            nonce_arr.copy_from_slice(&nonce_vec);
            let ct = base64::engine::general_purpose::STANDARD
                .decode(&rec.ciphertext_b64)
                .map_err(|_| VaultError::IntegrityCheckFailed)?;
            let aad = build_record_aad(&binding, &rec.origin, &rec.entry_id, &rec.username);
            let pt = Zeroizing::new(
                cipher
                    .decrypt(
                        &XNonce::from(nonce_arr),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| VaultError::IntegrityCheckFailed)?,
            );
            let parsed: PlaintextPayload =
                serde_json::from_slice(&pt).map_err(|_| VaultError::MalformedStorageFormat)?;
            drop(pt);
            if parsed.username != rec.username {
                return Err(VaultError::IntegrityCheckFailed);
            }
            out.push(DecryptedCredential {
                entry_id: rec.entry_id.clone(),
                origin: rec.origin.clone(),
                username: parsed.username.clone(),
                secret: StoredSecret::new(parsed.secret.clone())?,
            });
        }
        Ok(out)
    }

    /// List non-secret metadata across all stored credentials (never decrypts secrets).
    pub fn list_metadata(&self) -> Result<Vec<CredentialMetadata>, VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(VAULT_LOCK_NAME)?;
        let (_, records) = load_and_verify_envelope(&dir, &self.profile, &self.master_key)?;
        Ok(records
            .values()
            .map(|r| CredentialMetadata {
                entry_id: r.entry_id.clone(),
                origin: r.origin.clone(),
                username: r.username.clone(),
            })
            .collect())
    }

    /// Delete all credentials bound to `origin`.
    pub fn clear_origin(&self, origin: &OriginKey) -> Result<usize, VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(VAULT_LOCK_NAME)?;
        let (salt, mut records) = load_and_verify_envelope(&dir, &self.profile, &self.master_key)?;
        let before = records.len();
        records.retain(|_, r| r.origin != origin.as_str());
        let removed = before - records.len();
        if removed > 0 {
            self.persist_envelope_locked(&dir, &salt, &records)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;
    use std::fs;

    #[test]
    fn enforces_human_only_exact_whatwg_origin_aead_and_envelope_integrity() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        // 1. Agent & Ephemeral profiles strictly forbidden from credential vault
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot1").unwrap();
        assert!(matches!(
            CredentialVault::open(agent, &ProfileKeyFileProvider),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
        let eph = mgr.open_or_create(ProfileKind::Ephemeral, "s1").unwrap();
        assert!(matches!(
            CredentialVault::open(eph, &ProfileKeyFileProvider),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Ephemeral))
        ));

        // 2. WHATWG exact origin: trailing dot is a DISTINCT browser origin (M1)!
        let human = mgr.open_or_create(ProfileKind::Human, "primary").unwrap();
        let vault = CredentialVault::open(human.clone(), &ProfileKeyFileProvider).unwrap();
        let bank_origin = OriginKey::parse_https("https://BANK.example/login?foo=bar").unwrap();
        let bank_dot_origin = OriginKey::parse_https("https://BANK.example./login").unwrap();
        assert_eq!(bank_origin.as_str(), "https://bank.example:443");
        assert_eq!(bank_dot_origin.as_str(), "https://bank.example.:443");
        assert_ne!(bank_origin, bank_dot_origin);

        // HTTP & userinfo rejected WITHOUT echoing raw URL secrets in error display (M8)!
        let err = OriginKey::parse_https("https://alice:topsecret@bank.example/login?k=secret99")
            .unwrap_err();
        let err_str = err.to_string();
        assert!(!err_str.contains("topsecret"));
        assert!(!err_str.contains("secret99"));
        assert!(matches!(
            OriginKey::parse_https("http://bank.example/login"),
            Err(VaultError::InvalidOrigin(_))
        ));

        // Validated OriginKey deserialization rejects HTTP & arbitrary strings (M2)!
        assert!(serde_json::from_str::<OriginKey>(r#""http://127.0.0.1:8080""#).is_err());
        assert!(serde_json::from_str::<OriginKey>(r#""http://bank.example""#).is_err());
        assert!(
            serde_json::from_str::<OriginKey>(r#"{"canonical":"http://evil.example:80"}"#).is_err()
        );
        let deser = serde_json::from_str::<OriginKey>(r#""https://bank.example/path""#).unwrap();
        assert_eq!(deser, bank_origin);

        let secret = StoredSecret::new("s3cr3t-passphrase!").unwrap();
        assert_eq!(format!("{secret:?}"), "StoredSecret(<redacted>)");
        vault.put(&bank_origin, "alice", &secret).unwrap();
        // Whitespace-distinct usernames are NOT silently merged (m4)!
        vault.put(&bank_origin, " alice", &secret).unwrap();

        // 3. Plaintext secret MUST NOT appear on disk!
        let disk_text =
            fs::read_to_string(human.data_dir().join("credentials.vault.json")).unwrap();
        assert!(!disk_text.contains("s3cr3t-passphrase!"));

        // 4. Exact origin match succeeds; trailing dot, subdomain, and different port return empty!
        let got = vault.get_for_exact_origin(&bank_origin).unwrap();
        assert_eq!(got.len(), 2);
        assert!(
            vault
                .get_for_exact_origin(&bank_dot_origin)
                .unwrap()
                .is_empty()
        );

        let sub = OriginKey::parse_https("https://evil.bank.example/").unwrap();
        assert!(vault.get_for_exact_origin(&sub).unwrap().is_empty());
        let port = OriginKey::parse_https("https://bank.example:8443/").unwrap();
        assert!(vault.get_for_exact_origin(&port).unwrap().is_empty());

        // Read-only count matches without modifying files
        assert_eq!(
            CredentialVault::inspect_readonly_count(&human, &ProfileKeyFileProvider).unwrap(),
            2
        );

        // 5. Tampering with vault file fails HMAC/AEAD!
        let vault_path = human.data_dir().join("credentials.vault.json");
        let tampered = disk_text.replace("https://bank.example:443", "https://evil.example:443");
        fs::write(&vault_path, tampered).unwrap();
        assert!(matches!(
            vault.get_for_exact_origin(&bank_origin),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_weak_master_key_permissions_and_oversized_keyfile() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "keycheck").unwrap();
        let _vault = CredentialVault::open(human.clone(), &ProfileKeyFileProvider).unwrap();
        let key_path = human.data_dir().join("storage.master.key");

        // Group/world-readable keyfile MUST be rejected (M4)
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ProfileKeyFileProvider.load_existing(&human),
            Err(VaultError::IntegrityCheckFailed)
        ));

        // Restore 0600, append trailing byte -> exact length check rejects (M5)
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut bytes = fs::read(&key_path).unwrap();
        assert_eq!(bytes.len(), 64);
        bytes.push(b'\n');
        fs::write(&key_path, &bytes).unwrap();
        assert!(matches!(
            ProfileKeyFileProvider.load_existing(&human),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }
}
