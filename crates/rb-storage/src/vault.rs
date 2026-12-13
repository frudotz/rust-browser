//! Per-profile `XChaCha20-Poly1305` AEAD credential vault with `HKDF-SHA256` subkey derivation,
//! canonical AAD binding, exact-origin `(scheme, host, port)` isolation, full-envelope HMAC-SHA256
//! anti-truncation authentication, `File::lock()` serialization, and zeroized secret handling.

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rb_core::crypto::{CryptoError, SecretToken, ct_eq, hmac_sha256_hex};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const VAULT_VERSION: u32 = 1;
pub const MAX_VAULT_ENTRIES: usize = 4096;
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
pub const MAX_SECRET_BYTES: usize = 16 * 1024; // 16 KiB per credential payload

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
    #[error("invalid or disallowed credential origin `{0}`")]
    InvalidOrigin(String),
    #[error("invalid credential username or secret: {0}")]
    InvalidCredential(String),
    #[error(
        "vault entry limit ({MAX_VAULT_ENTRIES}) or file size limit ({MAX_VAULT_FILE_BYTES}) exceeded"
    )]
    QuotaExceeded,
    #[error("unsupported vault schema version {0}")]
    UnsupportedVersion(u32),
    #[error("vault integrity, HMAC, or AEAD authentication failed")]
    IntegrityCheckFailed,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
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

    pub fn from_hex_str(hex_str: &str) -> Result<Self, VaultError> {
        let trimmed = hex_str.trim();
        let decoded = hex::decode(trimmed).map_err(|_| VaultError::IntegrityCheckFailed)?;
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

    /// Derive a domain-separated 256-bit subkey via RFC 5869 `HKDF-SHA256`.
    pub(crate) fn derive_subkey(&self, salt: &[u8; 32], info: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(salt), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(info, &mut okm)
            .expect("32-byte HKDF-SHA256 output is always valid");
        okm
    }
}

/// Abstraction for profile master key storage (OS Keychain / hardened `0600` keyfile / ephemeral).
pub trait MasterKeyProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError>;
}

/// Hardened `0600` `O_CREAT | O_EXCL | O_NOFOLLOW` per-profile master key file provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProfileKeyFileProvider;

impl MasterKeyProvider for ProfileKeyFileProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        let _lock = StorageLockGuard::acquire(profile, ".storage.masterkey.lock")?;
        let key_path = profile.data_dir().join("storage.master.key");
        let fresh = MasterKey::generate()?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&key_path) {
            Ok(mut f) => {
                let mut hex_buf = hex::encode(fresh.as_bytes());
                let res = f.write_all(hex_buf.as_bytes()).and_then(|()| f.sync_all());
                hex_buf.zeroize();
                res?;
                Ok(fresh)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let f = open_regular_nofollow(&key_path)?;
                let mut raw = String::new();
                f.take(128).read_to_string(&mut raw)?;
                let parsed = MasterKey::from_hex_str(&raw);
                raw.zeroize();
                parsed
            }
            Err(e) => Err(VaultError::Io(e)),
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
            return Err(VaultError::InvalidCredential(format!(
                "secret length must be 1..={MAX_SECRET_BYTES} bytes"
            )));
        }
        Ok(Self(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Canonical exact origin `(scheme, host, port)` enforcing strict origin isolation for credentials.
/// HTTPS is required by default; HTTP credentials are NEVER stored or autofilled across HTTPS origins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OriginKey {
    canonical: String,
}

impl OriginKey {
    /// Parse a strict `https://` origin (rejecting `http://`, `file://`, userinfo, and control chars).
    pub fn parse_https(raw_url: &str) -> Result<Self, VaultError> {
        Self::parse_inner(raw_url, false)
    }

    /// Parse an origin allowing `http://` ONLY on loopback (`127.0.0.1` / `[::1]` / `localhost`) for dev/tests.
    pub fn parse_allowing_loopback_http(raw_url: &str) -> Result<Self, VaultError> {
        Self::parse_inner(raw_url, true)
    }

    fn parse_inner(raw_url: &str, allow_loopback_http: bool) -> Result<Self, VaultError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(VaultError::InvalidOrigin(raw_url.to_string()));
        }
        let parsed =
            Url::parse(trimmed).map_err(|_| VaultError::InvalidOrigin(raw_url.to_string()))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(VaultError::InvalidOrigin(raw_url.to_string()));
        }
        let Some(host_str) = parsed.host_str() else {
            return Err(VaultError::InvalidOrigin(raw_url.to_string()));
        };
        let host = host_str.trim_end_matches('.').to_ascii_lowercase();
        let scheme = parsed.scheme();
        match scheme {
            "https" => {}
            "http"
                if allow_loopback_http
                    && matches!(host.as_str(), "127.0.0.1" | "[::1]" | "::1" | "localhost") => {}
            _ => return Err(VaultError::InvalidOrigin(raw_url.to_string())),
        }
        let Some(port) = parsed.port_or_known_default() else {
            return Err(VaultError::InvalidOrigin(raw_url.to_string()));
        };
        Ok(Self {
            canonical: format!("{scheme}://{host}:{port}"),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

impl StorageLockGuard {
    pub(crate) fn acquire(profile: &ProfileHandle, lock_name: &str) -> Result<Self, VaultError> {
        profile.verify_directory_identity()?;
        let lock_path = profile.data_dir().join(lock_name);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&lock_path)?;
        if !file.metadata()?.is_file() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        file.lock()?;
        Ok(Self { _file: file })
    }
}

pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, VaultError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let md = file.metadata()?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(VaultError::IntegrityCheckFailed);
    }
    Ok(file)
}

pub(crate) fn write_file_atomic_0600(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = dest.parent().ok_or_else(|| {
        VaultError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing parent directory",
        ))
    })?;
    let nonce = SecretToken::generate()?;
    let tmp = parent.join(format!(".rb-storage-tmp-{}.tmp", &nonce.as_str()[..16]));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(e));
    }
    Ok(())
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

/// Human-profile-only encrypted credential vault using XChaCha20-Poly1305 + HKDF-SHA256 + HMAC-SHA256.
pub struct CredentialVault {
    profile: ProfileHandle,
    vault_path: PathBuf,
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
        let vault_path = profile.data_dir().join("credentials.vault.json");
        let vault = Self {
            profile,
            vault_path,
            master_key,
        };
        // Verify existing vault integrity on open (if present).
        let _lock = StorageLockGuard::acquire(&vault.profile, ".credentials.vault.lock")?;
        let _ = vault.load_envelope_locked()?;
        Ok(vault)
    }

    fn load_envelope_locked(
        &self,
    ) -> Result<([u8; 32], BTreeMap<String, EncryptedRecord>), VaultError> {
        let binding = profile_binding_string(&self.profile);
        match fs::symlink_metadata(&self.vault_path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(VaultError::IntegrityCheckFailed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut salt = [0u8; 32];
                getrandom::fill(&mut salt).map_err(|_| VaultError::RngFailed)?;
                return Ok((salt, BTreeMap::new()));
            }
            Err(e) => return Err(VaultError::Io(e)),
        }
        let f = open_regular_nofollow(&self.vault_path)?;
        let mut raw = Vec::new();
        f.take(MAX_VAULT_FILE_BYTES + 1).read_to_end(&mut raw)?;
        if (raw.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        let env: VaultEnvelope = serde_json::from_slice(&raw)?;
        if env.version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion(env.version));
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
        let mut mac_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-vault-envelope-hmac-v1");
        let expected_mac =
            compute_envelope_hmac(&mac_key, env.version, &binding, &env.salt_hex, &env.records);
        mac_key.zeroize();
        if !ct_eq(
            expected_mac.as_bytes(),
            env.envelope_hmac_sha256_hex.as_bytes(),
        ) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok((salt, env.records))
    }

    fn persist_envelope_locked(
        &self,
        salt: &[u8; 32],
        records: &BTreeMap<String, EncryptedRecord>,
    ) -> Result<(), VaultError> {
        self.profile.verify_directory_identity()?;
        if records.len() > MAX_VAULT_ENTRIES {
            return Err(VaultError::QuotaExceeded);
        }
        let binding = profile_binding_string(&self.profile);
        let salt_hex = hex::encode(salt);
        let mut mac_key = self
            .master_key
            .derive_subkey(salt, b"rb-storage-vault-envelope-hmac-v1");
        let envelope_hmac_sha256_hex =
            compute_envelope_hmac(&mac_key, VAULT_VERSION, &binding, &salt_hex, records);
        mac_key.zeroize();
        let env = VaultEnvelope {
            version: VAULT_VERSION,
            profile_binding: binding,
            salt_hex,
            records: records.clone(),
            envelope_hmac_sha256_hex,
        };
        let bytes = serde_json::to_vec_pretty(&env)?;
        if (bytes.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        write_file_atomic_0600(&self.vault_path, &bytes)
    }

    /// Encrypt and persist a credential strictly bound to `(profile, origin, username)`.
    pub fn put(
        &self,
        origin: &OriginKey,
        username: &str,
        secret: &StoredSecret,
    ) -> Result<CredentialMetadata, VaultError> {
        let user_trimmed = username.trim();
        if user_trimmed.is_empty()
            || user_trimmed.len() > 256
            || user_trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(VaultError::InvalidCredential(
                "username must be 1..=256 printable bytes".into(),
            ));
        }

        let _lock = StorageLockGuard::acquire(&self.profile, ".credentials.vault.lock")?;
        let (salt, mut records) = self.load_envelope_locked()?;

        // Deterministic composite key per (origin, username) so updates replace cleanly without duplicates.
        let mut id_hasher = sha2::Sha256::new();
        use sha2::Digest as _;
        id_hasher.update(origin.as_str().as_bytes());
        id_hasher.update(b"\0");
        id_hasher.update(user_trimmed.as_bytes());
        let entry_id = hex::encode(&id_hasher.finalize()[..16]);

        if !records.contains_key(&entry_id) && records.len() >= MAX_VAULT_ENTRIES {
            return Err(VaultError::QuotaExceeded);
        }

        let binding = profile_binding_string(&self.profile);
        let aad = build_record_aad(&binding, origin.as_str(), &entry_id, user_trimmed);
        let mut aead_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-vault-xchacha20poly1305-v1");
        let cipher = XChaCha20Poly1305::new((&aead_key).into());
        aead_key.zeroize();

        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes).map_err(|_| VaultError::RngFailed)?;
        let nonce = XNonce::from(nonce_bytes);

        let pt_struct = PlaintextPayload {
            username: user_trimmed.to_string(),
            secret: secret.expose().to_string(),
        };
        let mut pt_bytes = serde_json::to_vec(&pt_struct)?;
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
        pt_bytes.zeroize();

        let rec = EncryptedRecord {
            entry_id: entry_id.clone(),
            origin: origin.as_str().to_string(),
            username: user_trimmed.to_string(),
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        };
        records.insert(entry_id.clone(), rec);
        self.persist_envelope_locked(&salt, &records)?;

        Ok(CredentialMetadata {
            entry_id,
            origin: origin.as_str().to_string(),
            username: user_trimmed.to_string(),
        })
    }

    /// Retrieve and decrypt ALL credentials matching the EXACT `origin` `(scheme, host, port)`.
    /// NEVER matches subdomains, different ports, or `http://` vs `https://`.
    pub fn get_for_exact_origin(
        &self,
        origin: &OriginKey,
    ) -> Result<Vec<DecryptedCredential>, VaultError> {
        let _lock = StorageLockGuard::acquire(&self.profile, ".credentials.vault.lock")?;
        let (salt, records) = self.load_envelope_locked()?;
        let binding = profile_binding_string(&self.profile);
        let mut aead_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-vault-xchacha20poly1305-v1");
        let cipher = XChaCha20Poly1305::new((&aead_key).into());
        aead_key.zeroize();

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
            let mut pt = cipher
                .decrypt(
                    &XNonce::from(nonce_arr),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::IntegrityCheckFailed)?;
            let parsed: PlaintextPayload = serde_json::from_slice(&pt)?;
            pt.zeroize();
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
        let _lock = StorageLockGuard::acquire(&self.profile, ".credentials.vault.lock")?;
        let (_, records) = self.load_envelope_locked()?;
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
        let _lock = StorageLockGuard::acquire(&self.profile, ".credentials.vault.lock")?;
        let (salt, mut records) = self.load_envelope_locked()?;
        let before = records.len();
        records.retain(|_, r| r.origin != origin.as_str());
        let removed = before - records.len();
        if removed > 0 {
            self.persist_envelope_locked(&salt, &records)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;

    #[test]
    fn enforces_human_only_exact_origin_aead_and_envelope_integrity() {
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

        // 2. Store credential for https://bank.example/login
        let human = mgr.open_or_create(ProfileKind::Human, "primary").unwrap();
        let vault = CredentialVault::open(human.clone(), &ProfileKeyFileProvider).unwrap();
        let bank_origin = OriginKey::parse_https("https://BANK.example./login?foo=bar").unwrap();
        assert_eq!(bank_origin.as_str(), "https://bank.example:443");

        // HTTP non-loopback origin strictly rejected!
        assert!(matches!(
            OriginKey::parse_https("http://bank.example/login"),
            Err(VaultError::InvalidOrigin(_))
        ));

        let secret = StoredSecret::new("s3cr3t-passphrase!").unwrap();
        assert_eq!(format!("{secret:?}"), "StoredSecret(<redacted>)");
        vault.put(&bank_origin, "alice", &secret).unwrap();

        // 3. Plaintext secret MUST NOT appear on disk!
        let disk_text =
            fs::read_to_string(human.data_dir().join("credentials.vault.json")).unwrap();
        assert!(!disk_text.contains("s3cr3t-passphrase!"));

        // 4. Exact origin match succeeds; subdomain or different port returns empty!
        let got = vault.get_for_exact_origin(&bank_origin).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].username, "alice");
        assert_eq!(got[0].secret.expose(), "s3cr3t-passphrase!");

        let sub = OriginKey::parse_https("https://evil.bank.example/").unwrap();
        assert!(vault.get_for_exact_origin(&sub).unwrap().is_empty());
        let port = OriginKey::parse_https("https://bank.example:8443/").unwrap();
        assert!(vault.get_for_exact_origin(&port).unwrap().is_empty());

        // 5. Cross-profile transplant / tampering with vault file fails HMAC/AEAD!
        let vault_path = human.data_dir().join("credentials.vault.json");
        let tampered = disk_text.replace("https://bank.example:443", "https://evil.example:443");
        fs::write(&vault_path, tampered).unwrap();
        assert!(matches!(
            vault.get_for_exact_origin(&bank_origin),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }
}
