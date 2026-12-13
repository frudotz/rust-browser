//! Stage F TUF-inspired signed release & Chromium/CEF security update verifier (`rb-updater`):
//! - **Multi-key M-of-N threshold ECDSA P-256 verification** (`p256 0.14`, `sha2 0.11`) over a
//!   domain-separated, length-prefixed binary canonical payload (`"rb-updater-manifest-v1\0"`),
//!   enforcing canonical DER encoding, low-S non-malleability, and distinct pinned key IDs.
//! - **Anti-rollback enforcement:** strictly monotonic `manifest_epoch` and non-downgrading
//!   `(app_version, cef_chromium_major, cef_build)` against the installed release state.
//! - **Anti-freeze enforcement:** `expires_utc_secs` validation with bounded max manifest lifetime
//!   (90 days) and bounded future clock-skew tolerance (300 seconds).
//! - **Strict artifact URL & streaming integrity:** `https://`-only, no `blob:`/userinfo/query/fragment,
//!   SSRF-checked download URLs with optional host allowlist, plus bounded streaming SHA-256 + exact
//!   byte-length verification (`verify_artifact_stream`).
//!
//! ## Threat Model & Explicit Limitations
//! - Freeze-attack protection relies on the host clock (`now_utc_secs`); an attacker who controls
//!   both the network and local system clock can delay expiration detection.
//! - Local `InstalledReleaseState` anti-rollback enforcement requires the caller to persist and
//!   authenticate the installed epoch outside untrusted update channels (e.g., baked into the
//!   signed binary or verified build metadata).

use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use rb_core::crypto::ct_eq;
use rb_core::net_policy::NetworkPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;
use thiserror::Error;
use url::{Origin, Url};

pub const UPDATER_SCHEMA_VERSION: u32 = 1;
pub const MANIFEST_SIGNING_DOMAIN: &[u8] = b"rb-updater-manifest-v1\0";
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024; // 256 KiB
pub const MAX_SIGNATURES_PER_MANIFEST: usize = 16;
pub const MAX_ARTIFACTS_PER_MANIFEST: usize = 16;
pub const MAX_ADVISORY_CVES: usize = 32;
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const MAX_MANIFEST_LIFETIME_SECS: u64 = 90 * 24 * 60 * 60; // 90 days
pub const MAX_CLOCK_SKEW_SECS: u64 = 300; // 5 minutes
const STREAM_BUF_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("invalid update trust policy ({0})")]
    InvalidTrustPolicy(&'static str),
    #[error("update manifest exceeded size limit or is malformed")]
    MalformedManifest,
    #[error("unsupported update manifest schema version")]
    UnsupportedSchemaVersion,
    #[error("cryptographic signature threshold not met or invalid signature")]
    SignatureVerificationFailed,
    #[error("update manifest channel mismatch")]
    ChannelMismatch,
    #[error("update manifest is expired (freeze-attack protection)")]
    ManifestExpired,
    #[error("update manifest validity window or timestamp is invalid")]
    InvalidManifestWindow,
    #[error("update manifest rollback or version/CEF downgrade detected")]
    RollbackDetected,
    #[error("invalid or disallowed artifact metadata ({0})")]
    InvalidArtifact(&'static str),
    #[error("no release artifact available for requested target platform")]
    TargetPlatformMissing,
    #[error("artifact byte size mismatch")]
    ArtifactSizeMismatch,
    #[error("artifact SHA-256 digest mismatch")]
    ArtifactDigestMismatch,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl UpdateError {
    /// Stable redacted error category safe for CLI and telemetry output (never echoes untrusted values).
    pub fn redacted_category(&self) -> &'static str {
        match self {
            Self::InvalidTrustPolicy(_) => "invalid_trust_policy",
            Self::MalformedManifest => "malformed_manifest",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::SignatureVerificationFailed => "signature_verification_failed",
            Self::ChannelMismatch => "channel_mismatch",
            Self::ManifestExpired => "manifest_expired",
            Self::InvalidManifestWindow => "invalid_manifest_window",
            Self::RollbackDetected => "rollback_detected",
            Self::InvalidArtifact(_) => "invalid_artifact",
            Self::TargetPlatformMissing => "target_platform_missing",
            Self::ArtifactSizeMismatch => "artifact_size_mismatch",
            Self::ArtifactDigestMismatch => "artifact_digest_mismatch",
            Self::Io(_) => "io_error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseChannel {
    Stable,
    Beta,
    Nightly,
}

impl ReleaseChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Nightly => "nightly",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetPlatform {
    MacOsArm64,
    MacOsX8664,
    LinuxX8664,
    LinuxArm64,
    WindowsX8664,
}

impl TargetPlatform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MacOsArm64 => "macos-arm64",
            Self::MacOsX8664 => "macos-x86_64",
            Self::LinuxX8664 => "linux-x86_64",
            Self::LinuxArm64 => "linux-arm64",
            Self::WindowsX8664 => "windows-x86_64",
        }
    }

    pub fn current() -> Option<Self> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Some(Self::MacOsArm64)
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Some(Self::MacOsX8664)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            Some(Self::LinuxX8664)
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            Some(Self::LinuxArm64)
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            Some(Self::WindowsX8664)
        }
        #[cfg(not(any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64"),
        )))]
        {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemVerTuple {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAdvisory {
    pub cve_ids: Vec<String>,
    pub urgent_security_patch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifact {
    pub download_url: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifestPayload {
    pub schema_version: u32,
    pub channel: ReleaseChannel,
    pub manifest_epoch: u64,
    pub app_version: SemVerTuple,
    pub cef_chromium_major: u32,
    pub cef_build: u32,
    pub published_utc_secs: u64,
    pub expires_utc_secs: u64,
    #[serde(default)]
    pub security_advisory: Option<SecurityAdvisory>,
    pub artifacts: BTreeMap<TargetPlatform, ReleaseArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSignature {
    pub key_id: String,
    pub signature_der_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUpdateManifest {
    pub payload: UpdateManifestPayload,
    pub signatures: Vec<ManifestSignature>,
}

/// Locally installed release state used to enforce strict anti-rollback and CEF floor checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledReleaseState {
    pub manifest_epoch: u64,
    pub app_version: SemVerTuple,
    pub cef_chromium_major: u32,
    pub cef_build: u32,
}

/// Pinned M-of-N publisher trust policy for update verification.
#[derive(Debug, Clone)]
pub struct UpdateTrustPolicy {
    pub expected_channel: ReleaseChannel,
    /// Map of publisher `key_id` -> NIST P-256 SubjectPublicKeyInfo (SPKI) DER bytes.
    pub pinned_keys_spki_der: BTreeMap<String, Vec<u8>>,
    /// Minimum distinct pinned keys required to sign a valid manifest (`1 <= threshold <= pinned_keys.len()`).
    pub threshold: usize,
    /// Optional strict allowlist of permitted lowercase HTTPS download hosts.
    pub allowed_download_hosts: BTreeSet<String>,
    /// Allow `manifest_epoch == current.manifest_epoch` (false by default: strictly monotonic `>`).
    pub allow_same_epoch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUpdatePlan {
    pub payload: UpdateManifestPayload,
    pub verified_key_ids: Vec<String>,
    pub target_platform: TargetPlatform,
    pub target_artifact: ReleaseArtifact,
    pub urgent_security_patch: bool,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Compute the deterministic, domain-separated canonical binary transcript signed by publisher keys.
pub fn canonical_signing_bytes(payload: &UpdateManifestPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    out.extend_from_slice(&payload.schema_version.to_le_bytes());
    push_len_prefixed(&mut out, payload.channel.as_str().as_bytes());
    out.extend_from_slice(&payload.manifest_epoch.to_le_bytes());
    out.extend_from_slice(&payload.app_version.major.to_le_bytes());
    out.extend_from_slice(&payload.app_version.minor.to_le_bytes());
    out.extend_from_slice(&payload.app_version.patch.to_le_bytes());
    out.extend_from_slice(&payload.cef_chromium_major.to_le_bytes());
    out.extend_from_slice(&payload.cef_build.to_le_bytes());
    out.extend_from_slice(&payload.published_utc_secs.to_le_bytes());
    out.extend_from_slice(&payload.expires_utc_secs.to_le_bytes());
    match &payload.security_advisory {
        None => out.push(0),
        Some(adv) => {
            out.push(1);
            out.push(u8::from(adv.urgent_security_patch));
            out.extend_from_slice(&(adv.cve_ids.len() as u64).to_le_bytes());
            for cve in &adv.cve_ids {
                push_len_prefixed(&mut out, cve.as_bytes());
            }
        }
    }
    out.extend_from_slice(&(payload.artifacts.len() as u64).to_le_bytes());
    for (platform, artifact) in &payload.artifacts {
        push_len_prefixed(&mut out, platform.as_str().as_bytes());
        push_len_prefixed(&mut out, artifact.download_url.as_bytes());
        push_len_prefixed(&mut out, artifact.sha256_hex.as_bytes());
        out.extend_from_slice(&artifact.size_bytes.to_le_bytes());
    }
    out
}

fn validate_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_sha256_hex(hex_str: &str) -> bool {
    hex_str.len() == 64
        && hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_advisory(adv: &SecurityAdvisory) -> Result<(), UpdateError> {
    if adv.cve_ids.len() > MAX_ADVISORY_CVES {
        return Err(UpdateError::InvalidArtifact("too many advisory IDs"));
    }
    for cve in &adv.cve_ids {
        if cve.is_empty()
            || cve.len() > 32
            || !cve
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(UpdateError::InvalidArtifact("malformed advisory ID"));
        }
    }
    Ok(())
}

fn validate_artifact_url(
    raw_url: &str,
    allowed_hosts: &BTreeSet<String>,
) -> Result<(), UpdateError> {
    if raw_url.is_empty()
        || raw_url.len() > 2048
        || raw_url != raw_url.trim()
        || raw_url.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(UpdateError::InvalidArtifact("malformed download URL"));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|_| UpdateError::InvalidArtifact("unparseable download URL"))?;
    // Validate top-level scheme BEFORE extracting origin (blocks `blob:https://...` and `http://`).
    if parsed.scheme() != "https" {
        return Err(UpdateError::InvalidArtifact("download URL must use https"));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(UpdateError::InvalidArtifact(
            "download URL must not contain userinfo, query, or fragment",
        ));
    }
    let Origin::Tuple(scheme, host, _port) = parsed.origin() else {
        return Err(UpdateError::InvalidArtifact("opaque origin disallowed"));
    };
    if scheme != "https" {
        return Err(UpdateError::InvalidArtifact("origin scheme mismatch"));
    }
    // Enforce core SSRF/private-network host rejection.
    NetworkPolicy::default()
        .validate_url_syntax(raw_url)
        .map_err(|_| UpdateError::InvalidArtifact("download URL failed SSRF/network policy"))?;

    if !allowed_hosts.is_empty() {
        let host_str = host.to_string();
        if !allowed_hosts.contains(&host_str) {
            return Err(UpdateError::InvalidArtifact(
                "download host not in pinned allowlist",
            ));
        }
    }
    Ok(())
}

/// Cryptographically verify a parsed [`SignedUpdateManifest`] against pinned M-of-N ECDSA P-256
/// keys, channel, freeze-attack expiration window, anti-rollback epoch/version/CEF floors, and
/// strict artifact metadata rules.
pub fn verify_signed_manifest(
    manifest: &SignedUpdateManifest,
    policy: &UpdateTrustPolicy,
    current: &InstalledReleaseState,
    target_platform: TargetPlatform,
    now_utc_secs: u64,
) -> Result<VerifiedUpdatePlan, UpdateError> {
    if policy.pinned_keys_spki_der.is_empty()
        || policy.threshold == 0
        || policy.threshold > policy.pinned_keys_spki_der.len()
    {
        return Err(UpdateError::InvalidTrustPolicy(
            "threshold must be 1..=pinned_keys.len()",
        ));
    }
    let mut parsed_keys: BTreeMap<&str, P256VerifyingKey> = BTreeMap::new();
    for (kid, der) in &policy.pinned_keys_spki_der {
        if !validate_key_id(kid) {
            return Err(UpdateError::InvalidTrustPolicy("malformed pinned key_id"));
        }
        let vk = P256VerifyingKey::from_public_key_der(der)
            .map_err(|_| UpdateError::InvalidTrustPolicy("invalid P-256 SPKI DER key"))?;
        parsed_keys.insert(kid.as_str(), vk);
    }

    if manifest.payload.schema_version != UPDATER_SCHEMA_VERSION {
        return Err(UpdateError::UnsupportedSchemaVersion);
    }
    if manifest.signatures.is_empty() || manifest.signatures.len() > MAX_SIGNATURES_PER_MANIFEST {
        return Err(UpdateError::SignatureVerificationFailed);
    }

    // 1. Verify M-of-N distinct pinned P-256 signatures BEFORE trusting any manifest field.
    let canonical = canonical_signing_bytes(&manifest.payload);
    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verified_key_ids: Vec<String> = Vec::new();
    for sig_entry in &manifest.signatures {
        if !validate_key_id(&sig_entry.key_id) {
            return Err(UpdateError::SignatureVerificationFailed);
        }
        if !seen_key_ids.insert(sig_entry.key_id.as_str()) {
            // Never allow duplicate key_id entries to inflate or confuse threshold verification.
            return Err(UpdateError::SignatureVerificationFailed);
        }
        let Some(vk) = parsed_keys.get(sig_entry.key_id.as_str()) else {
            continue;
        };
        let raw_der = base64::engine::general_purpose::STANDARD
            .decode(&sig_entry.signature_der_b64)
            .map_err(|_| UpdateError::SignatureVerificationFailed)?;
        let sig = P256Signature::from_der(&raw_der)
            .map_err(|_| UpdateError::SignatureVerificationFailed)?;
        // Enforce strict canonical DER round-trip AND low-S non-malleability!
        if sig.to_der().as_bytes() != raw_der.as_slice() || sig.normalize_s() != sig {
            return Err(UpdateError::SignatureVerificationFailed);
        }
        vk.verify(&canonical, &sig)
            .map_err(|_| UpdateError::SignatureVerificationFailed)?;
        verified_key_ids.push(sig_entry.key_id.clone());
    }
    if verified_key_ids.len() < policy.threshold {
        return Err(UpdateError::SignatureVerificationFailed);
    }

    // 2. Enforce release channel match.
    if manifest.payload.channel != policy.expected_channel {
        return Err(UpdateError::ChannelMismatch);
    }

    // 3. Enforce freeze-attack expiration & bounded manifest validity window.
    let published = manifest.payload.published_utc_secs;
    let expires = manifest.payload.expires_utc_secs;
    if expires <= published || expires.saturating_sub(published) > MAX_MANIFEST_LIFETIME_SECS {
        return Err(UpdateError::InvalidManifestWindow);
    }
    if published > now_utc_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(UpdateError::InvalidManifestWindow);
    }
    if now_utc_secs > expires {
        return Err(UpdateError::ManifestExpired);
    }

    // 4. Enforce strict anti-rollback (epoch, app semver, and CEF/Chromium build floor).
    let epoch_ok = if policy.allow_same_epoch {
        manifest.payload.manifest_epoch >= current.manifest_epoch
    } else {
        manifest.payload.manifest_epoch > current.manifest_epoch
    };
    if !epoch_ok
        || manifest.payload.app_version < current.app_version
        || (
            manifest.payload.cef_chromium_major,
            manifest.payload.cef_build,
        ) < (current.cef_chromium_major, current.cef_build)
    {
        return Err(UpdateError::RollbackDetected);
    }

    // 5. Validate security advisory and ALL signed artifacts strictly.
    let urgent_security_patch = if let Some(ref adv) = manifest.payload.security_advisory {
        validate_advisory(adv)?;
        adv.urgent_security_patch
    } else {
        false
    };

    if manifest.payload.artifacts.is_empty()
        || manifest.payload.artifacts.len() > MAX_ARTIFACTS_PER_MANIFEST
    {
        return Err(UpdateError::InvalidArtifact("invalid artifact count"));
    }
    for artifact in manifest.payload.artifacts.values() {
        if artifact.size_bytes == 0 || artifact.size_bytes > MAX_ARTIFACT_BYTES {
            return Err(UpdateError::InvalidArtifact("artifact size out of range"));
        }
        if !validate_sha256_hex(&artifact.sha256_hex) {
            return Err(UpdateError::InvalidArtifact("invalid artifact sha256 hex"));
        }
        validate_artifact_url(&artifact.download_url, &policy.allowed_download_hosts)?;
    }

    let target_artifact = manifest
        .payload
        .artifacts
        .get(&target_platform)
        .cloned()
        .ok_or(UpdateError::TargetPlatformMissing)?;

    Ok(VerifiedUpdatePlan {
        payload: manifest.payload.clone(),
        verified_key_ids,
        target_platform,
        target_artifact,
        urgent_security_patch,
    })
}

/// Read (with size cap & no-follow check on Unix) and verify a JSON signed manifest file.
pub fn verify_signed_manifest_file(
    path: &Path,
    policy: &UpdateTrustPolicy,
    current: &InstalledReleaseState,
    target_platform: TargetPlatform,
    now_utc_secs: u64,
) -> Result<VerifiedUpdatePlan, UpdateError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let md = file.metadata()?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(UpdateError::MalformedManifest);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(UpdateError::MalformedManifest);
        }
    }
    let mut raw = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(UpdateError::MalformedManifest);
    }
    let manifest: SignedUpdateManifest =
        serde_json::from_slice(&raw).map_err(|_| UpdateError::MalformedManifest)?;
    verify_signed_manifest(&manifest, policy, current, target_platform, now_utc_secs)
}

/// Stream-verify an update artifact against the signed `size_bytes` and `sha256_hex` using
/// bounded memory and constant-time digest comparison (`ct_eq`).
pub fn verify_artifact_stream<R: Read>(
    artifact: &ReleaseArtifact,
    mut reader: R,
) -> Result<String, UpdateError> {
    if artifact.size_bytes == 0 || artifact.size_bytes > MAX_ARTIFACT_BYTES {
        return Err(UpdateError::InvalidArtifact("artifact size out of range"));
    }
    if !validate_sha256_hex(&artifact.sha256_hex) {
        return Err(UpdateError::InvalidArtifact("invalid artifact sha256 hex"));
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > artifact.size_bytes {
            return Err(UpdateError::ArtifactSizeMismatch);
        }
        hasher.update(&buf[..n]);
    }
    if total != artifact.size_bytes {
        return Err(UpdateError::ArtifactSizeMismatch);
    }
    let actual_hex = hex::encode(hasher.finalize());
    if !ct_eq(actual_hex.as_bytes(), artifact.sha256_hex.as_bytes()) {
        return Err(UpdateError::ArtifactDigestMismatch);
    }
    Ok(actual_hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::EncodePublicKey as _;

    fn keypair(seed_byte: u8) -> (SigningKey, Vec<u8>) {
        let mut raw = [0u8; 32];
        raw[0] = seed_byte;
        raw[31] = seed_byte.wrapping_mul(7).wrapping_add(1);
        let sk = SigningKey::from_bytes((&raw).into()).unwrap();
        let spki = sk
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        (sk, spki)
    }

    fn sign_payload(sk: &SigningKey, payload: &UpdateManifestPayload) -> String {
        let msg = canonical_signing_bytes(payload);
        let sig: P256Signature = sk.sign(&msg);
        let low_s = sig.normalize_s();
        base64::engine::general_purpose::STANDARD.encode(low_s.to_der().as_bytes())
    }

    fn sample_payload(artifact_bytes: &[u8]) -> UpdateManifestPayload {
        let digest = hex::encode(Sha256::digest(artifact_bytes));
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            TargetPlatform::MacOsArm64,
            ReleaseArtifact {
                download_url: "https://releases.rust-browser.example/v0.2.0/rb-macos-arm64.dmg"
                    .into(),
                sha256_hex: digest,
                size_bytes: artifact_bytes.len() as u64,
            },
        );
        UpdateManifestPayload {
            schema_version: UPDATER_SCHEMA_VERSION,
            channel: ReleaseChannel::Stable,
            manifest_epoch: 2,
            app_version: SemVerTuple {
                major: 0,
                minor: 2,
                patch: 0,
            },
            cef_chromium_major: 158,
            cef_build: 8127,
            published_utc_secs: 1_797_100_000,
            expires_utc_secs: 1_797_100_000 + 14 * 86_400,
            security_advisory: Some(SecurityAdvisory {
                cve_ids: vec!["CVE-2026-0001".into()],
                urgent_security_patch: true,
            }),
            artifacts,
        }
    }

    #[test]
    fn enforces_2_of_3_p256_threshold_anti_rollback_freeze_and_streaming_artifact_digest() {
        let (sk1, pk1) = keypair(11);
        let (sk2, pk2) = keypair(22);
        let (_sk3, pk3) = keypair(33);

        let mut pinned = BTreeMap::new();
        pinned.insert("rel-key-1".into(), pk1);
        pinned.insert("rel-key-2".into(), pk2);
        pinned.insert("rel-key-3".into(), pk3);
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts.insert("releases.rust-browser.example".into());

        let policy = UpdateTrustPolicy {
            expected_channel: ReleaseChannel::Stable,
            pinned_keys_spki_der: pinned,
            threshold: 2,
            allowed_download_hosts: allowed_hosts,
            allow_same_epoch: false,
        };
        let current = InstalledReleaseState {
            manifest_epoch: 1,
            app_version: SemVerTuple {
                major: 0,
                minor: 1,
                patch: 0,
            },
            cef_chromium_major: 158,
            cef_build: 8120,
        };

        let bundle = b"signed-dmg-payload-bytes-0123456789";
        let payload = sample_payload(bundle);
        let sig1 = ManifestSignature {
            key_id: "rel-key-1".into(),
            signature_der_b64: sign_payload(&sk1, &payload),
        };
        let sig2 = ManifestSignature {
            key_id: "rel-key-2".into(),
            signature_der_b64: sign_payload(&sk2, &payload),
        };
        let now = payload.published_utc_secs + 60;

        // 1. Valid 2-of-3 manifest passes + streaming artifact digest passes!
        let valid = SignedUpdateManifest {
            payload: payload.clone(),
            signatures: vec![sig1.clone(), sig2.clone()],
        };
        let plan =
            verify_signed_manifest(&valid, &policy, &current, TargetPlatform::MacOsArm64, now)
                .unwrap();
        assert!(plan.urgent_security_patch);
        assert_eq!(plan.verified_key_ids, vec!["rel-key-1", "rel-key-2"]);
        verify_artifact_stream(&plan.target_artifact, io::Cursor::new(bundle)).unwrap();

        // Tampered artifact stream fails digest check; truncated fails size check!
        assert!(matches!(
            verify_artifact_stream(&plan.target_artifact, io::Cursor::new(&bundle[..10])),
            Err(UpdateError::ArtifactSizeMismatch)
        ));
        let mut bad_bundle = bundle.to_vec();
        bad_bundle[0] ^= 0xFF;
        assert!(matches!(
            verify_artifact_stream(&plan.target_artifact, io::Cursor::new(&bad_bundle)),
            Err(UpdateError::ArtifactDigestMismatch)
        ));

        // 2. Duplicate key_id MUST NOT satisfy 2-of-3 threshold!
        let dup_key = SignedUpdateManifest {
            payload: payload.clone(),
            signatures: vec![sig1.clone(), sig1.clone()],
        };
        assert!(matches!(
            verify_signed_manifest(&dup_key, &policy, &current, TargetPlatform::MacOsArm64, now),
            Err(UpdateError::SignatureVerificationFailed)
        ));

        // 3. Single valid signature fails 2-of-3 threshold!
        let single_sig = SignedUpdateManifest {
            payload: payload.clone(),
            signatures: vec![sig1],
        };
        assert!(matches!(
            verify_signed_manifest(
                &single_sig,
                &policy,
                &current,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::SignatureVerificationFailed)
        ));

        // 4. Expired manifest rejected (freeze attack)!
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &policy,
                &current,
                TargetPlatform::MacOsArm64,
                payload.expires_utc_secs + 1
            ),
            Err(UpdateError::ManifestExpired)
        ));

        // 5. Rollback (same epoch or CEF downgrade) rejected!
        let newer_installed = InstalledReleaseState {
            manifest_epoch: 2,
            ..current
        };
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &policy,
                &newer_installed,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::RollbackDetected)
        ));
        let higher_cef = InstalledReleaseState {
            cef_chromium_major: 159,
            cef_build: 1,
            ..current
        };
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &policy,
                &higher_cef,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::RollbackDetected)
        ));

        // 6. Signed manifest with `blob:` or non-allowlisted download URL rejected!
        let mut blob_payload = payload.clone();
        blob_payload
            .artifacts
            .get_mut(&TargetPlatform::MacOsArm64)
            .unwrap()
            .download_url = "blob:https://releases.rust-browser.example/uuid".into();
        let blob_manifest = SignedUpdateManifest {
            signatures: vec![
                ManifestSignature {
                    key_id: "rel-key-1".into(),
                    signature_der_b64: sign_payload(&sk1, &blob_payload),
                },
                ManifestSignature {
                    key_id: "rel-key-2".into(),
                    signature_der_b64: sign_payload(&sk2, &blob_payload),
                },
            ],
            payload: blob_payload,
        };
        assert!(matches!(
            verify_signed_manifest(
                &blob_manifest,
                &policy,
                &current,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::InvalidArtifact(_))
        ));
    }
}
