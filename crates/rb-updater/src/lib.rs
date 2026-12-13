//! Stage F TUF-inspired signed release & Chromium/CEF security update verifier (`rb-updater`):
//! - **Multi-key M-of-N threshold ECDSA P-256 verification** (`p256 0.14`, `sha2 0.11`) over a
//!   domain-separated, length-prefixed binary canonical payload (`"rb-updater-manifest-v1\0"`),
//!   enforcing canonical DER encoding, low-S non-malleability, distinct pinned key IDs, and
//!   distinct decoded SEC1 public key points (preventing key-alias threshold bypass).
//! - **Anti-rollback enforcement:** strictly monotonic `manifest_epoch` and lexicographically
//!   non-downgrading `(app_version, chromium_version)` where `chromium_version` carries all 4
//!   Chromium components `(major, minor, build, patch)` (e.g. `158.0.8127.108`).
//! - **Anti-freeze enforcement:** `expires_utc_secs` validation with bounded max manifest lifetime
//!   (90 days) and bounded future clock-skew tolerance (300 seconds).
//! - **Strict artifact URL & streaming integrity:** unambiguous canonical `https://`-only URLs
//!   (`parsed.as_str() == raw_url`, rejecting `http://`, `blob:`, backslashes, userinfo, query,
//!   fragment), syntax/literal-IP/hostname SSRF checks + optional canonical host allowlist,
//!   duplicate JSON map-key rejection on `artifacts`, and bounded streaming SHA-256 + exact
//!   byte-length verification (`verify_artifact_stream`).
//!
//! ## Threat Model & Explicit Limitations
//! - **Clock Dependency:** Freeze-attack protection relies on the host clock (`now_utc_secs`); an
//!   attacker controlling both network traffic and the local system clock can delay expiration.
//! - **Installed Epoch Persistence:** Local `InstalledReleaseState` anti-rollback enforcement
//!   requires the caller to supply authenticated installed metadata (e.g. compiled into the signed
//!   binary or persisted in an authenticated store outside untrusted update channels).
//! - **SSRF Scope:** `rb-updater` performs zero network I/O; URL validation covers syntax, scheme,
//!   literal IPs, blocked hostnames, and optional host allowlist. Live DNS resolution, IP pinning,
//!   and redirect enforcement remain the downloader's responsibility (e.g. `rb-net-proxy`).
//! - **Key-Rotation Availability Trade-Off:** Unknown well-formed `key_id` signatures are ignored
//!   for forward key rotation, while any invalid signature under a currently pinned `key_id`
//!   fails closed even if other pinned keys already met `threshold`.

use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use rb_core::crypto::ct_eq;
use rb_core::net_policy::NetworkPolicy;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;
use thiserror::Error;
use url::{Host, Origin, Url};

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
    #[error("update manifest rollback or version/Chromium downgrade detected")]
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

/// Target release platform with explicit serde names matching [`TargetPlatform::as_str`] 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TargetPlatform {
    #[serde(rename = "macos-arm64")]
    MacOsArm64,
    #[serde(rename = "macos-x86_64")]
    MacOsX8664,
    #[serde(rename = "linux-x86_64")]
    LinuxX8664,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
    #[serde(rename = "windows-x86_64")]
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

impl SemVerTuple {
    pub fn parse_dot_triple(raw: &str) -> Result<Self, UpdateError> {
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() != 3 {
            return Err(UpdateError::InvalidTrustPolicy(
                "app version must be major.minor.patch",
            ));
        }
        Ok(Self {
            major: parts[0]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid app major"))?,
            minor: parts[1]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid app minor"))?,
            patch: parts[2]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid app patch"))?,
        })
    }
}

/// Full 4-part Chromium/CEF version (`major.minor.build.patch`, e.g. `158.0.8127.108`), compared
/// lexicographically so security patch revisions (`158.0.8127.108` vs `158.0.8127.89`) are
/// cryptographically signed and enforced against rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChromiumVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub patch: u32,
}

impl ChromiumVersion {
    pub fn parse_quad(raw: &str) -> Result<Self, UpdateError> {
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() != 4 {
            return Err(UpdateError::InvalidTrustPolicy(
                "chromium version must be major.minor.build.patch",
            ));
        }
        Ok(Self {
            major: parts[0]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid chromium major"))?,
            minor: parts[1]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid chromium minor"))?,
            build: parts[2]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid chromium build"))?,
            patch: parts[3]
                .parse()
                .map_err(|_| UpdateError::InvalidTrustPolicy("invalid chromium patch"))?,
        })
    }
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

/// Reject duplicate JSON platform keys during deserialization (RFC 8259 §4 anti-ambiguity).
fn deserialize_unique_artifacts_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<TargetPlatform, ReleaseArtifact>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueArtifactsVisitor;
    impl<'de> serde::de::Visitor<'de> for UniqueArtifactsVisitor {
        type Value = BTreeMap<TargetPlatform, ReleaseArtifact>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique target platforms to release artifacts")
        }

        fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            while let Some((k, v)) = access.next_entry::<TargetPlatform, ReleaseArtifact>()? {
                if map.len() >= MAX_ARTIFACTS_PER_MANIFEST {
                    return Err(serde::de::Error::custom("too many artifact entries"));
                }
                if map.insert(k, v).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate target platform key in artifacts map",
                    ));
                }
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(UniqueArtifactsVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifestPayload {
    pub schema_version: u32,
    pub channel: ReleaseChannel,
    pub manifest_epoch: u64,
    pub app_version: SemVerTuple,
    pub chromium_version: ChromiumVersion,
    pub published_utc_secs: u64,
    pub expires_utc_secs: u64,
    #[serde(default)]
    pub security_advisory: Option<SecurityAdvisory>,
    #[serde(deserialize_with = "deserialize_unique_artifacts_map")]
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

/// Locally installed release state used to enforce strict anti-rollback and Chromium patch floors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledReleaseState {
    pub manifest_epoch: u64,
    pub app_version: SemVerTuple,
    pub chromium_version: ChromiumVersion,
}

/// Pinned M-of-N publisher trust policy for update verification.
#[derive(Debug, Clone)]
pub struct UpdateTrustPolicy {
    pub expected_channel: ReleaseChannel,
    /// Map of publisher `key_id` -> NIST P-256 SubjectPublicKeyInfo (SPKI) DER bytes.
    /// Every pinned key MUST decode to a distinct compressed SEC1 public point (aliases rejected).
    pub pinned_keys_spki_der: BTreeMap<String, Vec<u8>>,
    /// Minimum distinct pinned keys required to sign a valid manifest (`1 <= threshold <= pinned_keys.len()`).
    pub threshold: usize,
    /// Optional strict allowlist of permitted canonical HTTPS download hosts.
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
    out.extend_from_slice(&payload.chromium_version.major.to_le_bytes());
    out.extend_from_slice(&payload.chromium_version.minor.to_le_bytes());
    out.extend_from_slice(&payload.chromium_version.build.to_le_bytes());
    out.extend_from_slice(&payload.chromium_version.patch.to_le_bytes());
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

/// Strictly parse and canonicalize a download allowlist DNS hostname (rejecting option-like
/// strings, schemes, paths, ports, userinfo, control chars, IP literals, and malformed DNS labels
/// per RFC 1035/1123).
pub fn parse_canonical_allowlist_host(raw: &str) -> Result<String, UpdateError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw.contains(['/', '\\', '@', '?', '#', ':'])
    {
        return Err(UpdateError::InvalidTrustPolicy(
            "malformed allowlist hostname",
        ));
    }
    let parsed = Host::parse(raw)
        .map_err(|_| UpdateError::InvalidTrustPolicy("unparseable allowlist hostname"))?;
    let Host::Domain(d) = parsed else {
        return Err(UpdateError::InvalidTrustPolicy(
            "allowlist host must be a valid DNS domain",
        ));
    };
    if d.is_empty() || d.len() > 253 {
        return Err(UpdateError::InvalidTrustPolicy(
            "malformed allowlist hostname",
        ));
    }
    let check_domain = d.strip_suffix('.').unwrap_or(&d);
    if check_domain.is_empty() {
        return Err(UpdateError::InvalidTrustPolicy(
            "malformed allowlist hostname",
        ));
    }
    for label in check_domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(UpdateError::InvalidTrustPolicy(
                "malformed DNS label in allowlist hostname",
            ));
        }
    }
    Ok(d)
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
        || !raw_url.starts_with("https://")
        || raw_url.contains(['\\', '@'])
        || raw_url.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(UpdateError::InvalidArtifact(
            "download URL must be unambiguous canonical https://",
        ));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|_| UpdateError::InvalidArtifact("unparseable download URL"))?;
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
    // Require exact canonical round-trip so no WHATWG quirks (empty `@`, `:443`, missing slashes,
    // dot-segment rewrites) can cause cross-parser divergence downstream!
    if parsed.as_str() != raw_url {
        return Err(UpdateError::InvalidArtifact(
            "download URL is not in canonical WHATWG form",
        ));
    }
    let Origin::Tuple(scheme, host, _port) = parsed.origin() else {
        return Err(UpdateError::InvalidArtifact("opaque origin disallowed"));
    };
    if scheme != "https" {
        return Err(UpdateError::InvalidArtifact("origin scheme mismatch"));
    }
    // Enforce core syntax/literal-IP/hostname SSRF rejection.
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

/// Cryptographically verify a parsed [`SignedUpdateManifest`] against pinned M-of-N distinct
/// ECDSA P-256 public keys, channel, freeze-attack expiration window, anti-rollback
/// epoch/app-version/4-part-Chromium floors, and strict artifact metadata rules.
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
    let mut parsed_keys: BTreeMap<&str, (P256VerifyingKey, Vec<u8>)> = BTreeMap::new();
    let mut seen_sec1_points: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (kid, der) in &policy.pinned_keys_spki_der {
        if !validate_key_id(kid) {
            return Err(UpdateError::InvalidTrustPolicy("malformed pinned key_id"));
        }
        let vk = P256VerifyingKey::from_public_key_der(der)
            .map_err(|_| UpdateError::InvalidTrustPolicy("invalid P-256 SPKI DER key"))?;
        let sec1_compressed = vk.to_sec1_point(true).as_bytes().to_vec();
        // Reject duplicate P-256 public points pinned under different key_id aliases!
        if !seen_sec1_points.insert(sec1_compressed.clone()) {
            return Err(UpdateError::InvalidTrustPolicy(
                "duplicate P-256 public key material across pinned key IDs",
            ));
        }
        parsed_keys.insert(kid.as_str(), (vk, sec1_compressed));
    }
    for host in &policy.allowed_download_hosts {
        let canon = parse_canonical_allowlist_host(host)?;
        if canon != *host {
            return Err(UpdateError::InvalidTrustPolicy(
                "non-canonical allowlist hostname in policy",
            ));
        }
    }

    if manifest.payload.schema_version != UPDATER_SCHEMA_VERSION {
        return Err(UpdateError::UnsupportedSchemaVersion);
    }
    if manifest.signatures.is_empty() || manifest.signatures.len() > MAX_SIGNATURES_PER_MANIFEST {
        return Err(UpdateError::SignatureVerificationFailed);
    }

    // 1. Verify M-of-N distinct pinned P-256 public keys BEFORE trusting any manifest field.
    let canonical = canonical_signing_bytes(&manifest.payload);
    let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verified_points: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut verified_key_ids: Vec<String> = Vec::new();
    for sig_entry in &manifest.signatures {
        if !validate_key_id(&sig_entry.key_id) {
            return Err(UpdateError::SignatureVerificationFailed);
        }
        if !seen_key_ids.insert(sig_entry.key_id.as_str()) {
            return Err(UpdateError::SignatureVerificationFailed);
        }
        let Some((vk, sec1_compressed)) = parsed_keys.get(sig_entry.key_id.as_str()) else {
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
        if !verified_points.insert(sec1_compressed.clone()) {
            return Err(UpdateError::SignatureVerificationFailed);
        }
        verified_key_ids.push(sig_entry.key_id.clone());
    }
    if verified_points.len() < policy.threshold {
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

    // 4. Enforce strict anti-rollback (epoch, app SemVer, and full 4-part Chromium patch floor).
    let epoch_ok = if policy.allow_same_epoch {
        manifest.payload.manifest_epoch >= current.manifest_epoch
    } else {
        manifest.payload.manifest_epoch > current.manifest_epoch
    };
    if !epoch_ok
        || manifest.payload.app_version < current.app_version
        || manifest.payload.chromium_version < current.chromium_version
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

/// Read (with size cap & no-follow/reparse-point checks) and verify a JSON signed manifest file.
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
            chromium_version: ChromiumVersion {
                major: 158,
                minor: 0,
                build: 8127,
                patch: 108,
            },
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
    fn enforces_2_of_3_distinct_p256_keys_4part_chromium_rollback_canonical_urls_and_unique_json() {
        // Explicit serde platform names match canonical transcript names 1:1 (MINOR #2)!
        for plat in [
            TargetPlatform::MacOsArm64,
            TargetPlatform::MacOsX8664,
            TargetPlatform::LinuxX8664,
            TargetPlatform::LinuxArm64,
            TargetPlatform::WindowsX8664,
        ] {
            assert_eq!(
                serde_json::to_string(&plat).unwrap(),
                format!("\"{}\"", plat.as_str())
            );
        }

        let (sk1, pk1) = keypair(11);
        let (sk2, pk2) = keypair(22);
        let (_sk3, pk3) = keypair(33);

        let mut pinned = BTreeMap::new();
        pinned.insert("rel-key-1".into(), pk1.clone());
        pinned.insert("rel-key-2".into(), pk2.clone());
        pinned.insert("rel-key-3".into(), pk3);
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts
            .insert(parse_canonical_allowlist_host("releases.rust-browser.example").unwrap());

        let policy = UpdateTrustPolicy {
            expected_channel: ReleaseChannel::Stable,
            pinned_keys_spki_der: pinned,
            threshold: 2,
            allowed_download_hosts: allowed_hosts.clone(),
            allow_same_epoch: false,
        };
        let current = InstalledReleaseState {
            manifest_epoch: 1,
            app_version: SemVerTuple {
                major: 0,
                minor: 1,
                patch: 0,
            },
            chromium_version: ChromiumVersion {
                major: 158,
                minor: 0,
                build: 8127,
                patch: 108,
            },
        };

        let bundle = b"signed-dmg-payload-bytes-0123456789";
        let payload = sample_payload(bundle);
        // Deterministic canonical signing vector check
        assert_eq!(
            canonical_signing_bytes(&payload),
            canonical_signing_bytes(&payload)
        );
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

        // 2. Duplicate P-256 public key material under distinct key_id aliases MUST fail (MAJOR #1)!
        let mut aliased_keys = BTreeMap::new();
        aliased_keys.insert("alias-a".into(), pk1.clone());
        aliased_keys.insert("alias-b".into(), pk1);
        let aliased_policy = UpdateTrustPolicy {
            expected_channel: ReleaseChannel::Stable,
            pinned_keys_spki_der: aliased_keys,
            threshold: 2,
            allowed_download_hosts: allowed_hosts,
            allow_same_epoch: false,
        };
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &aliased_policy,
                &current,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::InvalidTrustPolicy(_))
        ));

        // 3. Chromium 4th-component security patch downgrade (158.0.8127.108 -> .89) rejected (MAJOR #4)!
        let mut older_patch = payload.clone();
        older_patch.chromium_version.patch = 89;
        let older_patch_manifest = SignedUpdateManifest {
            signatures: vec![
                ManifestSignature {
                    key_id: "rel-key-1".into(),
                    signature_der_b64: sign_payload(&sk1, &older_patch),
                },
                ManifestSignature {
                    key_id: "rel-key-2".into(),
                    signature_der_b64: sign_payload(&sk2, &older_patch),
                },
            ],
            payload: older_patch,
        };
        assert!(matches!(
            verify_signed_manifest(
                &older_patch_manifest,
                &policy,
                &current,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::RollbackDetected)
        ));

        // 4. Duplicate JSON platform keys in `artifacts` rejected on deserialization (MINOR #1)!
        let dup_json = r#"{
            "schema_version": 1,
            "channel": "stable",
            "manifest_epoch": 2,
            "app_version": {"major":0,"minor":2,"patch":0},
            "chromium_version": {"major":158,"minor":0,"build":8127,"patch":108},
            "published_utc_secs": 1797100000,
            "expires_utc_secs": 1797200000,
            "artifacts": {
                "macos-arm64": {"download_url":"https://releases.rust-browser.example/a.dmg","sha256_hex":"0000000000000000000000000000000000000000000000000000000000000000","size_bytes":1},
                "macos-arm64": {"download_url":"https://releases.rust-browser.example/b.dmg","sha256_hex":"0000000000000000000000000000000000000000000000000000000000000000","size_bytes":1}
            }
        }"#;
        assert!(serde_json::from_str::<UpdateManifestPayload>(dup_json).is_err());

        // 5. Non-canonical URLs (empty `@`, default `:443`, backslashes, `blob:`) rejected (MINOR #3)!
        for bad_url in [
            "blob:https://releases.rust-browser.example/uuid",
            "https://@releases.rust-browser.example/a.dmg",
            "https://releases.rust-browser.example:443/a.dmg",
            "https:\\\\releases.rust-browser.example/a.dmg",
        ] {
            let mut bad_p = payload.clone();
            bad_p
                .artifacts
                .get_mut(&TargetPlatform::MacOsArm64)
                .unwrap()
                .download_url = bad_url.into();
            let bad_m = SignedUpdateManifest {
                signatures: vec![
                    ManifestSignature {
                        key_id: "rel-key-1".into(),
                        signature_der_b64: sign_payload(&sk1, &bad_p),
                    },
                    ManifestSignature {
                        key_id: "rel-key-2".into(),
                        signature_der_b64: sign_payload(&sk2, &bad_p),
                    },
                ],
                payload: bad_p,
            };
            assert!(
                matches!(
                    verify_signed_manifest(
                        &bad_m,
                        &policy,
                        &current,
                        TargetPlatform::MacOsArm64,
                        now
                    ),
                    Err(UpdateError::InvalidArtifact(_))
                ),
                "expected InvalidArtifact for {bad_url}"
            );
        }

        // 6. Malformed allowlist hosts & DNS labels rejected (MINOR #8)
        for bad_host in [
            "--evil",
            "https://a.example",
            "a.example:443",
            "a..b.example",
            "foo.-bar.example",
            "foo.bar-.example",
            "foo_bar.example",
            ".leading.example",
        ] {
            assert!(
                parse_canonical_allowlist_host(bad_host).is_err(),
                "expected invalid host rejection for {bad_host}"
            );
        }

        // 7. Duplicate signature key_id, insufficient threshold, equal epoch, and Chromium major
        // downgrade ALL fail closed!
        let dup_sig_id = SignedUpdateManifest {
            payload: payload.clone(),
            signatures: vec![sig1.clone(), sig1.clone()],
        };
        assert!(matches!(
            verify_signed_manifest(
                &dup_sig_id,
                &policy,
                &current,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::SignatureVerificationFailed)
        ));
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
        let equal_epoch = InstalledReleaseState {
            manifest_epoch: 2,
            ..current
        };
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &policy,
                &equal_epoch,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::RollbackDetected)
        ));
        let higher_major = InstalledReleaseState {
            chromium_version: ChromiumVersion {
                major: 159,
                minor: 0,
                build: 0,
                patch: 0,
            },
            ..current
        };
        assert!(matches!(
            verify_signed_manifest(
                &valid,
                &policy,
                &higher_major,
                TargetPlatform::MacOsArm64,
                now
            ),
            Err(UpdateError::RollbackDetected)
        ));

        // 8. Expired manifest & tampered stream rejected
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
    }
}
