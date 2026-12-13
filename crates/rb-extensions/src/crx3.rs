//! Official Chromium CRX3 (`Cr24` v3) cryptographic signature verifier and zip-slip/zip-bomb-safe
//! bounded extractor using audited RustCrypto (`rsa 0.10`, `p256 0.14`, `sha2 0.11`) and `zip 9.9`.
//!
//! Reference: Chromium `components/crx_file/crx3.proto` and `components/crx_file/crx_verifier.cc`.
//! - Signed payload: `"CRX3 SignedData\0" || LE32(signed_header_data.len()) || signed_header_data || zip`
//! - Extension ID: `SHA-256(verified_dev_spki_der)[0..16]` encoded in Chromium `[a-p]{32}` alphabet.
//! - Fail-closed: EVERY proof present in the header must verify cryptographically, RSA keys must be
//!   2048..=8192 bits with odd exponent >= 3, ECDSA keys must be NIST P-256 SPKI DER with ASN.1 DER
//!   signatures, and optional publisher key SHA-256 hashes are enforced when configured.

use crate::manifest::{
    MAX_EXTENSION_DEPTH, MAX_EXTENSION_FILES, MAX_EXTENSION_TOTAL_BYTES, MAX_MANIFEST_BYTES,
    ManifestError, open_regular_nofollow,
};
use p256::ecdsa::{DerSignature as P256DerSignature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use rb_core::crypto::ct_eq;
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaPkcs1v15Signature, VerifyingKey as RsaVerifyingKey};
use rsa::signature::{DigestVerifier, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::Path;
use thiserror::Error;

pub const CRX3_MAGIC: &[u8; 4] = b"Cr24";
pub const CRX3_VERSION: u32 = 3;
pub const CRX3_SIGNED_DATA_PREFIX: &[u8; 16] = b"CRX3 SignedData\0";
pub const MAX_CRX3_HEADER_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_CRX3_FILE_BYTES: u64 =
    MAX_EXTENSION_TOTAL_BYTES + (MAX_CRX3_HEADER_BYTES as u64) + 12;
pub const MAX_PROOFS_PER_CRX: usize = 16;
pub const MIN_RSA_MODULUS_BITS: usize = 2048;
pub const MAX_RSA_MODULUS_BITS: usize = 8192;
const STREAM_BUF_BYTES: usize = 8192;

#[derive(Debug, Error)]
pub enum Crx3Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("manifest/file safety error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("CRX3 file exceeds maximum allowed size ({MAX_CRX3_FILE_BYTES} bytes)")]
    FileTooLarge,
    #[error("invalid CRX3 magic or truncated header")]
    InvalidMagicOrHeader,
    #[error("unsupported CRX version {0}; only CRX3 (version 3) is supported")]
    UnsupportedVersion(u32),
    #[error("malformed CRX3 protobuf header: {0}")]
    MalformedProtobuf(String),
    #[error("CRX3 header exceeds maximum proof count ({MAX_PROOFS_PER_CRX})")]
    TooManyProofs,
    #[error("CRX3 archive contains no cryptographic proofs")]
    NoProofsPresent,
    #[error("CRX3 cryptographic key invalid or weak: {0}")]
    InvalidKey(String),
    #[error("CRX3 cryptographic signature verification failed: {0}")]
    SignatureVerificationFailed(String),
    #[error("CRX3 signed_header_data crx_id does not match any verified proof key")]
    CrxIdMismatch,
    #[error("CRX3 extension ID `{actual}` does not match expected `{expected}`")]
    UnexpectedExtensionId { expected: String, actual: String },
    #[error("CRX3 missing required publisher proof matching configured publisher key hashes")]
    MissingRequiredPublisherProof,
    #[error("CRX3 ZIP archive error: {0}")]
    Zip(String),
    #[error("CRX3 ZIP entry rejected for security/quota violation: {0}")]
    UnsafeZipEntry(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Crx3VerifyPolicy {
    /// If non-empty, at least one cryptographically verified proof MUST have
    /// `SHA-256(public_key_spki_der)` matching one of these 32-byte hashes (Chrome Web Store
    /// publisher proof enforcement).
    pub required_publisher_key_hashes: Vec<[u8; 32]>,
    /// If set, the cryptographically bound 32-char Chromium extension ID (`[a-p]{32}`) MUST match.
    pub expected_extension_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofAlgorithm {
    RsaPkcs1v15Sha256,
    EcdsaP256Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedProof {
    pub algorithm: ProofAlgorithm,
    pub public_key_sha256_hex: String,
    pub matches_crx_id: bool,
    pub matches_publisher_policy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCrx3 {
    /// Canonical 32-character Chromium extension ID (`[a-p]{32}`) cryptographically bound to `crx_id`.
    pub extension_id: String,
    /// Raw 16-byte `crx_id` from `SignedData`.
    pub crx_id_hex: String,
    /// SHA-256 hex digest of the raw ZIP archive payload.
    pub zip_sha256_hex: String,
    /// Byte length of the verified ZIP archive payload.
    pub zip_len: usize,
    /// Every cryptographically verified proof in the CRX3 header.
    pub verified_proofs: Vec<VerifiedProof>,
}

#[derive(Debug, Clone)]
struct AsymmetricKeyProof {
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Debug, Default)]
struct ParsedCrxHeader {
    rsa_proofs: Vec<AsymmetricKeyProof>,
    ecdsa_proofs: Vec<AsymmetricKeyProof>,
    signed_header_data: Option<Vec<u8>>,
}

/// Encode 16-byte `crx_id` into canonical 32-character Chromium extension ID (`a`..=`p`).
pub fn encode_chromium_extension_id(crx_id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for &b in crx_id {
        out.push((b'a' + (b >> 4)) as char);
        out.push((b'a' + (b & 0x0f)) as char);
    }
    out
}

/// Compute `SHA-256(spki_der)` as 32 bytes.
pub fn spki_sha256(spki_der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(spki_der);
    h.finalize().into()
}

/// Compute canonical Chromium extension ID directly from an SPKI DER public key.
pub fn extension_id_from_spki_der(spki_der: &[u8]) -> String {
    let hash = spki_sha256(spki_der);
    let mut id16 = [0u8; 16];
    id16.copy_from_slice(&hash[..16]);
    encode_chromium_extension_id(&id16)
}

// --- Strict bounded protobuf wire decoder (no panics, rejects truncated/overlong varints & bad wire types) ---

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, Crx3Error> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for i in 0..10 {
            if self.pos >= self.buf.len() {
                return Err(Crx3Error::MalformedProtobuf("truncated varint".into()));
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            if i == 9 && b > 1 {
                return Err(Crx3Error::MalformedProtobuf("u64 varint overflow".into()));
            }
            out |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(Crx3Error::MalformedProtobuf("overlong varint".into()))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], Crx3Error> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| Crx3Error::MalformedProtobuf("length exceeds usize".into()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Crx3Error::MalformedProtobuf("length overflow".into()))?;
        if end > self.buf.len() {
            return Err(Crx3Error::MalformedProtobuf(
                "length-delimited field truncated".into(),
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Result<(), Crx3Error> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let end = self
                    .pos
                    .checked_add(8)
                    .ok_or_else(|| Crx3Error::MalformedProtobuf("64-bit skip overflow".into()))?;
                if end > self.buf.len() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "truncated 64-bit field".into(),
                    ));
                }
                self.pos = end;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let end = self
                    .pos
                    .checked_add(4)
                    .ok_or_else(|| Crx3Error::MalformedProtobuf("32-bit skip overflow".into()))?;
                if end > self.buf.len() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "truncated 32-bit field".into(),
                    ));
                }
                self.pos = end;
                Ok(())
            }
            other => Err(Crx3Error::MalformedProtobuf(format!(
                "unsupported protobuf wire type {other}"
            ))),
        }
    }
}

fn parse_asymmetric_key_proof(raw: &[u8]) -> Result<AsymmetricKeyProof, Crx3Error> {
    let mut r = ProtoReader::new(raw);
    let mut public_key: Option<Vec<u8>> = None;
    let mut signature: Option<Vec<u8>> = None;
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                if public_key.is_some() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "duplicate public_key in AsymmetricKeyProof".into(),
                    ));
                }
                public_key = Some(r.read_bytes()?.to_vec());
            }
            (2, 2) => {
                if signature.is_some() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "duplicate signature in AsymmetricKeyProof".into(),
                    ));
                }
                signature = Some(r.read_bytes()?.to_vec());
            }
            (0, _) => {
                return Err(Crx3Error::MalformedProtobuf(
                    "invalid field number 0 in AsymmetricKeyProof".into(),
                ));
            }
            _ => r.skip_field(wire_type)?,
        }
    }
    let pk = public_key.ok_or_else(|| {
        Crx3Error::MalformedProtobuf("missing public_key in AsymmetricKeyProof".into())
    })?;
    let sig = signature.ok_or_else(|| {
        Crx3Error::MalformedProtobuf("missing signature in AsymmetricKeyProof".into())
    })?;
    if pk.is_empty() || sig.is_empty() {
        return Err(Crx3Error::MalformedProtobuf(
            "empty public_key or signature in AsymmetricKeyProof".into(),
        ));
    }
    Ok(AsymmetricKeyProof {
        public_key: pk,
        signature: sig,
    })
}

fn parse_signed_data_crx_id(raw: &[u8]) -> Result<[u8; 16], Crx3Error> {
    let mut r = ProtoReader::new(raw);
    let mut crx_id: Option<[u8; 16]> = None;
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                if crx_id.is_some() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "duplicate crx_id in SignedData".into(),
                    ));
                }
                let bytes = r.read_bytes()?;
                if bytes.len() != 16 {
                    return Err(Crx3Error::MalformedProtobuf(format!(
                        "crx_id must be exactly 16 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                crx_id = Some(arr);
            }
            (0, _) => {
                return Err(Crx3Error::MalformedProtobuf(
                    "invalid field number 0 in SignedData".into(),
                ));
            }
            _ => r.skip_field(wire_type)?,
        }
    }
    crx_id.ok_or_else(|| Crx3Error::MalformedProtobuf("missing crx_id in SignedData".into()))
}

fn parse_crx_file_header(raw: &[u8]) -> Result<ParsedCrxHeader, Crx3Error> {
    let mut r = ProtoReader::new(raw);
    let mut hdr = ParsedCrxHeader::default();
    let mut total_proofs = 0usize;
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (2, 2) => {
                total_proofs += 1;
                if total_proofs > MAX_PROOFS_PER_CRX {
                    return Err(Crx3Error::TooManyProofs);
                }
                hdr.rsa_proofs
                    .push(parse_asymmetric_key_proof(r.read_bytes()?)?);
            }
            (3, 2) => {
                total_proofs += 1;
                if total_proofs > MAX_PROOFS_PER_CRX {
                    return Err(Crx3Error::TooManyProofs);
                }
                hdr.ecdsa_proofs
                    .push(parse_asymmetric_key_proof(r.read_bytes()?)?);
            }
            (10000, 2) => {
                if hdr.signed_header_data.is_some() {
                    return Err(Crx3Error::MalformedProtobuf(
                        "duplicate signed_header_data in CrxFileHeader".into(),
                    ));
                }
                hdr.signed_header_data = Some(r.read_bytes()?.to_vec());
            }
            (0, _) => {
                return Err(Crx3Error::MalformedProtobuf(
                    "invalid field number 0 in CrxFileHeader".into(),
                ));
            }
            _ => r.skip_field(wire_type)?,
        }
    }
    Ok(hdr)
}

fn feed_crx3_signed_data(
    hasher: &mut Sha256,
    shd_len_le: [u8; 4],
    signed_header_data: &[u8],
    zip_bytes: &[u8],
) {
    hasher.update(CRX3_SIGNED_DATA_PREFIX);
    hasher.update(shd_len_le);
    hasher.update(signed_header_data);
    hasher.update(zip_bytes);
}

/// Cryptographically verify a CRX3 byte slice and return `(VerifiedCrx3, zip_slice)`.
pub fn verify_crx3_bytes<'a>(
    bytes: &'a [u8],
    policy: &Crx3VerifyPolicy,
) -> Result<(VerifiedCrx3, &'a [u8]), Crx3Error> {
    if (bytes.len() as u64) > MAX_CRX3_FILE_BYTES {
        return Err(Crx3Error::FileTooLarge);
    }
    if bytes.len() < 12 || &bytes[0..4] != CRX3_MAGIC {
        return Err(Crx3Error::InvalidMagicOrHeader);
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != CRX3_VERSION {
        return Err(Crx3Error::UnsupportedVersion(version));
    }
    let header_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if header_len == 0 || header_len > MAX_CRX3_HEADER_BYTES {
        return Err(Crx3Error::MalformedProtobuf(format!(
            "header_len {header_len} outside 1..={MAX_CRX3_HEADER_BYTES}"
        )));
    }
    let zip_offset = 12usize
        .checked_add(header_len)
        .ok_or(Crx3Error::InvalidMagicOrHeader)?;
    if zip_offset >= bytes.len() {
        return Err(Crx3Error::InvalidMagicOrHeader);
    }

    let header_bytes = &bytes[12..zip_offset];
    let zip_bytes = &bytes[zip_offset..];
    let header = parse_crx_file_header(header_bytes)?;
    let signed_header_data = header.signed_header_data.as_deref().ok_or_else(|| {
        Crx3Error::MalformedProtobuf("missing signed_header_data in CrxFileHeader".into())
    })?;
    let crx_id = parse_signed_data_crx_id(signed_header_data)?;

    if header.rsa_proofs.is_empty() && header.ecdsa_proofs.is_empty() {
        return Err(Crx3Error::NoProofsPresent);
    }

    let shd_len_le = u32::try_from(signed_header_data.len())
        .map_err(|_| Crx3Error::MalformedProtobuf("signed_header_data exceeds u32::MAX".into()))?
        .to_le_bytes();
    let mut verified_proofs =
        Vec::with_capacity(header.rsa_proofs.len() + header.ecdsa_proofs.len());
    let mut crx_id_matched = false;
    let mut publisher_matched = policy.required_publisher_key_hashes.is_empty();

    // Verify EVERY RSA PKCS#1 v1.5 SHA-256 proof (fail-closed if ANY proof fails!)
    for proof in &header.rsa_proofs {
        let pubkey = RsaPublicKey::from_public_key_der(&proof.public_key)
            .map_err(|e| Crx3Error::InvalidKey(format!("RSA SPKI DER decode failed: {e}")))?;
        let bits = pubkey.size() * 8;
        if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bits) {
            return Err(Crx3Error::InvalidKey(format!(
                "RSA modulus {bits} bits outside {MIN_RSA_MODULUS_BITS}..={MAX_RSA_MODULUS_BITS}"
            )));
        }
        let exp_bytes = pubkey.e().to_be_bytes();
        let exp_is_odd = exp_bytes.last().copied().unwrap_or(0) & 1 == 1;
        let exp_ge_3 = exp_bytes.iter().rev().skip(1).any(|&b| b != 0)
            || exp_bytes.last().copied().unwrap_or(0) >= 3;
        if !exp_is_odd || !exp_ge_3 {
            return Err(Crx3Error::InvalidKey(
                "RSA public exponent must be odd and >= 3".into(),
            ));
        }

        let sig = RsaPkcs1v15Signature::try_from(proof.signature.as_slice()).map_err(|e| {
            Crx3Error::SignatureVerificationFailed(format!("RSA signature format invalid: {e}"))
        })?;
        let vk = RsaVerifyingKey::<Sha256>::new(pubkey);
        vk.verify_digest(
            |h: &mut Sha256| {
                feed_crx3_signed_data(h, shd_len_le, signed_header_data, zip_bytes);
                Ok(())
            },
            &sig,
        )
        .map_err(|e| {
            Crx3Error::SignatureVerificationFailed(format!("RSA PKCS#1 v1.5 SHA-256 failed: {e}"))
        })?;

        let key_hash = spki_sha256(&proof.public_key);
        let matches_id = ct_eq(&key_hash[..16], &crx_id);
        let matches_pub = policy
            .required_publisher_key_hashes
            .iter()
            .any(|req| ct_eq(&key_hash, req));
        if matches_id {
            crx_id_matched = true;
        }
        if matches_pub {
            publisher_matched = true;
        }
        verified_proofs.push(VerifiedProof {
            algorithm: ProofAlgorithm::RsaPkcs1v15Sha256,
            public_key_sha256_hex: hex::encode(key_hash),
            matches_crx_id: matches_id,
            matches_publisher_policy: matches_pub,
        });
    }

    // Verify EVERY ECDSA NIST P-256 SHA-256 proof (fail-closed if ANY proof fails!)
    for proof in &header.ecdsa_proofs {
        let vk = P256VerifyingKey::from_public_key_der(&proof.public_key).map_err(|e| {
            Crx3Error::InvalidKey(format!("ECDSA P-256 SPKI DER decode failed: {e}"))
        })?;
        let sig = P256DerSignature::from_bytes(&proof.signature).map_err(|e| {
            Crx3Error::SignatureVerificationFailed(format!(
                "ECDSA DER signature format invalid: {e}"
            ))
        })?;
        vk.verify_digest(
            |h: &mut Sha256| {
                feed_crx3_signed_data(h, shd_len_le, signed_header_data, zip_bytes);
                Ok(())
            },
            &sig,
        )
        .map_err(|e| {
            Crx3Error::SignatureVerificationFailed(format!("ECDSA P-256 SHA-256 failed: {e}"))
        })?;

        let key_hash = spki_sha256(&proof.public_key);
        let matches_id = ct_eq(&key_hash[..16], &crx_id);
        let matches_pub = policy
            .required_publisher_key_hashes
            .iter()
            .any(|req| ct_eq(&key_hash, req));
        if matches_id {
            crx_id_matched = true;
        }
        if matches_pub {
            publisher_matched = true;
        }
        verified_proofs.push(VerifiedProof {
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            public_key_sha256_hex: hex::encode(key_hash),
            matches_crx_id: matches_id,
            matches_publisher_policy: matches_pub,
        });
    }

    if !crx_id_matched {
        return Err(Crx3Error::CrxIdMismatch);
    }
    if !publisher_matched {
        return Err(Crx3Error::MissingRequiredPublisherProof);
    }

    let extension_id = encode_chromium_extension_id(&crx_id);
    if let Some(expected) = &policy.expected_extension_id
        && !ct_eq(extension_id.as_bytes(), expected.as_bytes())
    {
        return Err(Crx3Error::UnexpectedExtensionId {
            expected: expected.clone(),
            actual: extension_id,
        });
    }

    let mut zip_h = Sha256::new();
    zip_h.update(zip_bytes);

    Ok((
        VerifiedCrx3 {
            extension_id,
            crx_id_hex: hex::encode(crx_id),
            zip_sha256_hex: hex::encode(zip_h.finalize()),
            zip_len: zip_bytes.len(),
            verified_proofs,
        },
        zip_bytes,
    ))
}

/// Read a CRX3 file safely (`O_NOFOLLOW | O_NONBLOCK`, bounded size) and cryptographically verify it.
pub fn verify_crx3_file(
    crx_path: &Path,
    policy: &Crx3VerifyPolicy,
) -> Result<(VerifiedCrx3, Vec<u8>), Crx3Error> {
    let f = open_regular_nofollow(crx_path)?;
    let mut raw = Vec::new();
    f.take(MAX_CRX3_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_CRX3_FILE_BYTES {
        return Err(Crx3Error::FileTooLarge);
    }
    let (verified, zip_slice) = verify_crx3_bytes(&raw, policy)?;
    Ok((verified, zip_slice.to_vec()))
}

fn validate_zip_relative_path(raw: &str) -> Result<(Vec<String>, bool), Crx3Error> {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Crx3Error::UnsafeZipEntry(format!(
            "illegal characters in zip entry `{raw}`"
        )));
    }
    if raw.starts_with('/') {
        return Err(Crx3Error::UnsafeZipEntry(format!(
            "absolute path forbidden: `{raw}`"
        )));
    }
    let is_dir = raw.ends_with('/');
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Crx3Error::UnsafeZipEntry("empty zip entry path".into()));
    }
    let mut components = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains(':')
            || seg.ends_with(' ')
            || seg.ends_with('.')
        {
            return Err(Crx3Error::UnsafeZipEntry(format!(
                "path traversal or invalid component in `{raw}`"
            )));
        }
        components.push(seg.to_string());
    }
    if components.len() > MAX_EXTENSION_DEPTH {
        return Err(Crx3Error::UnsafeZipEntry(format!(
            "entry depth exceeds {MAX_EXTENSION_DEPTH}: `{raw}`"
        )));
    }
    Ok((components, is_dir))
}

/// Extract a cryptographically verified CRX3 ZIP payload into an empty target directory with strict
/// zip-slip, case-collision, symlink, special-file, encryption, and streaming decompression quotas.
pub fn extract_verified_crx3_zip(zip_bytes: &[u8], dest_dir: &Path) -> Result<(), Crx3Error> {
    let dest_md = fs::symlink_metadata(dest_dir)?;
    if dest_md.file_type().is_symlink() || !dest_md.is_dir() {
        return Err(Crx3Error::UnsafeZipEntry(
            "extraction destination must be a non-symlink directory".into(),
        ));
    }
    let mut archive =
        zip::ZipArchive::new(Cursor::new(zip_bytes)).map_err(|e| Crx3Error::Zip(e.to_string()))?;
    if archive.len() > MAX_EXTENSION_FILES {
        return Err(Crx3Error::UnsafeZipEntry(format!(
            "archive entry count {} exceeds {MAX_EXTENSION_FILES}",
            archive.len()
        )));
    }

    let mut seen_folded_paths = BTreeSet::new();
    let mut seen_file_paths = BTreeSet::new();
    let mut total_bytes = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| Crx3Error::Zip(e.to_string()))?;
        let entry_name = entry
            .name()
            .map_err(|e| Crx3Error::UnsafeZipEntry(format!("invalid zip entry name: {e}")))?
            .into_owned();
        if entry.encrypted() {
            return Err(Crx3Error::UnsafeZipEntry(format!(
                "encrypted zip entry `{entry_name}` forbidden"
            )));
        }
        if entry.is_symlink() {
            return Err(Crx3Error::UnsafeZipEntry(format!(
                "symlink zip entry `{entry_name}` forbidden"
            )));
        }
        // Reject Unix symlinks and special files (FIFO, char/block devices, sockets)
        if let Some(mode) = entry.unix_mode() {
            let ftype = mode & 0o170000;
            if ftype == 0o120000 {
                return Err(Crx3Error::UnsafeZipEntry(format!(
                    "symlink zip entry `{entry_name}` forbidden"
                )));
            }
            if ftype != 0 && ftype != 0o100000 && ftype != 0o040000 {
                return Err(Crx3Error::UnsafeZipEntry(format!(
                    "special-file zip entry `{entry_name}` (mode {mode:#o}) forbidden"
                )));
            }
        }

        let (components, raw_is_dir) = validate_zip_relative_path(&entry_name)?;
        let is_dir = raw_is_dir || entry.is_dir();
        let norm_rel = components.join("/");
        let folded = norm_rel.to_ascii_lowercase();
        if !seen_folded_paths.insert(folded.clone()) {
            return Err(Crx3Error::UnsafeZipEntry(format!(
                "duplicate or case-colliding zip entry `{norm_rel}`"
            )));
        }
        // Reject file/directory prefix collision (e.g., file "foo" and "foo/bar")
        let mut prefix = String::new();
        for comp in &components[..components.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&comp.to_ascii_lowercase());
            if seen_file_paths.contains(&prefix) {
                return Err(Crx3Error::UnsafeZipEntry(format!(
                    "path conflict between file and directory at `{norm_rel}`"
                )));
            }
        }

        let out_path = components
            .iter()
            .fold(dest_dir.to_path_buf(), |acc, c| acc.join(c));

        if is_dir {
            fs::create_dir_all(&out_path)?;
            continue;
        }

        seen_file_paths.insert(folded);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut out_file = opts.open(&out_path)?;
        let is_manifest = norm_rel == "manifest.json";
        let mut entry_bytes = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            entry_bytes = entry_bytes.saturating_add(n as u64);
            total_bytes = total_bytes.saturating_add(n as u64);
            if is_manifest && entry_bytes > MAX_MANIFEST_BYTES {
                return Err(Crx3Error::UnsafeZipEntry(format!(
                    "manifest.json exceeds {MAX_MANIFEST_BYTES} bytes"
                )));
            }
            if total_bytes > MAX_EXTENSION_TOTAL_BYTES {
                return Err(Crx3Error::UnsafeZipEntry(format!(
                    "decompressed archive exceeds {MAX_EXTENSION_TOTAL_BYTES} bytes"
                )));
            }
            out_file.write_all(&buf[..n])?;
        }
        out_file.sync_all()?;
    }

    Ok(())
}

// --- Protobuf encoder + CRX3 signer helper (used by CLI packaging/test suites) ---

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

fn encode_len_delimited(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
    encode_varint((field_num << 3) | 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// Package and sign a ZIP archive into a spec-compliant Chromium CRX3 byte vector using a
/// developer key (RSA PKCS#1 v1.5 SHA-256 and/or ECDSA P-256 SHA-256) and optional publisher key.
pub fn build_signed_crx3(
    zip_bytes: &[u8],
    rsa_signers: &[&rsa::PrivateKey],
    ecdsa_signers: &[&p256::ecdsa::SigningKey],
    primary_public_key_spki_der: &[u8],
) -> Result<Vec<u8>, Crx3Error> {
    use rsa::pkcs8::EncodePublicKey as _;
    use rsa::signature::DigestSigner;

    let pk_hash = spki_sha256(primary_public_key_spki_der);
    let mut signed_header_data = Vec::new();
    encode_len_delimited(1, &pk_hash[..16], &mut signed_header_data);

    let shd_len_le = u32::try_from(signed_header_data.len())
        .map_err(|_| Crx3Error::MalformedProtobuf("signed_header_data exceeds u32::MAX".into()))?
        .to_le_bytes();

    let mut header = Vec::new();
    for rsa_priv in rsa_signers {
        let spki = rsa_priv
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| Crx3Error::InvalidKey(e.to_string()))?;
        let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new((*rsa_priv).clone());
        let sig = signing_key.sign_digest(|h: &mut Sha256| {
            feed_crx3_signed_data(h, shd_len_le, &signed_header_data, zip_bytes);
        });
        let mut proof_msg = Vec::new();
        encode_len_delimited(1, spki.as_bytes(), &mut proof_msg);
        encode_len_delimited(2, sig.to_bytes().as_ref(), &mut proof_msg);
        encode_len_delimited(2, &proof_msg, &mut header);
    }

    for ec_priv in ecdsa_signers {
        let spki = ec_priv
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| Crx3Error::InvalidKey(e.to_string()))?;
        let sig: P256DerSignature = ec_priv.sign_digest(|h: &mut Sha256| {
            feed_crx3_signed_data(h, shd_len_le, &signed_header_data, zip_bytes);
        });
        let mut proof_msg = Vec::new();
        encode_len_delimited(1, spki.as_bytes(), &mut proof_msg);
        encode_len_delimited(2, sig.as_bytes(), &mut proof_msg);
        encode_len_delimited(3, &proof_msg, &mut header);
    }

    encode_len_delimited(10000, &signed_header_data, &mut header);

    let header_len = u32::try_from(header.len())
        .map_err(|_| Crx3Error::MalformedProtobuf("encoded header exceeds u32".into()))?;
    let mut crx = Vec::with_capacity(12 + header.len() + zip_bytes.len());
    crx.extend_from_slice(CRX3_MAGIC);
    crx.extend_from_slice(&CRX3_VERSION.to_le_bytes());
    crx.extend_from_slice(&header_len.to_le_bytes());
    crx.extend_from_slice(&header);
    crx.extend_from_slice(zip_bytes);
    Ok(crx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::pkcs8::EncodePublicKey as _;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            for (name, data, mode) in entries {
                let mut opts = SimpleFileOptions::default();
                if let Some(m) = mode {
                    opts = opts.unix_permissions(*m);
                }
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    fn random_p256_key() -> P256SigningKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        P256SigningKey::from_bytes(&seed.into()).unwrap()
    }

    #[test]
    fn verifies_dual_rsa2048_dev_and_ecdsa_p256_publisher_crx3_and_rejects_tamper() {
        use rsa::Generate;
        // Generate ephemeral RSA-2048 developer key + ECDSA P-256 publisher key (zero static secrets!)
        let rsa_dev = rsa::PrivateKey::generate();
        let ec_pub = random_p256_key();

        let dev_spki = rsa_dev.to_public_key().to_public_key_der().unwrap();
        let pub_spki = ec_pub.verifying_key().to_public_key_der().unwrap();
        let pub_hash = spki_sha256(pub_spki.as_bytes());
        let expected_id = extension_id_from_spki_der(dev_spki.as_bytes());

        let zip = make_zip(&[
            (
                "manifest.json",
                br#"{"manifest_version":3,"name":"SignedExt","version":"1.0.0","permissions":["declarativeNetRequest"]}"#,
                Some(0o100644),
            ),
            ("rules.json", b"[]", Some(0o100644)),
        ]);

        let crx = build_signed_crx3(&zip, &[&rsa_dev], &[&ec_pub], dev_spki.as_bytes()).unwrap();

        // 1. Valid verification with required publisher proof & expected extension ID succeeds!
        let policy = Crx3VerifyPolicy {
            required_publisher_key_hashes: vec![pub_hash],
            expected_extension_id: Some(expected_id.clone()),
        };
        let (verified, extracted_zip) = verify_crx3_bytes(&crx, &policy).unwrap();
        assert_eq!(verified.extension_id, expected_id);
        assert_eq!(verified.verified_proofs.len(), 2);
        assert_eq!(extracted_zip, zip.as_slice());

        // 2. Flipping a single byte in the ZIP payload MUST fail cryptographic verification!
        let mut tampered = crx.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            verify_crx3_bytes(&tampered, &policy),
            Err(Crx3Error::SignatureVerificationFailed(_))
        ));

        // 3. Wrong publisher hash policy MUST fail closed!
        let wrong_pub_policy = Crx3VerifyPolicy {
            required_publisher_key_hashes: vec![[0xAA; 32]],
            expected_extension_id: None,
        };
        assert!(matches!(
            verify_crx3_bytes(&crx, &wrong_pub_policy),
            Err(Crx3Error::MissingRequiredPublisherProof)
        ));

        // 4. Safe extraction succeeds into clean dir!
        let out = tempfile::tempdir().unwrap();
        extract_verified_crx3_zip(extracted_zip, out.path()).unwrap();
        assert!(out.path().join("manifest.json").is_file());
    }

    #[test]
    fn rejects_zip_slip_symlinks_and_case_collisions() {
        let out = tempfile::tempdir().unwrap();

        // Traversal entry
        let slip = make_zip(&[("../evil.js", b"alert(1)", Some(0o100644))]);
        assert!(matches!(
            extract_verified_crx3_zip(&slip, out.path()),
            Err(Crx3Error::UnsafeZipEntry(_))
        ));

        // Genuine ZIP symlink entry via ZipWriter::add_symlink
        let sym = {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                zw.add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
                    .unwrap();
                zw.finish().unwrap();
            }
            buf.into_inner()
        };
        assert!(matches!(
            extract_verified_crx3_zip(&sym, out.path()),
            Err(Crx3Error::UnsafeZipEntry(_))
        ));

        // Case-colliding manifest entries
        let dup = make_zip(&[
            ("manifest.json", b"{}", Some(0o100644)),
            ("MANIFEST.JSON", b"{}", Some(0o100644)),
        ]);
        assert!(matches!(
            extract_verified_crx3_zip(&dup, out.path()),
            Err(Crx3Error::UnsafeZipEntry(_))
        ));
    }
}
