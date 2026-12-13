//! Audited cryptographic helpers backed by mature RustCrypto / dalek crates:
//! - `sha2` (MIT OR Apache-2.0) for SHA-256
//! - `subtle` (BSD-3-Clause) for constant-time comparison
//! - `zeroize` (MIT OR Apache-2.0) for guaranteed memory wiping on drop
//! - `getrandom` (MIT OR Apache-2.0) for OS CSPRNG entropy
//! - `hex` (MIT OR Apache-2.0) for encoding
//!
//! Zero custom/hand-rolled cryptographic primitives.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS CSPRNG failure: {0}")]
    RandomFailure(String),
    #[error("invalid 256-bit hex secret token")]
    InvalidTokenFormat,
}

/// Constant-time byte slice comparison powered by `subtle::ConstantTimeEq`.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Zeroize a byte buffer using the audited `zeroize` crate.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// 256-bit hex-encoded CSPRNG bearer token automatically zeroized on drop (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretToken {
    raw: [u8; 32],
    hex: Vec<u8>,
}

impl SecretToken {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| CryptoError::RandomFailure(e.to_string()))?;
        let hex = hex::encode(raw).into_bytes();
        Ok(Self { raw, hex })
    }

    /// Restore a 256-bit `SecretToken` from a 64-character hex string (strictly validated).
    pub fn from_hex_str(hex_str: &str) -> Result<Self, CryptoError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(CryptoError::InvalidTokenFormat);
        }
        let decoded = hex::decode(trimmed).map_err(|_| CryptoError::InvalidTokenFormat)?;
        let raw: [u8; 32] = decoded
            .try_into()
            .map_err(|_| CryptoError::InvalidTokenFormat)?;
        let hex = hex::encode(raw).into_bytes();
        Ok(Self { raw, hex })
    }

    /// Raw 32-byte key material for audited cryptographic primitives (e.g. HMAC-SHA256).
    pub fn as_key_bytes(&self) -> &[u8; 32] {
        &self.raw
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.hex).expect("hex bytes are valid ASCII")
    }

    pub fn verify_hex(&self, candidate: &str) -> bool {
        ct_eq(&self.hex, candidate.as_bytes())
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Compute SHA-256 digest using audited `sha2::Sha256`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Compute RFC 2104 HMAC-SHA256 hex digest using audited `hmac` + `sha2` crates.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn token_redacted_and_ct_eq() {
        let tok = SecretToken::generate().unwrap();
        assert_eq!(tok.as_str().len(), 64);
        assert!(tok.verify_hex(tok.as_str()));
        assert!(!tok.verify_hex("0000"));
        assert_eq!(format!("{tok:?}"), "SecretToken([REDACTED])");
    }
}
