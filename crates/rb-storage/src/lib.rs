//! Stage E secure storage & credential subsystem (`rb-storage`):
//! - [`vault`]: Per-profile `XChaCha20-Poly1305` AEAD credential vault with HKDF-SHA256 subkey
//!   derivation, exact-origin `(scheme, host, port)` isolation, and zeroized secrets.
//! - [`state`]: HMAC-SHA256-authenticated, `File::lock()`-serialized bookmarks & sanitized history
//!   with instant origin/all privacy wipe.
//! - [`downloads`]: RTLO/traversal/reserved-name-proof filename sanitizer, non-overwriting atomic
//!   streaming save with SHA-256 verification, and OS quarantine / Mark-of-the-Web tagging.

pub mod downloads;
pub mod state;
pub mod vault;
