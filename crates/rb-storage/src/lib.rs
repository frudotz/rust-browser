//! Stage E secure storage & credential subsystem (`rb-storage`):
//! - [`vault`]: Per-profile `XChaCha20-Poly1305` AEAD credential vault with `HKDF-SHA256` subkey
//!   derivation, WHATWG exact-origin `(scheme, host, port)` isolation, full-envelope HMAC-SHA256
//!   tamper/truncation detection, descriptor-pinned storage operations, and zeroized secrets.
//!   (Note: whole-file rollback/replay, file deletion, and same-UID key compromise require an
//!   external OS/TPM monotonic counter and are explicitly documented as limitations.)
//! - [`state`]: `HMAC-SHA256`-authenticated, `File::lock()`-serialized bookmarks & sanitized
//!   history with instant origin/all privacy wipe (`BrowsingOrigin` supporting both HTTP and HTTPS).
//! - [`session`]: `ProfileKind::Human`-only authenticated crash-recovery session store with a
//!   3-crash safe-mode circuit breaker (`SafeModeLazyRestore`).
//! - [`downloads`]: RTLO/bidi/traversal/Windows-reserved-name filename sanitizer, private staged
//!   streaming with SHA-256 digest computation, OS quarantine / provenance marking applied prior to
//!   atomic no-replace publication.

pub mod bookmarks;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod dbus_wire;
pub mod downloads;
pub mod history;
#[cfg(target_os = "linux")]
pub mod linux_secret_service;
pub mod os_key;
pub mod session;
pub mod settings;
pub mod state;
pub mod vault;
