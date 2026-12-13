# Stage E Report: Per-Profile Encrypted Credential Vault, Authenticated Browsing State & OS-Quarantined Downloads

Date: 2026-12-13 · Workspace: 11 permissive (`MIT OR Apache-2.0`) Rust crates · Audited crates: `178` (zero GPL/AGPL-only dependencies)

## 1. Security Architecture (`crates/rb-storage`)

1. **Per-Profile Encrypted Credential Vault ([`crates/rb-storage/src/vault.rs`](../../crates/rb-storage/src/vault.rs)):**
   - **Profile Isolation:** Strictly `ProfileKind::Human` only; `Agent` and `Ephemeral` profiles fail closed (`ForbiddenProfileKind`) and cannot read or write persisted credentials.
   - **Authenticated Cryptography (Zero Custom Crypto):**
     - `MasterKeyProvider` trait (`ProfileKeyFileProvider` using atomic `0600` `O_CREAT | O_EXCL | O_NOFOLLOW` creation under cross-platform `std::fs::File::lock()`, plus `EphemeralMemoryKeyProvider` for tests).
     - **RFC 5869 HKDF-SHA256** (`hkdf 0.13.0` + `sha2 0.11.3`) derives independent domain-separated 256-bit subkeys from a per-vault 32-byte CSPRNG salt (`rb-storage-vault-xchacha20poly1305-v1` and `rb-storage-vault-envelope-hmac-v1`).
     - **Per-Record XChaCha20-Poly1305 AEAD** (`chacha20poly1305 0.11.0`, 192-bit CSPRNG nonces from `getrandom`) with canonical length-prefixed AAD binding `(version, profile_binding, origin, entry_id, username)`.
     - **Full-Envelope HMAC-SHA256** authenticates `(version, profile_binding, salt_hex, all_records)` preventing record deletion, replay, or truncation across reloads.
   - **Exact-Origin Isolation:** `OriginKey::parse_https` enforces exact `(scheme, host, port)` matching and rejects non-loopback `http://`, userinfo, and control chars; credentials for `https://bank.example:443` never match subdomains (`evil.bank.example`) or alternate ports (`:8443`).
   - **Memory Hygiene:** `MasterKey`, `StoredSecret`, `DecryptedCredential`, and plaintext JSON buffers implement `Zeroize` / `ZeroizeOnDrop` with redacted `Debug`.

2. **Authenticated Bookmarks & Sanitized History ([`crates/rb-storage/src/state.rs`](../../crates/rb-storage/src/state.rs)):**
   - Bound to `ProfileKind::Human` only (forbids persisting `Ephemeral`/`Agent` history to disk), authenticated via HKDF-derived `HMAC-SHA256`, serialized via `File::lock()`, and persisted atomically (`0600` temp + `sync_all()` + `rename`, unlinking temp files on error).
   - Every bookmark and history URL is sanitized through `rb_core::net_policy::NetworkPolicy::sanitize_url_for_log` before persistence (stripping userinfo, fragments, and query tokens/API keys), with bounded caps (`2000` bookmarks / `2000` history entries / `4 MiB`) and instant `clear_history_for_origin()` / `clear_all_history()` privacy wipes.

3. **RTLO-Proof Download Sanitizer & OS Quarantine Saver ([`crates/rb-storage/src/downloads.rs`](../../crates/rb-storage/src/downloads.rs)):**
   - Strips path separators (`/` and `\`), ASCII controls, Unicode bidi/RTLO/zero-width spoofing controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+061C`, `U+FEFF`), leading/trailing dots & spaces, and neutralizes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
   - Uses descriptor-relative Unix `open(O_DIRECTORY | O_NOFOLLOW)` + `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)` so downloads never follow symlinks or overwrite existing files, enforces streaming `max_bytes` quotas (unlinking partial files on violation), computes SHA-256 while streaming, and attaches OS quarantine metadata:
     - **macOS:** `com.apple.quarantine` via `libc::fsetxattr` on the open FD BEFORE writing payload bytes (positively verified via `libc::getxattr(..., XATTR_NOFOLLOW)` in unit tests).
     - **Linux:** `user.xdg.origin.url` via `libc::fsetxattr`.
     - **Windows:** `:Zone.Identifier` NTFS Alternate Data Stream (`ZoneId=3`).

4. **Desktop Shell & CLI Integration (`rb-desktop`, `rb-cli`):**
   - `CompanionShellState::sync_from_browsing_store()` loads authenticated bookmarks/history; `DownloadNotice::from_saved()` produces bilingual **TR/EN** quarantine status messages.
   - `rb-cli` adds strict `sanitize-download <filename>` and non-secret `storage-status <profiles_root> <human_profile>` commands.
