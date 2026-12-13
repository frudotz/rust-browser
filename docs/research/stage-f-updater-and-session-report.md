# Stage F Report: Signed M-of-N Release & CEF CVE Updater + Crash-Recovery Session Store

Date: 2026-12-13 · Workspace: 12 permissive (`MIT OR Apache-2.0`) Rust crates · Audited crates: `179` (`12` workspace + `167` external, zero new external crates added, zero GPL/AGPL-only dependencies)

## 1. Security Architecture

1. **TUF-Inspired Signed Release & CEF CVE Updater ([`crates/rb-updater/src/lib.rs`](../../crates/rb-updater/src/lib.rs)):**
   - **Zero New External Crypto Dependencies:** Uses our already-audited `p256 0.14.0` + `sha2 0.11.3` RustCrypto stack.
   - **Canonical Binary Signing Transcript:** Verifies M-of-N distinct pinned NIST P-256 SPKI DER keys over `"rb-updater-manifest-v1\0"` + deterministic length-prefixed binary serialization of every security-relevant field (`schema_version`, `channel`, `manifest_epoch`, `app_version`, `cef_chromium_major`, `cef_build`, `published_utc_secs`, `expires_utc_secs`, `security_advisory`, and all `artifacts`), with `#[serde(deny_unknown_fields)]`, strict canonical DER round-trip checks, and low-S non-malleability (`sig.normalize_s() == sig`).
   - **Anti-Rollback & Anti-Freeze Protections:** Rejects epoch rollbacks (`manifest_epoch <= current.manifest_epoch`), app SemVer downgrades, Chromium/CEF major or build downgrades, expired manifests (`now_utc_secs > expires_utc_secs`), excessive lifetimes (`> 90 days`), and future-dated timestamps beyond 300 s clock skew.
   - **Artifact URL & Streaming Integrity:** Rejects non-`https://`, `blob:`, userinfo, query/fragment, SSRF/private-network hosts (via `rb_core::net_policy::NetworkPolicy`), and non-allowlisted hosts across all manifest artifacts; `verify_artifact_stream` verifies exact `size_bytes` and constant-time SHA-256 (`ct_eq`) over bounded streaming chunks.

2. **Authenticated Crash-Recovery Session Store ([`crates/rb-storage/src/session.rs`](../../crates/rb-storage/src/session.rs)):**
   - Strictly `ProfileKind::Human` only (`Agent` and `Ephemeral` fail closed with `ForbiddenProfileKind`).
   - Uses descriptor/handle-pinned `PinnedProfileDir` + `File::lock()` + HKDF-SHA256-derived `HMAC-SHA256` (`rb-storage-session-hmac-v1`) + atomic replacement (`session_state.json`).
   - Sanitizes every persisted tab URL through shared WHATWG `canonicalize_http_or_https_origin` (blocking `blob:`, `javascript:`, `file:`) and `NetworkPolicy::sanitize_url_for_log` (stripping userinfo, query secrets, and fragments), with bounded `MAX_SESSION_TABS = 256` and `MAX_SESSION_FILE_BYTES = 2 MiB`.
   - **3-Crash Safe-Mode Circuit Breaker:** `begin_session()` increments `consecutive_unclean_exits` whenever the prior `startup_in_progress` flag was not cleared by `mark_clean_shutdown()`. At `>= 3` consecutive unclean exits, `begin_session()` returns `RecoveryMode::SafeModeLazyRestore`, instructing `CompanionShellState::restore_from_session_startup()` to keep restored tabs suspended (`is_loading = false`) and present a bilingual **TR/EN** `SafeModeNotice` with extensions disabled for recovery.

3. **CLI & Honest CRI Evaluation (`rb-cli`):**
   - `rb-cli verify-update` validates M-of-N signed release manifests with strict flag parsing (exit code 2 on malformed flags) and redacted `error_category` responses.
   - `rb-cli storage-status` extends genuinely read-only inspection with `session_tab_count` and `safe_mode_active`.
   - `rb-cli cri-report` reports the honest Stage F CRI snapshot (6/6 security gates passing, `BelowCriOrFloorThreshold` until full GPUI desktop window chrome & daily-driver P0 workflows reach the GA `> 90.0` and `>= 3/4` floors).

## 2. Threat Model & Explicit Limitations

- **Updater Clock Dependency:** Freeze-attack expiration relies on the host clock (`now_utc_secs`); an attacker controlling both network traffic and the local system clock can delay expiration detection.
- **Installed Epoch Persistence:** `InstalledReleaseState` must be supplied from authenticated build metadata or a signed local store outside untrusted update responses.
- **Session File Rollback / Same-UID Boundary:** As with `vault.rs` and `state.rs`, per-file `HMAC-SHA256` detects tampering and truncation, while whole-file rollback/replay, file deletion, and same-UID master-key compromise require external OS/TPM monotonic state.
