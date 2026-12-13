# Stage D Report: CEF 158.0.7 Chrome Style + GPUI 0.3 Coexistence & MV3 Extension Foundation

Date: 2026-12-13 · Host: macOS ARM64 · Runtime CEF: `158.0.7` (Chromium `158.0.8127.108`) · GPUI: `0.3.0`

Evidence artifact: [`stage-d-chrome-style-results.json`](stage-d-chrome-style-results.json) · Decision: [`ADR-0008`](../adr/0008-stage-d-chrome-style-and-gpui-architecture.md) · Harness: [`poc/stage-d-chrome-style/run_stage_d_proof.py`](../../poc/stage-d-chrome-style/run_stage_d_proof.py)

## 1. Summary of Observed Experimental Results

| Experiment | Runtime Style Observed | Chrome Toolbar | Helper `--seatbelt-client` / `--no-sandbox` | Server `/ads/mv3-blocked.js` Hits | Server `/ok.js` Hits | `activeTab` SW Execution Result | Total Footprint (`proc_pid_rusage`) |
|---|---|---|---|---:|---:|---|---|
| **Exp 1: `parent_view` inside GPUI `NSWindow`** (requested `CHROME`) | `2 (ALLOY)` — CEF logged `Chrome style is not supported for this browser` | None | `6/6` helpers / `false` | `1` | `1` | N/A | `229.48 MiB` (7 procs; host `63.64 MiB`) |
| **Exp 2: Chrome Style Baseline (No Extensions)** | `1 (CHROME)` on Window, BrowserView & Host | Present (`1`) | `7/7` helpers / `false` | **`1`** (`adBlocked=false`) | **`1`** | N/A | `298.45 MiB` (8 procs; host `76.10 MiB`) |
| **Exp 3: Chrome Style + GPUI 0.3 + MV3 Extensions** | `1 (CHROME)` on Window, BrowserView & Host | Present (`1`) | `8/8` helpers / `false` | **`0`** (`adBlocked=true`) | **`1`** (`okLoaded=true`) | **SW started, attempted `world: 'MAIN'`, natively rejected** (`Cannot access contents of the page`) | `314.89 MiB` (9 procs; host `78.28 MiB`) |

*Scope note:* Helper `--seatbelt-client=` arguments and absence of `--no-sandbox` were verified across all observed processes; active in-renderer Seatbelt escape probing, user-clicked `activeTab` positive controls, extension popups, DevTools workflows, and Chrome Web Store CRX3 installation remain tracked for Stage D.2 / Stage E.

## 2. Production Security Enforcement Added in `crates/rb-extensions`

Stage D adds the permissive (`MIT OR Apache-2.0`, zero GPL/AGPL) crate [`crates/rb-extensions`](../../crates/rb-extensions/src/lib.rs) and `rb-cli validate-extension <dir>`:

1. **Complete Manifest V3 Validator & Streaming Digester ([`manifest.rs`](../../crates/rb-extensions/src/manifest.rs)):**
   - Parses and validates ALL permission-bearing MV3 fields: `permissions`, `optional_permissions`, `host_permissions`, `optional_host_permissions`, `content_scripts[].matches`, and `externally_connectable.matches`.
   - Normalizes match patterns per Chromium host-permission semantics (ignoring path component on host permissions) and rejects broad patterns (`<all_urls>`, `*://*/*`, `https://*/...`, `file://*`) and privileged APIs (`nativeMessaging`, `debugger`, `proxy`, `webRequestBlocking`, `userScripts`) under default policy.
   - Uses fail-safe permission classification: only an explicit low-risk allowlist is non-sensitive; `downloads`, `desktopCapture`, `geolocation`, `scripting`, `cookies`, and any unknown/new API trigger update quarantine.
   - Streams SHA-256 through a fixed `8 KiB` buffer using descriptor-relative `openat` + `O_NOFOLLOW | O_NONBLOCK` on Unix (preventing intermediate-directory symlink swaps and FIFO hangs), hashing both empty directories (`D`) and files (`F`), rejecting symlinks, special files, and ambiguous entry names, with bounded manifest (`1 MiB`), entry count (`4096`), depth (`32`), and total byte (`64 MiB`) quotas.
2. **Profile-Owned Immutable Staging & HMAC-SHA256 Lockfile Registry ([`registry.rs`](../../crates/rb-extensions/src/registry.rs)):**
   - Enforces `ProfileKind::Human` only (forbids `Agent` and `Ephemeral`) and verifies non-symlink `extensions_store` `(dev, ino)` identity and direct-child containment.
   - Serializes concurrent registry instances per profile via an exclusive `flock` guard, reloading persisted state before every mutation and creating `extensions.mac.key` atomically via `O_CREAT | O_EXCL` (`create_new(true)`).
   - Copies and hashes extension trees in a single descriptor-relative pass (`stage_and_verify_copy`) into a profile-owned read-only store (`0500` dirs / `0400` files) so source mutations after validation cannot alter staged content.
   - Rejects duplicate `install()` IDs (`AlreadyInstalled`) and compares each MV3 permission category independently (`host_permissions`, `optional_host_permissions`, `content_scripts[].matches`, `externally_connectable.matches`) so promoting optional → required or adding content scripts on an existing host always triggers `PermissionDiff` quarantine and digest-bound `approve_quarantined_update()`.
   - Authenticates `version + profile_binding + entries` via RFC 2104 **HMAC-SHA256** (`hmac 0.12.1` + `sha2 0.10.9`) verified in constant time, enforces the `4 MiB` cap before writing, and persists atomically via CSPRNG-named `0600` temp files with `sync_all()` and commit-after-persist state updates.
3. **Phase 0.3-Aligned CRI Scorer ([`cri.rs`](../../crates/rb-extensions/src/cri.rs)):**
   - Implements the exact official weights (`25 / 20 / 15 / 10 / 10 / 10 / 10`), mandatory per-dimension floors (`22.5 / 18.0 / 12.0 / 8.0 / 8.5 / 8.5 / 8.5`), P0 workflow floor (`>= 3/4`), strictly `> 90.0` release threshold, and independent external security pass/fail gate from [`chrome-parity-requirements.md`](chrome-parity-requirements.md).

## 3. Interim Stage D CRI Tracking (Aligned with Official Phase 0.3 Rubric)

| # | Dimension | Weight | Mandatory Floor | Interim Stage D | Status |
|---|---|---:|---:|---:|---|
| 1 | Web Standards & Site Compatibility | 25 | `>= 22.5` | `20.0` | Stock CEF 158.0.7 Blink/V8; top-50 suite & codec/DRM gaps open |
| 2 | Core Browser Features | 20 | `>= 18.0` | `8.0` | Chrome Style window + toolbar proven; tabs/bookmarks/history/downloads UI next |
| 3 | Extension Ecosystem (MV3) | 15 | `>= 12.0` | `8.0` | DNR + unprompted `activeTab` denial + `rb-extensions` proven; CRX3/popups/7-ext matrix next |
| 4 | Media & Communications | 10 | `>= 8.0` | `5.0` | Open codecs (VP9/AV1/Opus) ready; H.264/AAC & FairPlay/WKWebView routing open |
| 5 | Auth & Credentials | 10 | `>= 8.5` | `3.0` | Per-profile isolation & key persistence ready; OS Keychain UI & Passkeys open |
| 6 | UX & Accessibility | 10 | `>= 8.5` | `4.0` | GPUI 0.3 coexistence proven; docked sidebar, VoiceOver `AXWebArea`, IME & TR/EN l10n next |
| 7 | Platform Integration & Updates | 10 | `>= 8.5` | `5.0` | `adblock-rust`, B1 proxy & `cef-watch.yml` ready; Sparkle/signing/crash recovery next |
| — | **Total CRI (Interim)** | **100** | **`> 90.0`** | **`53.0`** | **Honest interim score (`BelowCriOrFloorThreshold`); P0 min score currently `2/4`** |
| — | **External Security Gate (CRI-External)** | Mandatory | **100% PASS** | **PASS (dev scope)** | B1 #1–#7 closed in `develop`, zero Alloy shims, zero GPL/AGPL |
