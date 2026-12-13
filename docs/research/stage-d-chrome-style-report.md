# Stage D Report: CEF 158.0.7 Chrome Style + GPUI 0.3 Coexistence & MV3 Extension Parity

Date: 2026-12-13 · Host: macOS ARM64 · CEF: `158.0.7+g8900448+chromium-158.0.8127.108` · GPUI: `0.3.0`

Evidence artifact: [`stage-d-chrome-style-results.json`](stage-d-chrome-style-results.json) · Decision: [`ADR-0008`](../adr/0008-stage-d-chrome-style-and-gpui-architecture.md) · Harness: [`poc/stage-d-chrome-style/run_stage_d_proof.py`](../../poc/stage-d-chrome-style/run_stage_d_proof.py)

## 1. Summary of Experimental Findings

| Experiment | Runtime Style Observed | Chrome Toolbar | Seatbelt Sandbox | MV3 DNR Block | `activeTab` Unauthorized Injection | Total Footprint (`proc_pid_rusage`) |
|---|---|---|---|---|---|---|
| **Exp 1: `parent_view` inside GPUI `NSWindow`** (requested `CHROME`) | `2 (ALLOY)` — CEF emitted `Chrome style is not supported for this browser` | None | 6/6 helpers (`--seatbelt-client`), `no_sandbox=false` | N/A (Alloy) | N/A (Alloy) | `231.78 MiB` (7 procs; host `64.72 MiB`) |
| **Exp 2: CEF Views `CEF_RUNTIME_STYLE_CHROME` + `CEF_CTT_NORMAL` + GPUI 0.3 Companion** | `1 (CHROME)` on `CefWindow`, `CefBrowserView`, and `CefBrowserHost` | Present (`chrome_toolbar=1`) | 8/8 helpers (`--seatbelt-client`), `no_sandbox=false` | **PASS** (`adBlocked=true`, `okLoaded=true`) | **DENIED** (`unauthorizedInjected=false`) | `331.75 MiB` (9 procs; host `79.38 MiB`) |

## 2. Production Security Enforcement Added in `crates/rb-extensions`

Alongside the live CEF 158 Chrome Style prototype, Stage D adds the permissive (`MIT OR Apache-2.0`, zero GPL/AGPL) crate [`crates/rb-extensions`](../../crates/rb-extensions/src/lib.rs) and CLI command `rb-cli validate-extension <dir>`:

1. **Manifest V3 Strict Validator ([`manifest.rs`](../../crates/rb-extensions/src/manifest.rs)):**
   - Requires `manifest_version == 3`; rejects MV2.
   - Denies `nativeMessaging`, `debugger`, and broad host patterns (`<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `file:///*`) under default policy.
   - Computes symlink-safe deterministic SHA-256 directory digests (`compute_extension_digest`) with file-count (`4096`) and byte (`64 MiB`) quotas.
2. **Integrity-Verified Per-Profile Registry ([`registry.rs`](../../crates/rb-extensions/src/registry.rs)):**
   - Strictly binds to `ProfileKind::Human` (rejects `ProfileKind::Agent` and `ProfileKind::Ephemeral` with `ForbiddenProfileKind`).
   - Signs and verifies `extensions.lock.json` via keyed SHA-256 MAC checked in constant time (`rb_core::crypto::ct_eq`).
   - Quarantines any staged extension update adding new host permissions or sensitive API permissions (`QuarantinedPendingHumanApproval`) until explicit human approval with the exact staged digest, re-verifying on-disk SHA-256 right before activation (anti-TOCTOU).
3. **Chrome Replacement Index (`CRI`) Scorer ([`cri.rs`](../../crates/rb-extensions/src/cri.rs)):**
   - Deterministic 100-point weighted CRI evaluator with mandatory external `SecurityGateStatus` pass/fail gate (a failed security gate ALWAYS returns `BlockedSecurityGate`, even at `CRI = 100.0`).

## 3. Preliminary Stage D CRI Assessment

| Dimension | Weight | Current Stage D Status | Notes |
|---|---|---|---|
| **External Security Gate (Pass/Fail)** | Mandatory | **PASS (dev scope)** | Seatbelt 100%, B1 #1–#7 closed in `develop`, zero Alloy shims, zero GPL/AGPL |
| Web Compatibility | 25 | `23 / 25` | Stock CEF 158.0.7 Chromium Blink/V8; proprietary H.264/Widevine remain open pre-release items |
| Extension Parity (MV3) | 20 | `17 / 20` | Native Chrome Style MV3 DNR + `activeTab`/`scripting` proven; Web Store CRX3 install UX next |
| UX & Accessibility | 20 | `11 / 20` | GPUI companion + CEF Chrome Views proven; docked tab/sidebar UX, shortcuts & a11y audit next |
| DevTools Parity | 10 | `9 / 10` | Native Chromium DevTools in Chrome Style |
| Resource Efficiency | 10 | `7 / 10` | `rb-governor` + Tier 0 parser + `adblock-rust` active; Tier 1 Blitz remains B4-gated |
| Auth / Autofill / Sync | 10 | `3 / 10` | Passkey entitlements, keychain UI & E2EE sync planned in Stage E |
| AI-Native Capabilities | 5 | `5 / 5` | Authenticated daemon, MCP stdio, isolated `rb-cdp` + `rb-net-proxy`, Tier 0 semantic DOM |
| **Total CRI (Interim)** | **100** | **`75 / 100`** | Clear path to `> 90 / 100` across Stage D.2 (desktop shell/UX) & Stage E (auth/sync/Web Store CRX3) |
