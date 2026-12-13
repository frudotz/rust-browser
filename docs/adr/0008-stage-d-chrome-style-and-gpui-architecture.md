# ADR-0008: Stage D Desktop Architecture — CEF 158 Chrome Style Views + GPUI 0.3 Coexistence & MV3 Extension Foundation

- **Status:** ACCEPTED (Experimentally Verified on macOS ARM64, Runtime CEF `158.0.7` / Chromium `158.0.8127.108` + GPUI `0.3.0`)
- **Date:** 2026-12-13
- **Related:** [ADR-0006](0006-foundation-and-license-boundary.md), [ADR-0007](0007-extension-runtime-security-policy.md), [Stage D Chrome Style Report](../research/stage-d-chrome-style-report.md), [Experimental Results JSON](../research/stage-d-chrome-style-results.json)

## 1. Context

In Phase 0.3 ([ADR-0007](0007-extension-runtime-security-policy.md)), independent security review ruled out Alloy-style extension shims (such as Orbit/Stanene's `activeTab + scripting -> <all_urls>` rewriting and forced `nativeMessaging`) because they weaken Chrome's extension permission boundary and fail MV3 parity.

At the start of Stage D, we needed an experimental answer on macOS ARM64 to a specific architectural question:

> Can CEF 158 **Chrome Style** (`CEF_RUNTIME_STYLE_CHROME`) be embedded directly as a child `NSView` (`parent_view`) inside a GPUI 0.3 `NSWindow`, or does CEF 158 require Views-managed Chrome Style windows — and can CEF Chrome Style and GPUI 0.3 coexist cleanly inside one macOS application process with sandboxed helper arguments and unmodified MV3 extensions?

## 2. Experimental Evidence (Live macOS ARM64)

We built and executed [`poc/stage-d-chrome-style/run_stage_d_proof.py`](../../poc/stage-d-chrome-style/run_stage_d_proof.py) (`StageDChromeStyle.app` with all 5 CEF Helper bundles and `settings.no_sandbox = 0`), capturing structured measurements in [`stage-d-chrome-style-results.json`](../research/stage-d-chrome-style-results.json) (runtime CEF version `158.0.7`, Chromium `158.0.8127.108`, Cargo GPUI `0.3.0`):

1. **Experiment 1 — `parent_view` inside GPUI `NSWindow` CANNOT use Chrome Style (Proven):**
   - Explicitly setting `winfo.parent_view = [gpuiWindow contentView]` AND `winfo.runtime_style = CEF_RUNTIME_STYLE_CHROME` caused CEF 158 to emit `Chrome style is not supported for this browser` and forced `host_runtime_style = 2 (CEF_RUNTIME_STYLE_ALLOY)` (`229.88 MiB` across 7 processes, host `63.63 MiB`, 6/6 helpers carrying `--seatbelt-client=`, `no_sandbox_flag_seen = false`).
   - Matches CEF's `include/internal/cef_types_mac.h`: Alloy style is always forced when `windowless_rendering_enabled` is true or `parent_view` is provided.
2. **Experiment 2 — CEF Chrome Style No-Extension Baseline (Proven):**
   - Views-hosted `cef_browser_view_t` (`CEF_RUNTIME_STYLE_CHROME`, `CEF_CTT_NORMAL`) inside `cef_window_t` (`CEF_RUNTIME_STYLE_CHROME`) sharing GPUI's `NSApp` RunLoop (`external_message_pump = 1`) reached `/ads/mv3-blocked.js` (`ad_server_hits = 1`, `ok_server_hits = 1`, `adBlocked = false`, `298.78 MiB` across 8 processes, 7/7 helpers with `--seatbelt-client=`).
3. **Experiment 3 — CEF Chrome Style + GPUI 0.3 Coexistence + Unmodified MV3 Extensions (Proven within test scope):**
   - Zero stderr errors; `host_runtime_style = 1 (CHROME)`, `win_style = 1 (CHROME)`, `bv_style = 1 (CHROME)`, `chrome_toolbar = 1`, `has_nswindow = 1`, `nsapp_total_windows = 2`.
   - **Helper sandbox configuration observed:** `no_sandbox_flag_seen = false`; 8/8 helper processes (1 GPU + 5 renderers + 2 utilities) carried `--seatbelt-client=` arguments. *(Note: active kernel-level Seatbelt escape probing inside a live CEF renderer remains a separate verification item beyond launch-flag inspection.)*
   - **Memory Footprint (`proc_pid_rusage`):** host process `77.41 MiB`; total process tree `327.54 MiB` across 9 processes.
   - **Server-verified MV3 DNR blocking:** `mv3-dnr-blocker` reduced server-side `/ads/mv3-blocked.js` hits from `1` (baseline) to `0` (`ad_server_hits = 0`, `ok_server_hits = 1`, `adBlocked = true`, `okLoaded = true`).
   - **Service-worker-verified `activeTab` unprompted injection denial:** `mv3-activetab-minimal` (`activeTab` + `scripting`, zero `host_permissions`, zero `<all_urls>`) confirmed service-worker startup (`sw_started`), attempted `chrome.scripting.executeScript({ world: 'MAIN' })` without reading `tab.url`, and reported Chrome's native rejection: `Error: Cannot access contents of the page. Extension manifest must request permission to access the respective host.` (`unauthorizedInjected = false`).

## 3. Scope Not Yet Exercised (Tracked for Stage D.2 / Stage E)

The following items are **explicitly NOT claimed as proven** by this ADR and remain open engineering/verification tasks:
- Interactive user-gesture `activeTab` positive control (toolbar button click granting temporary active-tab access), extension popups, DevTools panels, and permission-prompt UX flows.
- Real-world 7-extension compatibility matrix (uBlock Origin Lite, Bitwarden, Dark Reader, etc.) and Chrome Web Store CRX3 developer+publisher signature verification.
- Active Seatbelt escape probing inside CEF renderer helpers (distinct from `--seatbelt-client=` argument verification).
- Apple Developer ID signing/notarization, Sparkle EdDSA keys, Passkey entitlements, Windows/Linux desktop packaging, and B4 sandbox for network-facing Blitz.

## 4. Decision

1. **Adopt CEF 158 Chrome Style Views (`CEF_RUNTIME_STYLE_CHROME` + `CEF_CTT_NORMAL`) as the primary Human desktop browser runtime**, avoiding Alloy permission-broadening shims and custom Chromium forks.
2. **Co-host GPUI 0.3 (`MIT/Apache-2.0`) in the same Human desktop process** on the shared `NSApp` RunLoop (`external_message_pump = 1`) for our native AI Agent Sidebar, Command Palette, Tab Governor UI, and Extension Diff/Approval surfaces.
3. **Enforce strict OS-process isolation between Human Desktop (CEF Chrome Style) and Agent Browser (`rb-cdp`):**
   - [`crates/rb-extensions`](../../crates/rb-extensions/src/registry.rs) enforces `ProfileKind::Human` only, single-pass no-follow copy & streaming SHA-256 into a profile-owned read-only store (`0500`/`0400`), RFC 2104 HMAC-SHA256 authenticated versioned lockfiles (`0600` atomic write, persisted per-profile key), rejection of duplicate `install()` IDs, and quarantine of any update expanding host/content-script/externally-connectable patterns or sensitive/unclassified API permissions.
4. **Retain `MIT OR Apache-2.0` licensing across the permissive foundation** (zero GPL/AGPL code copied or linked).
