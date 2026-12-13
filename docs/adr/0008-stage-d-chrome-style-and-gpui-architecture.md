# ADR-0008: Stage D Desktop Architecture — CEF 158 Chrome Style Views + GPUI 0.3 Coexistence & Native MV3 Extension Parity

- **Status:** ACCEPTED (Experimentally Verified on macOS ARM64, CEF `158.0.7` + GPUI `0.3.0`)
- **Date:** 2026-12-13
- **Related:** [ADR-0006](0006-foundation-and-license-boundary.md), [ADR-0007](0007-extension-runtime-security-policy.md), [Stage D Chrome Style Report](../research/stage-d-chrome-style-report.md), [Experimental Results JSON](../research/stage-d-chrome-style-results.json)

## 1. Context

In Phase 0.3 ([ADR-0007](0007-extension-runtime-security-policy.md)), independent security review ruled out Alloy-style extension shims (such as Orbit/Stanene's `activeTab + scripting -> <all_urls>` rewriting and forced `nativeMessaging`) because they weaken Chrome's extension permission boundary and fail MV3 parity.

At the start of Stage D, we needed an experimental answer on macOS ARM64 (`CEF 158.0.7+g8900448+chromium-158.0.8127.108` + `gpui 0.3.0`) to a critical technical question:

> Can CEF 158 **Chrome Style** (`CEF_RUNTIME_STYLE_CHROME`) be embedded directly as a child `NSView` (`parent_view`) inside a GPUI 0.3 `NSWindow`, or does CEF 158 require Views-managed Chrome Style windows — and if so, can CEF Chrome Style and GPUI 0.3 coexist cleanly inside one macOS application process with 100% Seatbelt sandboxing and unmodified MV3 extensions?

## 2. Experimental Proof (Live macOS ARM64, CEF 158.0.7 + GPUI 0.3.0)

We built and executed [`poc/stage-d-chrome-style/`](../../poc/stage-d-chrome-style/run_stage_d_proof.py) (`StageDChromeStyle.app` with all 5 CEF Helper bundles and `settings.no_sandbox = 0`), capturing structured measurements in [`stage-d-chrome-style-results.json`](../research/stage-d-chrome-style-results.json):

1. **`parent_view` inside GPUI `NSWindow` CANNOT use Chrome Style:**
   - Explicitly setting `winfo.parent_view = [gpuiWindow contentView]` AND `winfo.runtime_style = CEF_RUNTIME_STYLE_CHROME` caused CEF 158 to emit:
     `ERROR:cef/libcef/browser/browser_host_create.cc:249] Chrome style is not supported for this browser`
     and forced `host_runtime_style = 2 (CEF_RUNTIME_STYLE_ALLOY)`.
   - This matches `.cache/cef-158.0.7/include/internal/cef_types_mac.h`: *"Alloy style will always be used if `windowless_rendering_enabled` is true or if `parent_view` is provided."*
2. **CEF 158 Chrome Style Views + GPUI 0.3 Coexist Cleanly in One macOS Process:**
   - Creating a Views-hosted `cef_browser_view_t` (`CEF_RUNTIME_STYLE_CHROME`, `CEF_CTT_NORMAL`) inside a top-level `cef_window_t` (`CEF_RUNTIME_STYLE_CHROME`) with `settings.external_message_pump = 1` and our `CefAppProtocol` swizzle on GPUI's `NSApp` succeeded with **zero stderr errors**:
     - `host_runtime_style = 1 (CHROME)`, `win_style = 1 (CHROME)`, `bv_style = 1 (CHROME)`, `chrome_toolbar = 1`, `has_nswindow = 1`, `gpui_windows = 2`.
     - **100% Seatbelt Sandbox:** `no_sandbox_flag_seen = false`; 8/8 helper processes (1 GPU + 5 renderers + 2 utilities) ran with `--seatbelt-client=`.
     - **Memory Footprint (`proc_pid_rusage`):** host process (`GPUI 0.3 + CEF 158 Chrome Style`) `79.38 MiB`; total process tree with 2 MV3 extensions active `331.75 MiB` (vs `231.78 MiB` for `parent_view` Alloy without extensions).
3. **Real Unmodified MV3 Extensions Work Natively Without Privilege Broadening:**
   - Both synthetic MV3 extensions passed [`rb-cli validate-extension`](../../crates/rb-extensions/src/manifest.rs) beforehand.
   - `mv3-dnr-blocker` (`declarativeNetRequest`) natively blocked `/ads/mv3-blocked.js` (`adBlocked: true`) while allowing `/ok.js` (`okLoaded: true`).
   - `mv3-activetab-minimal` (`activeTab` + `scripting`, zero `host_permissions`, zero `<all_urls>`, zero `nativeMessaging`) loaded unmodified and its unprompted `chrome.scripting.executeScript` attempt was **denied** (`unauthorizedInjected: false`) — proving native Chrome Style enforces `activeTab` user-gesture boundaries without Alloy privilege escalation.

## 3. Decision

1. **Adopt CEF 158 Chrome Style Views (`CEF_RUNTIME_STYLE_CHROME` + `CEF_CTT_NORMAL`) as the primary Human desktop browser runtime** on macOS (and cross-platform Stage D), guaranteeing native Chrome MV3 extension parity, DevTools, toolbar extension actions, popups, and permission prompts with zero custom Chromium forks and zero Alloy shims.
2. **Co-host GPUI 0.3 (`MIT/Apache-2.0`) in the same Human desktop application process** on the shared `NSApp` RunLoop (`external_message_pump = 1`) for our native AI Agent Sidebar, Command Palette, Workspace/Tab Governor UI, Extension Approval & Diff Dialogs, and future B4-gated Tier 1 Blitz reader surfaces (docked/child `NSWindow` paired with CEF's `NSWindow*` from `cef_window_t::get_window_handle()`).
3. **Enforce strict OS-process isolation between Human Desktop (CEF Chrome Style) and Agent Browser (`rb-cdp`):**
   - Because Chromium's `--load-extension` switch is process-wide, third-party extensions MUST NEVER be passed to Agent or Ephemeral browser processes.
   - [`crates/rb-extensions`](../../crates/rb-extensions/src/registry.rs) enforces this in code: `ExtensionRegistry::open` rejects `ProfileKind::Agent` and `ProfileKind::Ephemeral`, verifies SHA-256 directory digests and keyed lockfile MACs, and quarantines updates that expand host or sensitive API permissions until explicit human approval.
4. **Retain `MIT OR Apache-2.0` licensing across the entire core and Stage D permissive foundation** (zero GPL/AGPL code copied or linked).

## 4. Consequences

- **Positive:** Immediate native MV3 extension compatibility (`activeTab`, `scripting`, `declarativeNetRequest`, action popups, DevTools) with 100% Seatbelt sandboxing, zero Chromium C++ patch maintenance burden, and clean GPUI 0.3 coexistence.
- **Trade-off:** The browser viewport toolbar uses CEF Chrome Style's native Chrome Views chrome (`CEF_CTT_NORMAL` / `CEF_CTT_LOCATION`) rather than drawing custom GPUI pixels directly over an Alloy `parent_view` — an explicit, intentional priority decision aligned with our immutable priority order (**Security & Privacy → Web Compatibility → Functional & Extension Parity (CRI > 90) → UX**).
- **Pre-Public Release Items Still Open (unchanged):** Apple Developer ID signing/notarization, Sparkle EdDSA keys, Passkey entitlements, real Windows/Linux desktop packaging tests, and B4 sandbox for network-facing Blitz.
