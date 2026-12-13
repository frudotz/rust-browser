# Source Provenance Inventory

Last updated: 2026-12-13 · Baseline: `research/phase-0` (Phase 0.3 Open Source Harvest).

Every evaluated, referenced, or planned upstream component is recorded below with pinned commit SHAs / versions, verified SPDX licenses, copyright holders, local modification status, security review status, and update strategy. **No GPL-3.0 code from `emilnator/orbit` or `comonadhq/stanene` has been copied into this repository.**

---

## 1. Upstream Repositories Inspected (Read-Only Reference — Zero Code Copied)

| Field | `emilnator/orbit` | `comonadhq/stanene` | `bokuweb/gpui-cef` |
|---|---|---|---|
| **Upstream repository** | `https://github.com/emilnator/orbit` | `https://github.com/comonadhq/stanene` | `https://github.com/bokuweb/gpui-cef` |
| **Pinned Commit SHA / Tag** | `5e0e2ddb1e9d74287c483c07fa1b717b436572f5` (`v0.1.10`) | `a57ba17590968ad1eea20937c760d7d49a605a1b` (`v0.1.7`) | `6b6a1d0d34e55519ff228fce5e109d331be2e9fb` (`v0.2.0`) |
| **Original file paths inspected** | `crates/gpui-cef/`, `app/src/extensions*`, `app/src/keychain.rs`, `app/src/browser/{engines,idle,profiles,agent_tabs}.rs`, `crates/orbit-agent/`, `patches/`, `scripts/{smoke_test.py,vendor-gpui.sh,build-cef-codecs.sh}`, `xtask/`, `docs/` | Same base + `pins.json`, `deny.toml`, `scripts/{cef_bump.py,check_cef_patches.py,bench_budget.py}`, `app/src/extensions*` (PR #9, #16), `docs/adr/0005*` | `crates/gpui-cef/src/{lib,options,event,message}.rs`, `crates/gpui-cef/src/platform/cef/{mod,handlers,ime,input,nsapp,pending,pump,shared}.rs`, `crates/gpui-cef/src/platform/wry/mod.rs`, `docs/message-pump-performance.md` |
| **SPDX License** | `GPL-3.0-only` | `GPL-3.0-only` | `MIT OR Apache-2.0` |
| **Copyright holders** | Orbit Browser contributors (`emilnator` et al.); contains portions from `gpui-cef contributors` & `Vercel, Inc.` | Stanene / Comonad contributors (`vahaah` et al.); derived from Orbit Browser (`emilnator` et al.) | `Copyright (c) 2026 gpui-cef contributors` (`bokuweb` et al.) |
| **Imported or modified files** | **None (0 files imported)** — architectural reference only | **None (0 files imported)** — architectural & CI pattern reference only | **None imported yet** — approved Stage D primary candidate |
| **Local modifications** | None | None | Planned (Stage D): upgrade `cef 151 → 158+` and add CEF Chrome Style path |
| **Dependency relationships** | Not linked | Not linked | Stage D desktop crate candidate (permissive boundary) |
| **Distribution obligations** | Any direct reuse/linking requires `GPL-3.0-only` full source distribution | Any direct reuse/linking requires `GPL-3.0-only` full source distribution | Retain `LICENSE-MIT` and `LICENSE-APACHE` copyright notices |
| **Security review status** | **Reviewed (Codex, 2026-12-13):** Alloy extension bridge FAIL (`activeTab+scripting`, unsigned `installed.json`, missing CRX publisher proof) | **Reviewed (Codex, 2026-12-13):** PR #9/#16 harden ZIP/HMAC/`management`; core Alloy privilege broadening remains FAIL | **Reviewed (2026-12-13):** Clean OSR/IME/pump bridge; `cef 151` outdated (must upgrade to `158+`) |
| **Update strategy** | Track security advisories & PR #6 (a11y) as reference only | Track `cef_bump` / Alloy crash fixes as reference only | Pin commit SHA in `pins.json` when adopted in Stage D |

---

## 2. Planned & PoC Upstream Dependencies

| Component | Upstream Repository | Pinned Version / SHA | SPDX License | Copyright Holders | Security Review | Distribution Obligation | Update Strategy |
|---|---|---|---|---|---|---|---|
| **CEF (Chromium Embedded Framework)** | `https://github.com/chromiumembedded/cef` | `158.0.7+g8900448+chromium-158.0.8127.108` (SHA1 `065a3f6ef3b792f634a000043e66904435a40b9f`) | `BSD-3-Clause` + Chromium third-party licenses | Marshall A. Greenblatt / CEF & Chromium Authors | Phase 0.2 Seatbelt & TLS `-202` PoC verified; Chrome 160 gap tracked | Ship `THIRD_PARTY_NOTICES.txt` & `CREDITS.html` in About page | Automated daily watch (`<=24h` KEV, `<=72h` high CVE) |
| **`cef-rs` (`cef`, `cef-dll-sys`)** | `https://github.com/tauri-apps/cef-rs` | `158.1.1+158.0.7` | `MIT OR Apache-2.0` | Tauri / `cef-rs` contributors | Checked crates.io provenance | Retain license notices | Bump with CEF pin |
| **Zed GPUI** | `https://github.com/zed-industries/zed` | `gpui 0.3.0` / rev `ef075910c99ce2c8fd07da4174e7c3bb71513f35` | `Apache-2.0` (must strip GPL-3.0 `ztracing`) | Zed Industries, Inc. | Phase 0.1/0.2 macOS PoC verified | Retain `Apache-2.0` notice; verify zero `ztracing` via `cargo deny` | Monthly pinned bump |
| **Blitz (`blitz-{dom,html,paint,traits}`)** | `https://github.com/DioxusLabs/blitz` | `=0.3.0-beta.7` (`ac3527439a63`) + `anyrender_vello_cpu 0.20.0` | `MIT OR Apache-2.0` · **Stylo `0.25.0` `MPL-2.0`** | Dioxus Labs & Servo/Stylo contributors | Codex source audit + Phase 0.2 benchmark; **B4 OS sandbox OPEN** | File-level `MPL-2.0` source availability for Stylo changes + notices | Pin exact beta versions together |
| **`adblock-rust` (`adblock`)** | `https://github.com/brave/adblock-rust` | `0.13.7` (active in `crates/rb-net-proxy` & `crates/rb-cdp`) | `MPL-2.0` | Brave Software, Inc. | Integrated in PR #2 (`ContentFilter`, Class K-Filter); zero GPL/AGPL transitive deps | Retain `MPL-2.0` notice & source link for modified files | Quarterly crate bump; signed filter lists |
| **`httparse`** | `https://github.com/seanmonstar/httparse` | `1.10.1` (active in `crates/rb-net-proxy`) | `MIT OR Apache-2.0` | Sean McArthur & contributors | Integrated in PR #2 (RFC 9112 request/response header parser) | Retain `MIT`/`Apache-2.0` notices | Track via Dependabot |
| **`vercel-labs/agent-browser` (snapshot format)** | `https://github.com/vercel-labs/agent-browser` | Design pattern reference (`cli/src/native/{snapshot,element}.rs`) | `Apache-2.0` | Vercel, Inc. and contributors | Pattern-level clean-room design | Retain attribution in `NOTICE` when adapted | Track spec changes |
| **Sparkle** | `https://github.com/sparkle-project/Sparkle` | `2.x` (planned Stage D macOS release) | `MIT` | Andy Matuschak & Sparkle contributors | EdDSA signature verification mandatory | Retain `MIT` notice | Track security advisories |
| **Rust Toolchain (local build cache)** | `https://github.com/rust-lang/rust` | `1.100.1` (`20ddd0171`, SHA256 `48a49965...`) | `MIT OR Apache-2.0` | The Rust Project Developers | SHA-256 verified in `.cache/` | Build tool only (std runtime notices via `cargo-about` at release) | Pin via `rust-toolchain.toml` |
