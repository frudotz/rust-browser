# Third-Party Licenses & Distribution Obligations

Last updated: 2026-12-13.

This file summarizes the third-party licenses applicable to the `rust-browser` workspace, PoCs, and planned distribution components. At release packaging time, an automated generator (e.g., `cargo-about` / `xtask notices`) MUST embed full license texts, Chromium's `CREDITS.html`, and this summary into the application's **About → Libraries & Licenses** page.

## 1. License Compatibility Summary

| Category | SPDX Identifiers | Policy in `rust-browser` |
|---|---|---|
| **Permissive (Stage C Core & Stage D Primary)** | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `BSL-1.0`, `CC0-1.0` | **ALLOWED** — retain copyright & license notices. |
| **File-Level Weak Copyleft** | `MPL-2.0` (`stylo`, `adblock`) | **ALLOWED WITH OBLIGATION** — preserve notices; make modified MPL-2.0 files available under MPL-2.0; link source in About page. |
| **Strong Copyleft** | `GPL-3.0-only`, `GPL-3.0-or-later`, `AGPL-3.0` | **DENIED IN STAGE C CORE (`deny.toml`)** — never linked into permissive `rb-*` core/daemon crates. Only permitted if user explicitly approves a separate `GPL-3.0-only` desktop distribution boundary. |
| **Patent / Proprietary Restricted** | FFmpeg `LGPL-2.1` + H.264/AAC patents, Google Widevine CDM | **PUBLIC DISTRIBUTION BLOCKED** until lawful licensing or OS-native delegation is verified. |

## 2. Key Upstream Notices

- **CEF (Chromium Embedded Framework)** — `BSD-3-Clause` (with Chromium third-party `CREDITS.html`).
- **`tauri-apps/cef-rs`** — `MIT OR Apache-2.0`.
- **Zed GPUI (`zed-industries/gpui`)** — `Apache-2.0` (with GPL-3.0 `ztracing` excluded via clean-room no-op stub).
- **Dioxus Blitz & AnyRender (`DioxusLabs/blitz`, `DioxusLabs/anyrender`)** — `MIT OR Apache-2.0`; transitive **Servo Stylo (`style`)** — `MPL-2.0`.
- **Brave `adblock-rust` (`adblock 0.13.7`, active in `rb-net-proxy` / `rb-cdp`)** — `MPL-2.0`.
- **`httparse 1.10.1` (active in `rb-net-proxy`)** — `MIT OR Apache-2.0`.
- **Vercel `agent-browser` (accessibility snapshot & ref design)** — `Apache-2.0` (see [`NOTICE`](NOTICE)).
- **Sparkle (macOS updater, planned Stage D)** — `MIT`.

See [`SOURCE_PROVENANCE.md`](SOURCE_PROVENANCE.md) and [`docs/research/sbom-phase03.json`](docs/research/sbom-phase03.json) for pinned versions, commit SHAs, and checksums.
