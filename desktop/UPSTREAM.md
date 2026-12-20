# Desktop shell (GPL-3.0-only)

This directory is a **separate Cargo workspace** derived from Orbit Browser
(`emilnator/orbit` @ `5e0e2dd`, v0.1.10, GPL-3.0-only), imported unmodified as the
starting point for the desktop UI. Everything here is GPL-3.0-only (see `LICENSE`).

- The rest of the repository (core, governor, agent daemon, storage, net-proxy …)
  stays `MIT OR Apache-2.0` and must **not** import code from here. The desktop may
  depend on the permissive crates, never the reverse.
- Planned upstream patches to cherry-pick from `comonadhq/stanene`:
  `d60e370` (strip `management` permission), `e6c97d5` (FedCM Alloy crash),
  `a57ba17` (Chromium 158 media prompt crash).
- Build: see `README.md` (`scripts/vendor-gpui.sh` recreates `vendor/zed`, not tracked).
- Product name/branding is a placeholder and will be renamed before release.
  Temporary brand **Rust Browser** is centralized in `app/src/brand.rs`
  (plus mirrors in `xtask/src/main.rs` and `app/Cargo.toml`). The profile folder
  (`Application Support/Orbit Browser`, `%LOCALAPPDATA%\Orbit Browser\profile`),
  the agent socket path and the Keychain item `Orbit Browser Safe Storage` keep
  the old name on purpose so existing profiles stay readable; logs moved to the
  new name (one-time migration). Orbit attribution (`LICENSE`, this file, the
  About page credit "Based on Orbit (GPL-3.0)") must stay.
