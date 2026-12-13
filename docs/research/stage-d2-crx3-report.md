# Stage D.2 Report: Audited CRX3 Cryptographic Verification, Immutable Golden Store vs Runtime Materialization & `rb-desktop` Launch Contract

Date: 2026-12-13 · Host: macOS ARM64 · Runtime CEF: `158.0.7` (Chromium `158.0.8127.108`) · GPUI: `0.3.0`

Evidence artifact: [`stage-d2-results.json`](stage-d2-results.json) · Harness: [`poc/stage-d-chrome-style/run_stage_d2_crx3_proof.py`](../../poc/stage-d-chrome-style/run_stage_d2_crx3_proof.py) · Architecture decision: [`ADR-0008`](../adr/0008-stage-d-chrome-style-and-gpui-architecture.md)

## 1. Key Deliverables Added

1. **Audited CRX3 Cryptographic Verifier & Safe Extractor ([`crates/rb-extensions/src/crx3.rs`](../../crates/rb-extensions/src/crx3.rs)):**
   - Parses Chromium `Cr24` v3 headers and bounded `CrxFileHeader` / `SignedData` protobuf wire structures without panics, rejecting CRX2, malformed/overlong varints, field 0, duplicate `signed_header_data`/`crx_id`, and `> 16` proofs.
   - Verifies **every** `sha256_with_rsa` (`rsa 0.10.0`, PKCS#1 v1.5 SHA-256, enforcing `2048..=8192`-bit modulus and odd exponent `>= 3`) and `sha256_with_ecdsa` (`p256 0.14.0`, NIST P-256 SPKI DER + ASN.1 DER signature) proof over the exact Chromium `"CRX3 SignedData\0" || LE32(len) || signed_header_data || zip` payload.
   - Cryptographically binds `crx_id` (`SHA-256(spki_der)[0..16]`) to canonical 32-char Chromium `[a-p]{32}` extension IDs and enforces optional `required_publisher_key_hashes` (Chrome Web Store publisher proof policy) and `expected_extension_id` pinning on updates (`ExtensionRegistry::install_crx3`, `stage_update_crx3`).
   - Extracts verified ZIP payloads via `zip 9.9.0` (`MIT`, pure Rust `zlib-rs`) rejecting zip-slip (`..`, absolute paths, drive colons, backslashes, trailing spaces/dots), symlinks (`entry.is_symlink()` + Unix mode check), special files, encryption, case-colliding entries (e.g., `manifest.json` vs `MANIFEST.JSON`), and streaming decompression quotas (`1 MiB` manifest, `64 MiB` total, `4096` entries, depth `32`).
2. **Empirical CEF 158 Discovery & Immutable-Store / Runtime-Materialization Split:**
   - Live macOS testing against CEF `158.0.7` (`158.0.8127.108`) demonstrated that Chromium's `UnpackedInstaller` writes `_metadata/generated_indexed_rulesets/_ruleset1` inside `--load-extension=<dir>` at startup. Pointing `--load-extension` directly at a `0500` read-only store blocks startup, while making the golden store writable would invalidate its SHA-256 digest on the next launch.
   - Solved cleanly via `ExtensionRegistry::materialize_verified_runtime_extensions()` and `rb_desktop::launch::prepare_verified_cef_launch()`: the `0500/0400` golden store remains 100% immutable while each verified launch materializes a per-session `0700`-dir / `0400`-file copy under `<profile>/runtime_extensions/session-<nonce>/` with simultaneous descriptor-relative SHA-256 verification.
3. **Production Desktop Shell Contract ([`crates/rb-desktop`](../../crates/rb-desktop/src/lib.rs)):**
   - [`launch.rs`](../../crates/rb-desktop/src/launch.rs): enforces `CefChromeStyleNative`, wires verified Human extensions into `--load-extension`, rejects cross-profile registry mismatches, forbids `--no-sandbox` and disallowed start URL schemes, and locks down `Agent`/`Ephemeral` profiles with `--disable-extensions` + mandatory `rb-net-proxy` loopback binding.
   - [`shell.rs`](../../crates/rb-desktop/src/shell.rs): production companion shell state managing tabs, bounded bookmarks/history, and localized **TR/EN** human-in-the-loop MV3 quarantine approval prompts.
   - [`rb-cli`](../../crates/rb-cli/src/main.rs): added `verify-crx3`, `install-crx3`, `print-launch-plan`, and `prepare-launch`.

## 2. Live Verification Summary (`stage-d2-results.json`)

| Verification Check | Observed Result |
|---|---|
| Independent OpenSSL CRX3 (`RSA-2048` dev + `ECDSA P-256` publisher) -> RustCrypto `rb-cli verify-crx3` | **PASS** (`2` verified proofs, publisher SHA-256 policy enforced) |
| 1-byte ZIP payload tamper -> `rb-cli verify-crx3` | **REJECTED** (`RSA PKCS#1 v1.5 SHA-256 failed: signature error`) |
| `rb-cli install-crx3` + `rb-cli prepare-launch` (`Human`) | Installed into `0500/0400` golden store; materialized isolated session dir wired into `--load-extension` |
| `rb-cli print-launch-plan` (`Agent`) | `--disable-extensions` + `--proxy-server=http://127.0.0.1:18080`, `0` extension dirs |
| Live CEF `158.0.7` (`158.0.8127.108`) Chrome Style + GPUI `0.3.0` | `host_runtime_style=1(CHROME)`, `chrome_toolbar=1`, `ad_server_hits=0`, `ok_server_hits=1`, `adBlocked=true`, `7/7` helpers `--seatbelt-client=` (`no_sandbox_flag_seen=false`), `299.46 MiB` total (host `76.94 MiB`), empty stderr |
| Post-exit golden store SHA-256 check | `_metadata/generated_indexed_rulesets/` isolated to ephemeral runtime dir; golden store **100% intact** |
| Workspace license audit | `169` audited crates, **zero** GPL/AGPL-only dependencies |
