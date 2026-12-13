# Stage D.2 Report: Audited CRX3 Cryptographic Verification, End-to-End Chromium Identity Binding & `rb-desktop` Launch Contract

Date: 2026-12-13 · Host: macOS ARM64 · Runtime CEF: `158.0.7` (Chromium `158.0.8127.108`) · GPUI: `0.3.0`

Evidence artifact: [`stage-d2-results.json`](stage-d2-results.json) · Harness: [`poc/stage-d-chrome-style/run_stage_d2_crx3_proof.py`](../../poc/stage-d-chrome-style/run_stage_d2_crx3_proof.py) · Architecture decision: [`ADR-0008`](../adr/0008-stage-d-chrome-style-and-gpui-architecture.md)

## 1. Key Deliverables Added

1. **Audited CRX3 Cryptographic Verifier & Safe Extractor ([`crates/rb-extensions/src/crx3.rs`](../../crates/rb-extensions/src/crx3.rs)):**
   - Parses Chromium `Cr24` v3 headers and bounded `CrxFileHeader` / `SignedData` protobuf wire structures enforcing canonical minimal varints, valid field numbers (`1..=536_870_911`, excluding reserved `19000..=19999`), single `signed_header_data`/`crx_id`, and `<= 16` proofs.
   - Verifies **every** `sha256_with_rsa` (`rsa 0.10.0` `pkcs1v15::VerifyingKey`, enforcing PKCS#1 OID `1.2.840.113549.1.1.1`, exact `n().bit_width()` in `2048..=8192`, odd exponent `>= 3`) and `sha256_with_ecdsa` (`p256 0.14.0`, NIST P-256 SPKI DER + ASN.1 DER signature) proof over the exact Chromium `"CRX3 SignedData\0" || LE32(len) || signed_header_data || zip` payload.
   - **End-to-End Developer Identity Binding:** captures the verified developer SPKI DER, rejects conflicting `manifest.json` `"key"` fields (`ConflictingManifestKey`), and injects `"key"` when absent before golden-store hashing so Chromium's `ComputeExtensionID` derives the exact verified `[a-p]{32}` `chrome.runtime.id` regardless of materialized session path.
   - **Authenticated Signing Provenance (`registry.rs`):** persists `InstallProvenance::SignedCrx3 { developer_spki_sha256_hex, required_publisher_key_hashes_hex }` inside the HMAC-SHA256 lockfile; rejects unsigned `stage_update()` downgrades (`SignedUpdateRequired`), rejects conflicting caller `expected_extension_id`, enforces all persisted publisher pins across signed updates, and rejects stale approvals on already-active entries (`NoPendingQuarantinedUpdate`).
   - **Raw ZIP Central Directory Preflight & Descriptor-Relative Extraction:** walks raw EOCD + Central Directory headers BEFORE `zip 9.9.0` indexing to reject raw/case-folded duplicate filenames, ZIP64/multi-disk archives, and `> 4096` raw entries; extracts via descriptor-relative Unix `openat`/`mkdirat` into an empty verified directory rejecting zip-slip, symlinks, special files, encryption, trailing dots/spaces, and decompression quotas (`1 MiB` manifest, `64 MiB` total, depth `32`).
   - **Complete `PermissionDiff` Coverage (`manifest.rs`, `shell.rs`):** detects removal of `content_scripts[].exclude_matches` and expansion of `externally_connectable.ids` in addition to all 4 host/match categories and sensitive API permissions.
2. **Empirical CEF 158 Discovery & Immutable-Store vs Runtime-Materialization Split:**
   - Live macOS testing against CEF `158.0.7` (`158.0.8127.108`) demonstrated that Chromium's `UnpackedInstaller` writes `_metadata/generated_indexed_rulesets/_ruleset1` inside `--load-extension=<dir>` at startup.
   - Solved via `ExtensionRegistry::materialize_verified_runtime_extensions()` (Unix descriptor-pinned `openat`/`mkdirat`/`fchmod`; explicitly fail-closed `UnsupportedPlatform` on non-Unix) and `rb_desktop::launch::prepare_verified_cef_launch()`: the `0500/0400` golden store remains 100% immutable while each launch materializes a per-session `0700`-dir / `0400`-file copy under `<profile>/runtime_extensions/session-<nonce>/` with explicit `PreparedCefLaunch::cleanup()`.
   - *Runtime mutation boundary note:* Because Chromium requires a writable extension directory for `_metadata/generated_indexed_rulesets/`, the materialized session directory is `0700` owned by the current OS UID (same-UID processes with profile directory access can still modify it between materialization and CEF load; the immutable golden store preserves cross-launch integrity).
3. **Production Desktop Shell Contract ([`crates/rb-desktop`](../../crates/rb-desktop/src/lib.rs)):**
   - [`launch.rs`](../../crates/rb-desktop/src/launch.rs): validates all inputs BEFORE materializing session directories; separates dry-run inspection (`build_cef_launch_plan`) from live preparation (`prepare_verified_cef_launch`), which requires an opaque `BoundEnforcementProxy` constructed from a live `rb_net_proxy::LocalEnforcementProxy` for `Agent`/`Ephemeral` profiles (`ExtensionRuntimeMode::Disabled`, `--disable-extensions`, `--disable-features=AsyncDns`, `--disable-quic`, `--proxy-server`).
   - [`shell.rs`](../../crates/rb-desktop/src/shell.rs): companion shell state managing tabs, bounded bookmarks/history, and localized **TR/EN** MV3 quarantine prompts.
   - [`rb-cli`](../../crates/rb-cli/src/main.rs): added strict flag-validating `verify-crx3`, `install-crx3`, `print-launch-plan`, and `prepare-launch`.

## 2. Live Verification Summary (`stage-d2-results.json`)

| Verification Check | Observed Result |
|---|---|
| Independent OpenSSL CRX3 (`RSA-2048` dev + `ECDSA P-256` publisher) -> RustCrypto `rb-cli verify-crx3` | **PASS** (`2` verified proofs, ID `kfepaiigppifacolilfkpblpdncnpfao`) |
| Wrong `--require-publisher-sha256` negative control | **REJECTED** (`CRX3 missing required publisher proof matching configured publisher key hashes`) |
| 1-byte ZIP payload tamper negative control | **REJECTED** (`RSA PKCS#1 v1.5 SHA-256 failed: signature error`) |
| Unknown CLI flag (`--unknown-flag`) negative control | **REJECTED** (exit code `2`) |
| End-to-end Chromium `chrome.runtime.id` across **2 distinct materialized sessions** (input ZIP had **no `manifest.key`**) | **MATCHED & STABLE** (`kfepaiigppifacolilfkpblpdncnpfao` on both Run 1 and Run 2 despite distinct randomized session dirs) |
| Live CEF `158.0.7` Chrome Style + GPUI `0.3.0` (Runs 1 & 2) | `host_runtime_style=1(CHROME)`, `chrome_toolbar=1`, `ad_server_hits=0`, `ok_server_hits=1`, `adBlocked=true`, `8/8` helpers `--seatbelt-client=` (`no_sandbox_flag_seen=false`), `329.15 / 328.37 MiB` total (host `77.25 / 77.24 MiB`), empty stderr |
| Post-exit golden store SHA-256 check | `_metadata/generated_indexed_rulesets/` isolated to both ephemeral runtime dirs; immutable golden store **100% intact** |
| Agent dry-run plan & live `prepare-launch` unverified-port guard | Dry-run: `runtime_mode=Disabled`, `--disable-extensions`, `--disable-features=AsyncDns`, proxy arg present; `prepare-launch --proxy-port` rejected (exit code `2`) |
| Root workspace license audit (`Cargo.lock`, excludes standalone `poc/` harnesses) | `169` audited crates, **zero** GPL/AGPL-only dependencies |
