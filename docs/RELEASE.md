# macOS release

`scripts/package_macos.py` builds a distributable `RustBrowser.app` and `.dmg`
from the GPUI + CEF desktop app. It reuses the development bundle layout from
`poc/stage-d-chrome-style/run_stage_d_proof.py` (`package_bundle`), then adds a
production `Info.plist`, inside-out code signing, optional notarization,
checksums and build metadata. Stdlib only, Python 3.9+.

## Build

```sh
# CEF must already be unpacked; default is .cache/cef-158.0.7
export CEF_ROOT="$PWD/.cache/cef-158.0.7"

python3 scripts/package_macos.py --dry-run   # print planned commands
python3 scripts/package_macos.py             # build, sign, dmg
python3 scripts/package_macos.py --verify    # check dist/RustBrowser.app
```

Outputs in `dist/` (`dist/` is gitignored):

- `RustBrowser.app`
- `RustBrowser-<version>-macos-<arch>.dmg` (with an `/Applications` symlink)
- `SHA256SUMS`
- `build-info.json` — version, git commit, arch, signed, notarized, CEF version

The version comes from `[workspace.package] version` in `Cargo.toml`;
`CFBundleVersion` is the numeric form of it. `LSMinimumSystemVersion` defaults
to `11.0` and can be overridden with `RB_MIN_MACOS`.

## Sign

Unset `RB_CODESIGN_IDENTITY` (or set it to `-`) for an ad-hoc signature. The
script prints `UNSIGNED/AD-HOC: Gatekeeper will warn`. Ad-hoc builds run
locally but are not distributable — Gatekeeper blocks them on other Macs and
they cannot be notarized.

For a real signature:

```sh
export RB_CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
python3 scripts/package_macos.py
```

This signs with the hardened runtime, a secure timestamp, and
`scripts/macos/entitlements.plist`. Signing runs inside-out: CEF framework
binaries, the framework, each of the five helper apps, then the main app.
Helpers and the main app get the entitlements; the framework does not.

Entitlements are kept minimal:

- `com.apple.security.cs.allow-jit` — V8 compiles JavaScript and maps executable
  memory in the main and Renderer processes.
- `com.apple.security.cs.allow-unsigned-executable-memory` — JIT/wasm code space
  is not backed by a signed mapping.
- `com.apple.security.cs.disable-library-validation` is deliberately **not**
  set; all nested code shares one Developer ID, so CEF's framework validates.
  Re-add it only if a future CEF ships a library signed by another team.

## Notarize

Only when `RB_NOTARY_PROFILE` is set (a `notarytool` keychain profile created
with `xcrun notarytool store-credentials`):

```sh
export RB_NOTARY_PROFILE="rustbrowser-notary"
export RB_CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
python3 scripts/package_macos.py
```

The DMG is submitted with `xcrun notarytool submit --wait`, then stapled with
`xcrun stapler staple`. Notarization requires a real signature; the script
refuses ad-hoc notarization. It never reads secrets from repo files and never
prints credential values (dry-run shows `<RB_NOTARY_PROFILE>`,
`<RB_CODESIGN_IDENTITY>`).

## Verify

```sh
python3 scripts/package_macos.py --verify
```

Runs `codesign --verify --deep --strict`, reports `spctl --assess` (may fail for
ad-hoc builds; informational only), and checks the bundle structure — main
executable, CEF framework, all five helper apps, and required `Info.plist` keys
including the absence of `NSAppTransportSecurity` exemptions.

## What the owner must supply

We do **not** have these; they are required for a distributable, Gatekeeper-
accepted build:

- An Apple Developer ID Application certificate in the login keychain.
- A `notarytool` keychain profile (Apple ID / App Store Connect API key).

Without them, builds are ad-hoc: they run on the build machine but trigger
Gatekeeper warnings and cannot be notarized or shipped to users.
