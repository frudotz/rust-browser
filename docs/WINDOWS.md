# Windows x64 preview

**Status: preview. Built and smoke-tested on GitHub Actions `windows-latest`; not yet tried by a human on real hardware.**

## Get it
Actions → "Windows x64 preview" → latest successful run → artifact `<product>-windows-x64` (zip). Unzip anywhere and run `<product>.exe`.
The build is **unsigned**: Windows SmartScreen will warn ("More info" → "Run anyway").

## What it is
- Launching `<product>.exe` opens the CEF 158 **Chrome-style** browser window (Chrome tabs, address bar, bookmarks, settings, extensions UI) with the CEF sandbox bootstrap enabled and a persistent profile under `%LOCALAPPDATA%\<product>\Profile`. `--ephemeral` uses a throwaway profile.
- `--native-smoke` renders the GPUI DirectX window; `--cef-smoke` runs the strict sandboxed Chrome-style probe (both run in CI).

## Not done yet (UNVERIFIED / missing)
- The GPUI chrome (omnibox dropdown, settings panel, tab strip, ad-block, per-host zoom, engine router) is macOS-only today; Windows currently uses CEF's own browser UI.
- No installer, no code signing, no auto-update on Windows.
- Content blocking filter list, downloads shelf and other Rust-side features are not wired on Windows.
- Product name is a placeholder (`crates/rb-desktop-app/PRODUCT_NAME` or repo variable `PRODUCT_NAME`).
