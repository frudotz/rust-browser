# Changelog

## v0.1.0-preview.1 - unreleased

First public preview of the desktop shell (`desktop/`, GPL-3.0, based on Orbit),
temporarily branded "Rust Browser".

- Windows x64 portable zip and macOS arm64 app (zip and dmg), built by
  `.github/workflows/desktop-release.yml` and attached with `SHA256SUMS` to a
  draft prerelease.
- Unsigned: Windows SmartScreen and macOS Gatekeeper will warn (see the release notes).
- Docs: added [docs/user-guide.md](docs/user-guide.md) (layouts, themes, settings,
  tab sleeping and memory saver, downloads, print panel, shortcuts, data locations).
- Known limitations: no Linux build, pointer lock emulated and unverified in
  games, no auto-update, 50% RAM goal unverified, temporary name, stock CEF
  (no H.264/AAC) on macOS.
