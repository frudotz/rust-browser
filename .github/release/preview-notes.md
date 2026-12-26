## Unsigned preview

This is an **unsigned preview build**. It is not code-signed with a paid certificate
(Windows) and not notarized by Apple (macOS), so your OS will warn you the first time.
That is expected. Only run builds you downloaded from this repository's Releases page,
and verify them against `SHA256SUMS`.

### Windows (x64)

1. Download `Rust Browser-windows-x64.zip` and unzip it to a normal folder (not a temp dir).
2. Run the exe inside. If **Windows SmartScreen** says "Windows protected your PC",
   click **More info**, then **Run anyway**. If the zip was marked as downloaded, you can
   instead right-click the zip, **Properties**, tick **Unblock**, before unzipping.

### macOS (Apple Silicon)

1. Download the `.dmg` (or the `.zip`) and drag **Rust Browser.app** to Applications.
2. The app is only ad-hoc signed, so **Gatekeeper** will block the first launch.
   Right-click the app, choose **Open**, then **Open** again. If macOS still refuses:
   System Settings, Privacy & Security, scroll down, **Open Anyway**.
   Or in a terminal: `xattr -dr com.apple.quarantine "/Applications/Rust Browser.app"`.

### Known limitations

No Linux build yet; pointer lock is emulated and unverified in games; no auto-update yet;
the memory goal (about 50% of Chrome's RAM) is unverified; the name is temporary.
Full list: [desktop/README.md](https://github.com/@REPO@/blob/@TAG@/desktop/README.md#rust-browser-preview).

### Reporting bugs

Open an issue and attach the logs (Windows: `%LOCALAPPDATA%\Rust Browser\logs`,
macOS: `~/Library/Logs/Rust Browser`).
