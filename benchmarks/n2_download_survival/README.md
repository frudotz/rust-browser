# N2.4 — CEF download survival on macOS

Run from the repository root in a logged-in macOS GUI session with the desktop
Rust toolchain, Xcode command-line tools and CEF 158.0.7 SDK available.

```sh
export CEF_ROOT="$PWD/.cache/cef-158.0.7"  # or an existing SDK
python3 benchmarks/n2_download_survival/run.py
```

Allow about seven minutes after compilation. Use `-n 1` for one trial per
variant. Defaults are ten trials each, `--size 5242880` bytes and
`--rate 524288` bytes/s. Keep the transfer long enough for a progress callback.
Each invocation replaces local `results.jsonl` and `summary.txt`. A failed
trial retains the app output and makes the runner exit nonzero.

The runner builds the explicit `download-survival` feature, packages the same
CEF helpers as native smoke and launches a fresh `--native-smoke` profile per
trial. Only that feature plus `RB_SURVIVAL` in smoke mode activates the probe.
It calls StartDownload on a hidden tab against a paced 127.0.0.1 attachment.
Both tabs use the default request context. The probe calls CloseBrowser(true)
and skips the bridge's normal close deferral and cancellation for its target.
The unconditional discard veto remains in place.

| Variant | Browser closed | Trigger |
|---|---|---|
| active | owner | first positive in-progress update |
| start | owner | immediately after continuing OnBeforeDownload |
| sibling | foreground sibling | first positive in-progress update |

The runner checks OnBeforeClose with one other browser still open and server
bytes outstanding. It waits one nominal transfer duration plus two seconds,
then inspects CEF staging and the profile Downloads directory **before**
shutdown. A pass requires the expected SHA-256 in the published file, the
app's `0083;…;RustBrowser;` quarantine xattr, one app notice, no extra entries
and clean shutdown. A complete staged file alone is an orphan. The JSON
records both hashes separately. Server writes measure bytes submitted to the
socket, not bytes received by CEF. The start marker uses zero as a phase
indicator, not a byte measurement.

This covers one loopback GET and these two directories at the observation
deadline. It does not exercise authenticated transfers, resume, other profiles,
context destruction, OS-wide orphan discovery, normal user closes, actual
discard or memory usage.
