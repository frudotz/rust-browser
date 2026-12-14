# Stage L1 desktop shell

Issue #12 delivers a development shell. Production readiness remains gated on independent security review, cross-platform CEF sandbox completion and review of the native packaging and shutdown findings below. **K2 = OFF, E3 = OFF, Alloy shim = OFF.**

## Run it

The workspace binary defaults to a deterministic engine with no renderer or network fetches. Both command drivers exercise the real profile, session, registry and download code. Use a dedicated directory since the profile manager restricts its permissions.

```sh
cargo run --locked -p rb-desktop-app -- --headless-smoke --profile-root "$(mktemp -d)"
cargo run --locked -p rb-desktop-app -- --interactive-repl --profile-root "$HOME/.rb-desktop"
cargo run --locked -p rb-desktop-app -- --interactive-repl --ephemeral --safe-mode
```

In the REPL, try `go https://example.org`, `new`, `select 1`, `back`, `forward`, `reload`, `stop`, `pin`, `tabs` and `close`. Use `human`, `ephemeral`, `safe`, `resume` or `quit` for clean session transitions. The REPL displays private tab contents on the local terminal. The smoke test prints a redacted JSON result and runs its synthetic approval in a throwaway subdirectory, including when invoked with an existing root.

### macOS ARM64 with GPUI 0.3 and the CEF 158.0.7 SDK

Use the pinned Rust toolchain, Xcode command-line tools, Python 3 and an extracted macOS CEF SDK with headers, wrapper sources and the Release framework. Set `CEF_ROOT` to its absolute directory if it is outside the default SDK location below. The runner bundles the framework and compiles the Seatbelt helpers before starting the executable. A bare Cargo executable lacks that bundle layout.

```sh
export CEF_ROOT="$PWD/.cache/cef-158.0.7"
cargo build --locked -p rb-desktop-app --features gpui-window
python3 crates/rb-desktop-app/run_macos.py --native-smoke
python3 crates/rb-desktop-app/run_macos.py --native-smoke --ephemeral
python3 crates/rb-desktop-app/run_macos.py --profile-root "$HOME/.rb-desktop"
```

The GPUI companion and active CEF Views content window are separate. Use Command-L to enter a full address, Command-V to paste, Return to navigate, Escape to cancel, and Command-T or Command-W to open or close tabs with the companion focused. Command-L or Command-A selects the address. Arrow keys, Home, End, Backspace and Delete operate on Unicode scalar boundaries. Control characters and edits exceeding the byte limit are rejected as a whole. Edit again or press Escape to clear the warning. IME composition, pointer selection and grapheme-cluster movement remain unsupported. Switching profile or choosing **Resume Normal Session** completes shutdown and restarts the process. CEF only initializes once in each process.

## Ownership and security boundaries

- The controller uses the existing `CompanionShellState` and `DesktopBrowserRuntime`. Human boot calls `prepare_verified_cef_launch_with_provider`, which runs authenticated `SessionStore::begin_session` and owns the exclusive lease. This developer build selects `ProfileKeyFileProvider` explicitly. It does not provide OS-protected master-key storage. Tab checkpoints use the original lease and sanitizers. The controller marks a clean exit only after engine shutdown and successful runtime cleanup.
- Three consecutive dirty exits force Safe Mode. The launch plan suppresses extension materialization and adds `--disable-extensions`. Restored tabs retain pins and have no CEF browser until explicit selection. Closing a neighbor cannot wake them. A clean restart resets the crash counter.
- Ephemeral sessions create a fresh profile and download-staging directory under the verified, private `<profile-root>/ephemeral-sessions/` parent, plus a shell and live authenticated enforcement proxy through `prepare_verified_cef_launch_with_recovery`. A per-session exclusive lease protects the profile and staging tree; startup reclaims abandoned unlocked session directories using no-follow descriptor-relative deletion. Clean shutdown removes the temporary tree. The proxy credentials go to the matching loopback proxy challenge only. Ephemeral boot opens no Human store or registry. Both profiles use separate CEF root directories with an in-memory web cache. Persistent Chromium cookies are outside this milestone.
- The omnibox accepts absolute HTTP(S) URLs and exact `about:blank`. It rejects credentials, controls, unsupported schemes, ambiguous whitespace and oversized input before dispatch. It never sends rejected input to search. The CEF main-frame request callback also applies the address policy. Unmanaged popups are denied.
- Each native tab owns a Chrome Style BrowserView and window. CEF owns history, reports main-frame addresses, titles, loading and back/forward availability, and confirms closes. The mock implements the same event interface with per-tab stacks. The Stage D bridge shares its Cocoa event hook, loader build and bundle packaging with L1. The runner uses `no_sandbox = 0`. Native Linux and Windows views remain outside L1.
- Choose **Review unpacked MV3 folder** or use `stage ID DIR` followed by `extensions`. The picker uses the folder name as the local registry ID. Use lowercase letters, digits, hyphen and underscore, up to 64 bytes. All installs (`install-crx3` included) and all updates enter quarantine; activation requires a persisted human decision bound to the exact staged SHA-256 digest. Legacy active records without that matching digest are migrated to pending review. The panel displays requested API, host, content-script scope fields (including frame/origin flags, globs, world and run timing) and external scopes plus escalations. Unknown content-script fields fail closed. Only `approve ID DIGEST` or the explicit version approval control promotes the reviewed candidate, after fresh HMAC and content verification. Safe Mode rejects approvals. `reject ID` and `revoke ID` persist blocked state. Native revocation restarts the engine. Registry changes affect materialized copies on the next launch.
- CEF stages downloads by numeric ID under the session-owned private staging directory. Transfers are cancelled and partial files removed when their tab closes or the session shuts down. The bridge enforces a 64 MiB per-download limit and 256 MiB aggregate staging quota; the controller streams completed files through the storage quarantine saver with a 64 MiB publication limit. The list reports the actual platform marking. Open verifies the digest and displays only escaped UTF-8 up to 64 KiB. Reveal selects the file in Finder or reports its path in the REPL. Clear forgets list entries and leaves saved files intact. The list is session-local.

## Verification and limitations

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --bins
cargo test --workspace
cargo clippy -p rb-desktop-app --all-targets --features gpui-window -- -D warnings
python3 benchmarks/check.py
```

Build the binaries first for the agent daemon's parser-worker integration test. The full local workspace suite ran without the CI browser-test skip. App coverage includes a binary smoke test, scripted REPL transitions, three simulated crashes, lease contention, tab history, unsafe address rejection, profile separation, stale and tampered extension candidates, escalation, revocation and download integrity.

The benchmark script requires local vault links absent from an isolated checkout. It passed in the primary checkout with the same tracked benchmark inputs. No vault changes were made. The workflow's integrity, documentation-link and secret checks passed in the isolated checkout. The unchanged master brief SHA-256 is `3e6d22fa8b4a5c678f41de796bacd066ad9960e746beda17d25960970f375b57`.

The CI license check parses SPDX expressions with parenthesis and AND/OR/WITH semantics, audits every package in the locked all-features Cargo metadata graph, and rejects expressions without a permitted non-GPL/AGPL choice. Its self-tests reject `UNKNOWN` and `GPL-3.0-only OR AGPL-3.0-only`. The lockfile audit found zero violations across 642 packages. The two r-efi versions offer MIT or Apache-2.0 and self_cell offers Apache-2.0. Both GPUI dependencies are optional and macOS-only. Run `python3 .github/scripts/check_licenses.py` to reproduce the audit.

```sh
python3 .github/scripts/check_licenses.py
```

The bundled Human smoke test exercised a loopback HTTP title and address change, second tab creation and closure, an attachment, verified text preview and clean shutdown. The Ephemeral smoke test exits through its own post-tab-close clean-shutdown branch without waiting for the Human-only loopback fixture; the runner now fails unless the process prints `RB_CLEAN_SHUTDOWN`. Neither proves public-site compatibility or sandbox enforcement.

An unattended development run with Chromium's system Keychain backend stalled in a Security.framework lookup and hit the shutdown watchdog. Automated native smoke uses a disposable profile and Chromium's mock Keychain. Interactive launches retain the system backend. The unsigned development bundle also emitted a macOS sandbox-extension permission warning. Investigate signing, Keychain interaction and renderer isolation before distribution. Live extension execution, native profile restart and public-network proxy behavior still need independent end-to-end verification.


## Stage M companion confirmation

In a normal Human session, choose **Review approval…** for a quarantined
extension. Compare the requested permissions, additions and SHA-256 before
choosing **Confirm approval**. The second control appears on a separate row.
Cancel, a keystroke or another action clears the pending choice. Changing the
extension or its digest requires a fresh review. Approval applies on the next
launch. Safe Mode and ephemeral sessions offer no approval control. This
transient UI step does not change registry verification or the REPL protocol.
