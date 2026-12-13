# Stage L3 — Cross-platform CEF renderer sandbox proof

**The release gate remains closed.** The historical macOS ARM64 capture lacks process start times. No platform has a reviewed pair meeting the current identity requirements. Both `seatbelt_sandbox_100pct` and `renderer_sandbox_100pct` are false. The [CRI command](../../crates/rb-cli/src/main.rs) reports `BlockedSecurityGate`.

## Observed evidence

| Platform | Positive observation | Rejected control | Release evidence |
| --- | --- | --- | --- |
| macOS ARM64 | All four CEF renderers had Seatbelt active and all three unfiltered operations denied | All four renderers launched with `--no-sandbox` had inactive Seatbelt | [Historical pair](stage-l3-macos-renderer-sandbox.json) without identity tokens |
| Linux | A child with a socket-denying seccomp filter, NoNewPrivs, no effective capabilities and nonzero IDs | Same image without the probe restrictions | KernelHarnessOnly |
| Windows | A suspended child with an ephemeral zero-capability AppContainer token and Low or Untrusted integrity | The current process at Medium integrity or above | KernelHarnessOnly |

The [Linux](https://github.com/frudotz/rust-browser/actions/runs/49147853375/job/151187622565), [Windows](https://github.com/frudotz/rust-browser/actions/runs/49147853375/job/151187622527) and [macOS](https://github.com/frudotz/rust-browser/actions/runs/49147848778/job/151187607625) workspace jobs passed at kernel checkpoint `9c453bf`. These jobs exercised the [native integration tests](../../crates/rb-desktop/tests/renderer_sandbox.rs) and [CLI controls](../../crates/rb-cli/tests/renderer_sandbox_cli.rs). They did not provision Linux or Windows CEF. The [CI matrix](../../.github/workflows/ci.yml) also runs the Python harness in kernel mode and prints its JSON for subsequent runs.

The [Stage H record](../research/stage-h-renderer-sandbox-results.json) contains a positive sample with four renderers and seven helpers. It omits PIDs and has no negative run. The historical capture supplements it with two launches of the cached Stage D Chrome Style host on macOS ARM64. Browser 73964 had renderers 73971–73974. Browser 73992 had renderers 73999–74002, each rejected with `Seatbelt profile inactive`. Both launches executed the loopback JavaScript fixture. The fixture demonstrates browser activity without identifying which renderer executed it.

## Evidence boundary

[The Rust verifier](../../crates/rb-desktop/src/renderer_sandbox.rs) separates inspection errors from observed policy failures. The CLI exits 0 for a passing observation or a complete self-test, 1 for an observed policy rejection, and 2 for an invalid request, unreadable process or failed self-test. Both PID inspection and self-test have scope `KernelHarnessOnly`. No PID probe alone establishes that an image is CEF.

[The Python harness](../../poc/stage-l3-renderer-sandbox/verify_renderer_sandbox.py) launches a trusted local CEF host twice, with separate temporary profiles and a fresh loopback URL per launch. A JavaScript callback must return the expected computation. The harness checks browser and renderer start times during discovery, around module inspection and after kernel sampling. It passes the renderer start time to the native verifier and rejects changes or exits. It enumerates descendants with `ps` or Windows CIM, checks the expected executable, checks a shared mapped CEF library with procfs, PowerShell or `lsof`, and queries its `cef_version_info` against [the repository pins](../../pins.json). It samples every observed renderer and checks that the renderer set and arguments stay stable. A missing renderer, query failure, unexpected switch, sandboxed negative control or a single positive failure invalidates the pair. Reports omit paths, raw command lines, environment variables and child logs.

[The matrix](../../crates/rb-desktop/src/renderer_sandbox/evidence.rs) validates the OS, scope, pinned versions, nonempty runs, distinct browser and renderer PIDs, active fixture, opposite switch states and per-renderer observations. Each slot must match its OS and have both controls. The release report reads reviewed in-tree evidence only. Passing a self-test or providing arbitrary JSON to a local process cannot change CRI. Only `reviewed()` constructs the matrix. Public JSON validators return `ValidatedSandboxCapture` for tooling. The older macOS pair fails the identity check, and Linux and Windows have no reviewed CEF captures. The JSON records observations without a cryptographic signature. Only run the harness with trusted builds on trusted hosts.

## Platform checks

- **Linux** — [The probe](../../crates/rb-desktop/src/renderer_sandbox/linux.rs) pins proc directories and compares start times from field 22 of proc stat. It checks the process leader, ancestry and image, reads every task with `openat`, and requires matching nonempty task snapshots around namespace inspection. It parses [proc status fields](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) strictly. Each thread must have strict or filter mode (1 or 2), NoNewPrivs must be 1, CapEff must be zero and all four UID and GID entries must be nonzero. The kernel probe reports differences in PID, network, mount and user namespaces. Every renderer PID check requires separate PID and network namespaces from the browser or parent, accounting for a zygote. The live negative control must lack seccomp or NoNewPrivs. The separate kernel self-test requires a successful socket call in both workers before installing the positive filter and observing `EPERM` on the same call. It records `socket_denied` for each worker. Filter presence alone cannot identify the BPF program. Restricted procfs access fails closed.
- **Windows** — [The probe](../../crates/rb-desktop/src/renderer_sandbox/windows.rs) uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)`, `OpenProcessToken(TOKEN_QUERY)`, [GetTokenInformation](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class) and `IsTokenRestricted`. It checks creation time with `GetProcessTimes` and requires `WaitForSingleObject(handle, 0)` to return `WAIT_TIMEOUT`. Every PID check requires an integrity RID at or below Low (0x1000) and either AppContainer or a restricted token. The two conditions are reported separately. Neither flag can override Medium or higher integrity. [GetProcessMitigationPolicy](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy) reports DEP, ASLR flags, dynamic-code prohibition and Win32k system-call disablement. Missing query rights or unsupported mitigation queries produce null. Required token queries must succeed. The [existing launcher](../../crates/rb-parser-worker/src/win_sandbox.rs) creates a real AppContainer child and assigns its job before inspection. The probe drops the job without resuming the child.
- **macOS** — [The probe](../../crates/rb-desktop/src/renderer_sandbox/macos.rs) checks the start timestamp with `proc_pidinfo(PROC_PIDTBSDINFO)`, checks the image with `proc_pidpath` and uses `sandbox_check(pid, NULL, 0)` plus the [Stage H](../research/stage-h-sandbox-parity-and-renderer-report.md) unfiltered checks for `network-outbound`, `file-write-data` and `process-fork`. These checks describe policy defaults, with no claim about specific files or destinations. The kernel self-test compares a Seatbelt-constrained sleep process with the unsandboxed host. CEF runs additionally check the renderer helper and Seatbelt client flag.

## Reproduction and remaining work

Run these commands at the repository root. Use Python 3.9 or newer and the pinned Rust toolchain.

```sh
cargo build --workspace --bins
cargo test -p rb-desktop --test renderer_sandbox
cargo test -p rb-cli --test renderer_sandbox_cli
cargo run -p rb-cli -- verify-renderer-sandbox --self-test --json
python3 poc/stage-l3-renderer-sandbox/verify_renderer_sandbox.py --platform auto --mode kernel-self-test --output kernel.json
python3 poc/stage-l3-renderer-sandbox/verify_renderer_sandbox.py --mode cef --cef-binary "$CEF_BINARY" --output renderer.json
cargo run -p rb-cli -- cri-report
```

For a running process, use `verify-renderer-sandbox --pid PID --json`. Add `--identity-only` to read the start time without a sandbox verdict. Pass that value as `--start-time VALUE` on the subsequent inspection. Add `--executable IMAGE` to require an image match and, on Linux, `--parent-pid BROWSER_PID` to compare with a browser ancestor.

The CEF mode expects an executable host that loads the pinned distribution, opens the loopback URL and forwards Chromium switches. The default is the cached Stage D app. Linux and Windows expect a host such as cefclient using the same executable for renderers. An SDK archive by itself is insufficient. Provision a graphical session, inspectable process metadata and the sandbox-enabled host on each missing OS. Use an unprivileged Linux account with Chromium namespace support and a Windows build with CEF sandbox support. Run both controls, review the resulting JSON against the build and runner, then add each capture to `reviewed()` through its OS-specific validator. Until then, the gate stays closed.
