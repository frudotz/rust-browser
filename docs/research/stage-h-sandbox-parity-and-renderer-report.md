# Stage H — 3/3 Tier-1 OS Parser Sandbox Parity & Live macOS CEF 158 Active Renderer Proof

**Status:** Implemented on `feat/stage-h-windows-sandbox-and-renderer-proof` (PR #8)  
**Priority Alignment:** Security & Privacy Gate (OS kernel sandboxing across macOS, Linux, and Windows + live active Chromium renderer kernel verification) → Web/MV3 Compatibility (`ADR-0006`, `ADR-0007`, `ADR-0008`).

## 1. Windows AppContainer + Job Object + Handle-List Worker Sandbox

Implemented in [`crates/rb-parser-worker/src/win_sandbox.rs`](../../crates/rb-parser-worker/src/win_sandbox.rs) and wired into [`sandbox.rs`](../../crates/rb-parser-worker/src/sandbox.rs), [`main.rs`](../../crates/rb-parser-worker/src/main.rs), and [`b1_security_suite.rs`](../../crates/rb-agent-daemon/tests/b1_security_suite.rs) using pure Win32 FFI (`kernel32.dll`, `advapi32.dll`, `userenv.dll` — zero new external crates):

- **Zero-Capability AppContainer (`SECURITY_CAPABILITIES`, `CapabilityCount = 0`):** Kernel blocks outbound/inbound TCP/UDP sockets (`WSAEACCES` → `PermissionDenied`), host filesystem reads, and host filesystem writes (`ERROR_ACCESS_DENIED` → `PermissionDenied`).
- **Ephemeral Read-Only Worker Image Staging:** Copies the canonical worker binary into a random per-run directory and grants `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` (`0x0012_00A9`) solely to the AppContainer SID on the staged file handle (never mutating the original binary's ACL and granting zero write permissions).
- **Strict Handle Hygiene (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`):** Only `[child_stdin, child_stdout, child_stderr]` are inherited; explicitly inheritable parent handles are blocked (`GetHandleInformation` → `ERROR_INVALID_HANDLE`).
- **Job Object Containment (Assigned while `CREATE_SUSPENDED` prior to `ResumeThread`):** `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` (forbids subprocess spawning), `JOB_OBJECT_LIMIT_PROCESS_MEMORY = 512 MiB`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, and `JOB_OBJECT_UILIMIT_ALL`.
- **Unified Wall-Clock Deadline & Output Cap:** Non-blocking `PeekNamedPipe` + `ReadFile` + `WaitForSingleObject` loop terminates the entire job tree via `TerminateJobObject` on timeout or output overflow.

All three Tier-1 desktop OSes now run the live negative escape + inherited handle/FD + positive HTML5 parse proof on every GitHub Actions CI run:

| OS | Parser Sandbox Mechanism | Live CI Verification |
|---|---|---|
| macOS (`macos-latest`) | Parameterized Seatbelt (`sandbox-exec -D WORKER_BIN=...`) + `proc_pidinfo(PROC_PIDLISTFDS)` `FD_CLOEXEC` | Live TCP, `/etc/passwd`, `/tmp`, `/bin/echo`, inherited FD, positive parse |
| Linux (`ubuntu-latest`) | `close_range`/raw `getdents64` `FD_CLOEXEC` + `RLIMIT_*` + `PR_SET_NO_NEW_PRIVS` + optional runtime-reported Landlock LSM + W^X `seccomp-bpf` | Live TCP, `/etc/passwd`, `/tmp`, `/bin/echo`, inherited FD, positive parse |
| Windows (`windows-latest`) | Zero-capability AppContainer + hardened Job Object (`ACTIVE_PROCESS=1`, 512 MiB, `UILIMIT_ALL`) + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` | Live TCP, temp secret read, temp write, `cmd.exe` spawn, inherited handle, positive parse |

## 2. Live macOS ARM64 CEF 158.0.7 Active Renderer Seatbelt Proof

Executed live on macOS ARM64 via [`poc/stage-d-chrome-style/run_stage_h_renderer_sandbox_proof.py`](../../poc/stage-d-chrome-style/run_stage_h_renderer_sandbox_proof.py), with machine-verifiable results saved in [`docs/research/stage-h-renderer-sandbox-results.json`](./stage-h-renderer-sandbox-results.json):

- **Runtime:** Stock CEF `158.0.7` (`chrome=158.0.8127.108`) Chrome Style (`host_runtime_style=1(CHROME)`) + GPUI `0.3.0`.
- **Active JS Execution Verified:** Renderer executed page JavaScript (`computed == 1240`, `STAGE_D_LOAD_END status=200`).
- **Kernel `sandbox_check(pid, op, SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT)` Results:**
  - `process_count = 8` (`1` host, `4` active `--type=renderer`, `1` `--type=gpu-process`, `2` `--type=utility`).
  - `no_sandbox_flag_seen = false`, `disable_gpu_sandbox_flag_seen = false`.
  - **4/4 active `--type=renderer` processes:** `sandbox_active = true`, `network_outbound_denied = true`, `file_write_data_denied = true`, `process_fork_denied = true`.
  - **7/7 child helpers (`renderer` + `gpu` + `utility`):** `--seatbelt-client=` present and kernel `sandbox_active = true`.

## 3. Remaining Open Scope for GA Security Gate

- `seatbelt_sandbox_100pct` in `rb-cli cri-report` remains honestly `false` (`BlockedSecurityGate`) until live CEF 158 active renderer sandbox proofs are also executed on Linux and Windows desktop builds, alongside the Linux Secret Service (`org.freedesktop.secrets`) key provider and interactive GPUI+CEF window host.
