# Stage H — 3/3 Tier-1 OS Parser Sandbox Parity & Live macOS CEF 158 Observed Renderer Proof

**Status:** Implemented on `feat/stage-h-windows-sandbox-and-renderer-proof` (PR #8)  
**Priority Alignment:** Security & Privacy Gate (OS kernel sandboxing across macOS, Linux, and Windows + live macOS ARM64 CEF renderer Seatbelt verification) → Web/MV3 Compatibility (`ADR-0006`, `ADR-0007`, `ADR-0008`).

## 1. Windows Ephemeral AppContainer + Job Object + Handle-List Worker Sandbox

Implemented in [`crates/rb-parser-worker/src/win_sandbox.rs`](../../crates/rb-parser-worker/src/win_sandbox.rs) and wired into [`sandbox.rs`](../../crates/rb-parser-worker/src/sandbox.rs), [`main.rs`](../../crates/rb-parser-worker/src/main.rs), [`rb-agent-daemon`](../../crates/rb-agent-daemon/src/main.rs), [`rb-cli`](../../crates/rb-cli/src/main.rs), and [`b1_security_suite.rs`](../../crates/rb-agent-daemon/tests/b1_security_suite.rs) using pure Win32 FFI (`kernel32.dll`, `advapi32.dll`, `userenv.dll` — zero new external crates):

- **Ephemeral Zero-Capability AppContainer (`CapabilityCount = 0`):** Creates a unique per-invocation AppContainer profile (`CreateAppContainerProfile`) and deletes its profile folder and registry state on drop (`DeleteAppContainerProfile`) so zero persistent cross-invocation state remains. Zero capabilities deny outbound/inbound TCP/UDP sockets (`WSAEACCES` → `PermissionDenied`) and host filesystem reads/writes outside the ephemeral AppContainer package boundary (`ERROR_ACCESS_DENIED` → `PermissionDenied`).
- **Protected Staging & Pinned Image Identity:** Creates a per-run staging directory with a non-inheriting protected DACL (`PROTECTED_DACL_SECURITY_INFORMATION`, current user only — zero inherited `%TEMP%` ACEs), writes the worker executable with `FILE_SHARE_READ`-only sharing and a protected DACL granting `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` (`0x0012_00A9`) solely to the ephemeral AppContainer SID (and `GENERIC_ALL` solely to the current user), and holds a read-only pinning handle (`FILE_SHARE_READ`, no write/delete) across `CreateProcessW`.
- **Minimal Deterministic System Environment:** Populates `lpEnvironment` with only OS-queried system paths (`GetSystemWindowsDirectoryW` / `GetSystemDirectoryW`: `PATH`, `SystemDrive`, `SystemRoot`, `WINDIR`), excluding all parent user and secret environment variables.
- **Strict Handle Hygiene (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) & Aligned Attribute List:** Uses pointer-aligned (`Vec<usize>`) `PROC_THREAD_ATTRIBUTE_LIST` destroyed before backing attribute values, and guards the entire inheritable child-pipe lifetime (`CreatePipe` → `CreateProcessW` → child-handle close) under `rb_core::acquire_spawn_fd_lock()`.
- **Nested-Safe Job Object Containment (Assigned while `CREATE_SUSPENDED`):** Always enforces `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY = 512 MiB`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` (compatible with both standalone and nested hosts such as `cargo test`); additionally enforces `JOB_OBJECT_UILIMIT_ALL` whenever not nested inside a parent job (AppContainer itself enforces UIPI/desktop isolation in all cases).
- **Unified Wall-Clock Deadline & Cancellable I/O:** Enforces a single deadline across worker exit and pipe I/O, aborting blocked operations immediately via `TerminateJobObject` + `CancelSynchronousIo` and cleanly joining both I/O threads.
- **Centralized Production Worker Discovery:** `find_sibling_worker_binary()` resolves `rb-parser-worker.exe` on Windows and `rb-parser-worker` on Unix across both `rb-cli` and `rb-agent-daemon --mcp-stdio`, verified through the live `McpServer` `rb_parse_semantic` entry point.

| OS | Parser Sandbox Mechanism | Live CI Verification |
|---|---|---|
| macOS (`macos-latest`) | Parameterized Seatbelt (`sandbox-exec -D WORKER_BIN=...`) + `proc_pidinfo(PROC_PIDLISTFDS)` `FD_CLOEXEC` | Live TCP, `/etc/passwd`, `/tmp`, `/bin/echo`, inherited FD, positive parse, MCP `rb_parse_semantic` |
| Linux (`ubuntu-latest`) | `close_range`/raw `getdents64` `FD_CLOEXEC` + `RLIMIT_*` + `PR_SET_NO_NEW_PRIVS` + optional runtime-reported Landlock LSM + W^X `seccomp-bpf` | Live TCP, `/etc/passwd`, `/tmp`, `/bin/echo`, inherited FD, positive parse, MCP `rb_parse_semantic` |
| Windows (`windows-latest`) | Ephemeral zero-capability AppContainer + nested-safe Job Object + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` | Live TCP, temp secret read, temp write, `cmd.exe` spawn, inherited handle, positive parse, MCP `rb_parse_semantic` |

## 2. Live macOS ARM64 CEF 158.0.7 Observed Renderer Seatbelt Proof

Executed live on macOS ARM64 via [`poc/stage-d-chrome-style/run_stage_h_renderer_sandbox_proof.py`](../../poc/stage-d-chrome-style/run_stage_h_renderer_sandbox_proof.py), with machine-verifiable results saved in [`docs/research/stage-h-renderer-sandbox-results.json`](./stage-h-renderer-sandbox-results.json):

- **Verified Runtime & Navigation:** `platform.machine() == "arm64"`, stock CEF `cef=158.0.7 chrome=158.0.8127.108`, `host_runtime_style=1(CHROME)`, exact `STAGE_D_LOAD_END status=200` on the fixture URL, and observed browser JS execution (`computed == 1240`; note: console marker confirms active JS execution during sampling without attributing to a specific renderer PID).
- **Complete Process-Tree Enumeration (`ps -axo pid=,ppid=,command=`):** Enumerated all 8 processes (`1` host, `4` observed `--type=renderer`, `1` `--type=gpu-process`, `2` `--type=utility`) without dropping PIDs on rusage errors; `no_sandbox_flag_seen = false`, `disable_gpu_sandbox_flag_seen = false`.
- **Kernel `sandbox_check` Observations & Scope:**
  - `sandbox_check(pid, NULL, 0) == 1` confirmed Seatbelt is active on **4/4 observed `--type=renderer`** and **7/7 child helpers** (`--seatbelt-client=` present on all 7).
  - Unfiltered `SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT` queries returned `1` (denied) for `network-outbound`, `file-write-data`, and `process-fork` on all 4 observed renderer PIDs. *(Explicit scope note: unfiltered `SANDBOX_FILTER_NONE` checks policy defaults rather than exhaustive per-destination/per-path rules — for example, `network.mojom.NetworkService` also returns `1` unfiltered while permitting fine-grained network operations.)*

## 3. Remaining Open Scope for GA Security Gate

- `seatbelt_sandbox_100pct` in `rb-cli cri-report` remains honestly `false` (`BlockedSecurityGate`) until live CEF 158 active renderer sandbox proofs are also executed on Linux and Windows desktop builds, alongside the Linux Secret Service (`org.freedesktop.secrets`) key provider and interactive GPUI+CEF window host.
