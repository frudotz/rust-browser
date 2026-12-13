# Stage J Report: Windows Protected Named Pipe Daemon IPC & 3/3 Tier-1 IPC Parity

## Executive Summary

Stage J closes **3/3 Tier-1 Authenticated Agent Daemon IPC parity** across Linux, macOS, and Windows with **zero new external crates** (`Cargo.lock` remains at 179 audited crates, zero GPL/AGPL-only dependencies).

| Tier-1 Platform | Daemon IPC Transport | Anti-Squatting & Local-Only | Peer Identity & Access Control |
|---|---|---|---|
| **Linux** | `0600` Unix Domain Socket in `0700` dir (`rb-core::ipc`) | Exclusive `flock` + `O_NOFOLLOW` + refuses non-socket/symlink unlink | Kernel `SO_PEERCRED` (`uid == geteuid()`) + constant-time 256-bit bearer token + capability RBAC |
| **macOS** | `0600` Unix Domain Socket in `0700` dir (`rb-core::ipc`) | Exclusive `flock` + `O_NOFOLLOW` + refuses non-socket/symlink unlink | Kernel `getpeereid` (`euid == geteuid()`) + constant-time 256-bit bearer token + capability RBAC |
| **Windows** | Protected Named Pipe (`rb-core::win_ipc`) | `FILE_FLAG_FIRST_PIPE_INSTANCE` (rejects squatting with `AlreadyRunning`) + strict `\\.\pipe\rust-browser-<suffix>` allowlist + `PIPE_REJECT_REMOTE_CLIENTS` | Atomic `SE_DACL_PROTECTED` `TokenUser`-only DACL + client `SECURITY_IDENTIFICATION` + server `ImpersonateNamedPipeClient`/`OpenThreadToken`/`EqualSid` (fail-abort `RevertToSelf`) + client `GetSecurityInfo` owner/DACL check + constant-time 256-bit bearer token + capability RBAC |

## Security Architecture (`rb-core::win_ipc` & `rb-agent-daemon`)

1. **Strict Namespace & Network Isolation**:
   - `validate_windows_pipe_name` restricts names to `\\.\pipe\rust-browser-<suffix>` (`1..=64` ASCII `[A-Za-z0-9._-]`, no leading/trailing `.`, no `..`, no remote UNC hostnames).
   - Every server pipe instance enforces `PIPE_REJECT_REMOTE_CLIENTS`, blocking SMB/network clients in the Windows kernel.
2. **Atomic DACL & Anti-Squatting**:
   - Initial bind uses `FILE_FLAG_FIRST_PIPE_INSTANCE`; duplicate daemon or pipe-squatter creation fails closed with `IpcError::AlreadyRunning`.
   - Every pipe instance, runtime directory (`ensure_private_runtime_dir`), and `daemon.token` file (`write_private_token_file`) is created atomically with a `SE_DACL_PROTECTED` `SECURITY_DESCRIPTOR` granting `GENERIC_ALL` solely to `TokenUser` (zero inherited ACEs, rejecting reparse points/junctions/symlinks).
3. **Mutual Kernel Peer Identity Verification**:
   - Client connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (preventing server impersonation) and validates the server pipe's owner SID (`TokenOwner`/`TokenUser`), `SE_DACL_PROTECTED`, non-null DACL, and exact `TokenUser`-only explicit ACEs (`GetExplicitEntriesFromAclW`) before sending any bearer token bytes.
   - Server verifies the connected client's exact kernel `TokenUser` SID and rejects AppContainer tokens (`TokenIsAppContainer == 0`) via `ImpersonateNamedPipeClient` + `OpenThreadToken` + `EqualSid` with fail-abort `RevertToSelf` right after reading the first frame and before dispatching `handle_envelope` (zero PID-reuse race).
4. **Memory-Safe Overlapped Bounded I/O & Concurrency Cap**:
   - `WindowsNamedPipeStream` enforces per-frame absolute I/O deadlines (`SOCKET_IO_TIMEOUT = 5s`) using `OVERLAPPED` + `CancelIoEx` + mandatory `GetOverlappedResult(..., TRUE)` wait prior to returning so cancelled IRPs never access freed buffers (and never calls blocking `FlushFileBuffers` inside `Drop`).
   - Atomic CAS `try_acquire_conn_slot` enforces `MAX_CONCURRENT_CONNECTIONS = 16` across both Unix and Windows daemons without leaking `JoinHandle`s (`PIPE_MAX_INSTANCES = 17` reserves 1 armed listening instance).

## Verification Coverage

- **Cross-platform (`ubuntu-latest`, `macos-latest`, `windows-latest`)**:
  - `rb_core::ipc::tests::validates_windows_named_pipe_namespace_and_rejects_remote_or_traversal`
- **Live Windows Named Pipe B1 Security Suite (`windows-latest`)**:
  - `b1_authenticated_windows_named_pipe_ipc_missing_worker_fail_closed_ephemeral_cleanup_and_backpressure`: verifies `FILE_FLAG_FIRST_PIPE_INSTANCE` anti-squatting, protected token file creation, invalid-token rejection, missing-worker fail-closed (`parse.semantic`), `Human` profile rejection, ephemeral session creation & directory cleanup, read-only `governor.evaluate` vs authenticated `governor.apply_backpressure`, and `AuditLog` recording.
