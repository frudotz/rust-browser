# Stage J Report: Windows Protected Named Pipe Daemon IPC & 3/3 Tier-1 IPC Parity

## Executive Summary

Stage J delivers **3/3 Tier-1 Authenticated Agent Daemon IPC parity** across Linux, macOS, and Windows with **zero new external crates** (`Cargo.lock` remains at 179 audited crates, zero GPL/AGPL-only dependencies).

| Tier-1 Platform | Daemon IPC Transport | Anti-Squatting & Exclusivity | Peer Identity & Access Control |
|---|---|---|---|
| **Linux** | `0600` Unix Domain Socket in `0700` dir (`rb-core::ipc`) | Exclusive `flock` + `O_NOFOLLOW` + refuses non-socket/symlink unlink | Kernel `SO_PEERCRED` (`uid == geteuid()`) + constant-time 256-bit bearer token + capability RBAC + immediate disconnect on `AuthFailed` |
| **macOS** | `0600` Unix Domain Socket in `0700` dir (`rb-core::ipc`) | Exclusive `flock` + `O_NOFOLLOW` + refuses non-socket/symlink unlink | Kernel `getpeereid` (`euid == geteuid()`) + constant-time 256-bit bearer token + capability RBAC + immediate disconnect on `AuthFailed` |
| **Windows** | Protected Named Pipe (`rb-core::win_ipc`) | `FILE_FLAG_FIRST_PIPE_INSTANCE` + continuous >= 1 server handle ownership across early disconnects + `PIPE_REJECT_REMOTE_CLIENTS` + pinned `BoundPrivateRuntimeDir` (no `FILE_SHARE_DELETE`) with exclusive `daemon.lock` lease | Explicit `Owner = TokenUser` + `SE_DACL_PROTECTED` single `NO_INHERITANCE` `FILE_ALL_ACCESS` ACE + client `SECURITY_IDENTIFICATION` + `GetSecurityInfo`/`GetExplicitEntriesFromAclW` check + server `ImpersonateNamedPipeClient`/`OpenThreadToken`/`EqualSid` (fail-abort `RevertToSelf`) + authoritative primary-token `TokenIsAppContainer == 0` check before frame body allocation + immediate disconnect on `AuthFailed` |

## Trust Boundary & Security Architecture (`rb-core::win_ipc` & `rb-agent-daemon`)

- **Same-user trust boundary**: Matches Unix `0600` UDS (`uid == geteuid()`). Non-AppContainer processes running as the exact same Windows `TokenUser` SID share the OS user boundary; remote SMB clients, other local users, shared `BUILTIN\Administrators` group ownership, and Windows AppContainer sandboxes are blocked.
1. **Strict Namespace & Network Isolation**:
   - `validate_windows_pipe_name` restricts names to `\\.\pipe\rust-browser-<suffix>` (`1..=64` ASCII `[A-Za-z0-9._-]`, no leading/trailing `.`, no `..`, no remote UNC hostnames).
   - Every server pipe instance enforces `PIPE_REJECT_REMOTE_CLIENTS`, blocking SMB/network clients in the Windows kernel.
2. **Atomic Ownership/DACL, `OBJ_DONT_REPARSE` Handle-Relative Runtime Directory & Unbreakable Listener Exclusivity**:
   - Initial bind uses `FILE_FLAG_FIRST_PIPE_INSTANCE`; duplicate bind fails closed with `IpcError::AlreadyRunning`. `BoundPrivateNamedPipe::accept` allocates its overlapped event before taking `pending`, reuses the listening handle via `DisconnectNamedPipe` on early client disconnects, arms the replacement instance BEFORE handing off an accepted stream (retrying transiently on `ERROR_PIPE_BUSY` and restoring `pending` instead of returning without an armed handle), and permanently invalidates the listener if an unrecoverable OS error occurs (`PIPE_MAX_INSTANCES = 18` for 16 active workers + 1 in-flight accept + 1 armed listener).
   - `BoundPrivateRuntimeDir` traverses strictly handle-relatively from the local drive root through every ancestor to the leaf directory via `NtCreateFile(RootDirectory, OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE)` (zero full-pathname re-resolution), pins the leaf directory with `FILE_LIST_DIRECTORY` and without `FILE_SHARE_DELETE` (MS-FSA §2.1.5.1.2.2), acquires an exclusive `NtCreateFile(RootDirectory)` `daemon.lock` lease (blocking multi-daemon token overwrites across distinct pipe names), and creates `daemon.token` strictly relative to the pinned directory handle with explicit `Owner = TokenUser`, `SE_DACL_PROTECTED`, single `NO_INHERITANCE` `FILE_ALL_ACCESS` ACE, and handle verification before writing secret bytes.
3. **Mutual Kernel Peer Identity & Pre-Body Enforcement**:
   - Client connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (blocking server impersonation) and verifies server owner == `TokenUser`, `SE_DACL_PROTECTED`, non-null DACL, exact single-ACE `NO_INHERITANCE` `FILE_ALL_ACCESS` grant before sending any bearer token bytes.
   - Server reads only the 4-byte length prefix (`read_frame_len`) with zero body allocation/parsing, verifies `TokenUser` SID directly from the pipe handle via `ImpersonateNamedPipeClient` + `OpenThreadToken` + fail-abort `RevertToSelf`, AND verifies `TokenIsAppContainer == 0` on the live client's `TokenPrimary` process token (`GetNamedPipeClientProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `OpenProcessToken` + `TokenUser` SID match, reconciling `SECURITY_IDENTIFICATION` with Microsoft's `GetTokenInformation` caveat while the client awaits the RPC reply; PID validity is scoped to the live client process lifetime).
   - Both Unix and Windows daemons close connections after `AuditReason::AuthFailed` (with a bounded `<= 250ms` drain on Windows so the client receives the error frame before `DisconnectNamedPipe` while stalled attackers cannot hold worker slots) and record explicitly typed `AuditPeerIdentity` (`UnixUid` / `WindowsSameUserPid`).
4. **Memory-Safe Overlapped Bounded I/O & CLI Provenance**:
   - Overlapped `ReadFile`/`WriteFile` pass NULL byte-count pointers and retrieve counts via `GetOverlappedResult`. Every timeout or wait failure runs centralized `cancel_and_drain_overlapped` (`CancelIoEx` + `GetOverlappedResult(..., TRUE)`, aborting if completion cannot be established so stack `OVERLAPPED`/buffers never outlive the call; note that kernel cancellation completion itself can exceed the nominal wait timeout). No blocking `FlushFileBuffers` runs in `Drop`.
   - `rb-cli daemon-invariants` verifies token file ownership/mode (`0600` on Unix; `verify_private_file_handle` on Windows) and 64-character hex format (`SecretToken::from_hex_str`) before connecting, zeroizing temporary buffers.

## Verification Coverage (Executed on CI Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest`)

- **Cross-platform unit & CLI tests (`ubuntu-latest`, `macos-latest`, `windows-latest`)**:
  - `rb_core::ipc::tests::validates_windows_named_pipe_namespace_and_rejects_remote_or_traversal`
  - `crates/rb-cli/tests/daemon_ipc_cli.rs`: rejects loose-ACL/0644 and malformed non-64-hex token files before connecting, and verifies live end-to-end `rb-cli daemon-invariants` against both Unix UDS and Windows Named Pipe daemons.
- **Live Windows kernel security tests (`windows-latest`)**:
  - `rb_core::win_ipc::tests::app_container_and_identification_tokens_are_rejected_while_primary_token_passes` (live `TokenPrimary`, `SecurityIdentification` impersonation token via `DuplicateTokenEx`, and genuine Windows kernel AppContainer primary lowbox token via `DeriveAppContainerSidFromAppContainerName` + `NtCreateLowBoxToken`).
  - `rb_core::win_ipc::tests::runtime_dir_pins_directory_enforces_exclusive_lease_and_verifies_token_dacl` (duplicate `AlreadyRunning`, rename resistance, directory-relative token DACL pass, loose-ACL rejection).
  - `rb_core::win_ipc::tests::named_pipe_recovers_from_early_disconnect_without_losing_exclusivity_and_enforces_deadlines` (early disconnect recovery without relinquishing pipe name + 150ms overlapped deadline cancellation).
  - `crates/rb-agent-daemon/tests/b1_security_suite.rs::b1_authenticated_windows_named_pipe_ipc_missing_worker_fail_closed_ephemeral_cleanup_and_backpressure` (pinned runtime dir, exclusive lease, verified token handle, anti-squatting, `AuthFailed` immediate disconnect, fail-closed missing worker, Human denial, ephemeral cleanup, backpressure, and non-empty typed `WindowsSameUserPid` `AuditLog`).
