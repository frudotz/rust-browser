# Stage G — Cross-Platform OS Sandbox, OS-Protected Keys & Unified Desktop Runtime

**Status:** Implemented on `feat/stage-g-os-sandbox-and-keychain` (PR #7)  
**Priority Alignment:** Security & Privacy Gate (OS kernel sandboxing + OS keystore protection) → Web/MV3 Compatibility → Unified Desktop Runtime (`ADR-0006`, `ADR-0007`, `ADR-0008`).

## 1. Delivered Components (Zero New External Crates; 0 GPL/AGPL-Only)

1. **Linux Kernel Parser Sandbox ([`crates/rb-parser-worker/src/sandbox.rs`](../../crates/rb-parser-worker/src/sandbox.rs), [`main.rs`](../../crates/rb-parser-worker/src/main.rs)):**
   - Extends `rb-parser-worker` OS sandboxing beyond macOS Seatbelt to Linux (`x86_64` and `aarch64`) using zero external crates (`libc` already in workspace).
   - Parent `pre_exec` enforces descriptor hygiene (`close_range(3, MAX, CLOSE_RANGE_CLOEXEC)` with `fcntl(FD_CLOEXEC)` fallback prior to lowering `RLIMIT_NOFILE`), `RLIMIT_FSIZE=0`, `RLIMIT_CORE=0`, `RLIMIT_CPU=10`, `RLIMIT_NOFILE=32`, `RLIMIT_AS=1 GiB`, and `PR_SET_DUMPABLE=0` with `env_clear()`.
   - Worker entry unconditionally enforces `PR_SET_NO_NEW_PRIVS=1`, Landlock LSM ABI v1 zero-path filesystem ruleset when supported by the host kernel (`landlock_enforced` reported accurately at runtime), and a strict architecture-verified `seccomp-bpf` allowlist (`seccomp_enforced: true`, killing wrong-arch/x32 syscalls with `SECCOMP_RET_KILL_PROCESS`, forbidding `PROT_EXEC` on `mmap`/`mprotect`, and denying all filesystem, network, process-spawn, and IPC syscalls with `EPERM`).
   - Live negative escape (including an explicitly non-`FD_CLOEXEC` inherited descriptor probe) + positive parse proof (`b1_parser_worker_os_sandbox_permission_denied_against_live_tcp_and_fs` in [`b1_security_suite.rs`](../../crates/rb-agent-daemon/tests/b1_security_suite.rs)) runs via the shared bounded subprocess runner (`5s` timeout, `64 KiB` output cap, kill-and-reap guard, spawn-only mutex) on both `macos-latest` and `ubuntu-latest` CI; unsupported platforms (e.g., Windows) remain strictly fail-closed (`SandboxError::UnsupportedPlatform`).

2. **OS-Protected Profile Master Keys ([`crates/rb-storage/src/os_key.rs`](../../crates/rb-storage/src/os_key.rs)):**
   - **Windows (`WindowsDpapiKeyProvider`):** Encrypts 256-bit profile master keys via Win32 `CryptProtectData` / `CryptUnprotectData` (`CRYPTPROTECT_UI_FORBIDDEN`) with per-profile optional entropy (`rb-storage-dpapi-v1:<profile_binding>`), 16 KiB pre-publication cap, strict single-link/exclusive-share reads (`strict_key_checks = true`), atomic no-replace publication, and RAII `Zeroize` + `LocalFree` cleanup.
   - **macOS (`MacOsKeychainKeyProvider`):** Stores 256-bit profile master keys directly in macOS Data Protection Keychain (`kSecUseDataProtectionKeychain = kCFBooleanTrue` across add/query/delete) via `Security.framework` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, distinct diagnostic failure categories, zero CLI subprocesses, and zero argv/env secret exposure.
   - **Fail-Closed Guarantee:** `OsProtectedKeyProvider` never silently downgrades to plaintext disk keyfiles if the OS keystore is locked, unavailable, or unimplemented on the target OS (`VaultError::OsKeychainUnavailable`).

3. **Unified Desktop Runtime Coordinator ([`crates/rb-desktop/src/runtime.rs`](../../crates/rb-desktop/src/runtime.rs), [`launch.rs`](../../crates/rb-desktop/src/launch.rs)):**
   - Adds `prepare_verified_cef_launch_with_provider`, binding the authenticated `SessionStore` directly inside `PreparedCefLaunch` so `mark_clean_shutdown` and `DesktopBrowserRuntime::shutdown_cleanly` cannot switch key providers or leak runtime extension copies on failure.
   - `DesktopBrowserRuntime::boot_human_session` integrates profile verification, MV3 `ExtensionRegistry`, `CredentialVault`, `BrowsingStateStore`, `SessionStore` (live `ActiveSessionLease`), `CompanionShellState`, `ResourceGovernor` (fail-closed `TabLiveProbe::all_unknown()`), quarantined downloads, and M-of-N signed update verification.

4. **CLI Verification ([`crates/rb-cli/src/main.rs`](../../crates/rb-cli/src/main.rs)):**
   - Added `rb-cli sandbox-self-test` for live OS sandbox escape + positive parse verification.
   - Updated `rb-cli cri-report` with accurate Stage G platform evidence while keeping `seatbelt_sandbox_100pct: false` (`BlockedSecurityGate`) until active Chromium renderer sandbox and Windows AppContainer parser sandbox proofs are closed.

## 2. Explicit Open Blockers for Stage H

- **Active Chromium Renderer Sandbox Proof:** Verify active CEF 158 renderer sandbox flags/process tokens across live page navigations (not just helper processes).
- **Windows Parser Sandbox:** Implement Win32 AppContainer + Job Object (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS=1`, network capability absent) for `rb-parser-worker` on Windows.
- **Linux Secret Service Backend:** Implement `org.freedesktop.secrets` D-Bus client for `OsProtectedKeyProvider` on Linux desktops.
- **Interactive GPUI + CEF Desktop Binary:** Connect `DesktopBrowserRuntime` to the live GPUI 0.3.0 window + CEF 158 Chrome Style host event loop.
