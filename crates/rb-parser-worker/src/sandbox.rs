//! OS-level kernel sandbox launcher for `rb-parser-worker` (B1 hardened per Codex #1, #6, #7 + Stage G Linux).
//!
//! Guarantees:
//! - macOS: parameterized Seatbelt (`sandbox-exec -D WORKER_BIN=...`) deny-default profile.
//! - Linux (`x86_64` / `aarch64`): `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE(0)`, hard `RLIMIT_*`,
//!   Landlock LSM (zero filesystem paths when supported by kernel), and a strict architecture-verified
//!   `seccomp-bpf` allowlist with W^X (`PROT_EXEC` forbidden on `mmap`/`mprotect`) and default `EPERM`.
//! - All other platforms fail closed (`SandboxError::UnsupportedPlatform`) instead of running unsandboxed.
//! - Rejects canonicalization failures; clears inherited environment (`env_clear()`).
//! - Enforces wall-clock deadline (`5s`), bounded stdout/stderr (`MAX_OUTPUT_BYTES = 2 MiB`),
//!   and kill-and-reap `ChildGuard` on every exit path.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

use crate::{ParseRequest, SemanticDocument};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("OS parser sandbox is not supported on this platform (fail-closed)")]
    UnsupportedPlatform,
    #[error("worker binary canonicalization failed: {0}")]
    InvalidWorkerPath(String),
    #[error("failed to launch sandboxed parser worker: {0}")]
    Launch(String),
    #[error("sandboxed worker timed out after {0:?}")]
    Timeout(Duration),
    #[error("sandboxed worker output exceeded {MAX_OUTPUT_BYTES} bytes")]
    OutputLimitExceeded,
    #[error("sandboxed worker failed (code={code:?})")]
    WorkerFailed { code: Option<i32> },
    #[error("invalid JSON from worker: {0}")]
    InvalidOutput(String),
}

/// Static parameterized macOS Seatbelt profile (zero dynamic string interpolation).
pub const MACOS_SEATBELT_PROFILE: &str = r#"(version 1)
(deny default)
(import "system.sb")
(allow file-read-metadata)
(deny network*)
(deny file-write*)
(deny process-fork)
(deny ipc-posix-shm*)
(deny file-read*
    (subpath "/etc")
    (subpath "/private/etc")
    (subpath "/Users")
    (subpath "/tmp")
    (subpath "/private/tmp")
    (subpath "/Volumes"))
(allow process-exec (literal (param "WORKER_BIN")))
(allow file-read* (literal (param "WORKER_BIN")))
"#;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child present")
    }

    fn take(&mut self) -> Child {
        self.0.take().expect("child present")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Active OS kernel sandbox mechanism name for the current build target, or `None` if fail-closed.
pub const fn active_os_sandbox_name() -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    {
        Some("macos-seatbelt")
    }
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        Some("linux-seccomp-bpf-with-optional-landlock")
    }
    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            target_pointer_width = "64",
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )))]
    {
        None
    }
}

/// Mark every inherited file descriptor `>= 3` close-on-exec without closing Rust's internal
/// `O_CLOEXEC` exec-error pipe prior to `execve`.
///
/// SAFETY: Intended to be invoked inside `CommandExt::pre_exec`. Uses only direct kernel syscalls
/// (`close_range` on Linux 5.11+, falling back to `getrlimit` + `fcntl(F_SETFD, FD_CLOEXEC)`)
/// with zero heap allocation and zero locks.
#[cfg(unix)]
unsafe fn mark_non_stdio_fds_cloexec() -> std::io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // Generic Linux UAPI `SYS_close_range = 436` (x86_64 & aarch64), `CLOSE_RANGE_CLOEXEC = 1 << 2`.
        const SYS_CLOSE_RANGE: libc::c_long = 436;
        const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
        let rc = unsafe {
            libc::syscall(
                SYS_CLOSE_RANGE,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw != libc::ENOSYS && raw != libc::EINVAL {
            return Err(err);
        }
    }

    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let max_fd: libc::c_int = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        let cap: libc::rlim_t = 65536;
        if rl.rlim_cur == libc::RLIM_INFINITY || rl.rlim_cur > cap {
            cap as libc::c_int
        } else {
            rl.rlim_cur as libc::c_int
        }
    } else {
        4096
    };
    for fd in 3..max_fd {
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn build_sandboxed_command(
    worker_bin: &Path,
    extra_args: &[&str],
) -> Result<Command, SandboxError> {
    use std::os::unix::process::CommandExt;

    let canonical = std::fs::canonicalize(worker_bin)
        .map_err(|e| SandboxError::InvalidWorkerPath(e.to_string()))?;
    if !canonical.is_file() {
        return Err(SandboxError::InvalidWorkerPath("not a regular file".into()));
    }
    let param = format!("WORKER_BIN={}", canonical.to_string_lossy());
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.env_clear()
        .arg("-D")
        .arg(param)
        .arg("-p")
        .arg(MACOS_SEATBELT_PROFILE)
        .arg(&canonical)
        .args(extra_args);
    // SAFETY: `mark_non_stdio_fds_cloexec` uses only `getrlimit` + `fcntl(F_SETFD, FD_CLOEXEC)`.
    unsafe {
        cmd.pre_exec(|| mark_non_stdio_fds_cloexec());
    }
    Ok(cmd)
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn build_sandboxed_command(
    worker_bin: &Path,
    extra_args: &[&str],
) -> Result<Command, SandboxError> {
    use std::os::unix::process::CommandExt;

    let canonical = std::fs::canonicalize(worker_bin)
        .map_err(|e| SandboxError::InvalidWorkerPath(e.to_string()))?;
    if !canonical.is_file() {
        return Err(SandboxError::InvalidWorkerPath("not a regular file".into()));
    }

    let mut cmd = Command::new(&canonical);
    cmd.env_clear().args(extra_args);

    // Enforce descriptor hygiene, kernel resource caps, and non-dumpable flag before exec;
    // the worker binary then unconditionally installs PR_SET_NO_NEW_PRIVS + Landlock + strict
    // seccomp-bpf at entry of main() (after dynamic linker load) and aborts with exit code 98
    // if installation fails.
    // SAFETY: Linux `pre_exec` invokes direct kernel syscall wrappers (`close_range`/`fcntl`,
    // `setrlimit`, `prctl`) with zero heap allocation or mutexes. (Note: `setrlimit`/`prctl`
    // are Linux syscall wrappers rather than portable POSIX async-signal-safe functions.)
    unsafe {
        cmd.pre_exec(|| {
            // Mark all inherited FDs >= 3 close-on-exec BEFORE lowering RLIMIT_NOFILE!
            mark_non_stdio_fds_cloexec()?;

            let limits = [
                (libc::RLIMIT_FSIZE, 0 as libc::rlim_t),
                (libc::RLIMIT_CORE, 0 as libc::rlim_t),
                (libc::RLIMIT_CPU, 10 as libc::rlim_t),
                (libc::RLIMIT_NOFILE, 32 as libc::rlim_t),
                (libc::RLIMIT_AS, (1024 * 1024 * 1024) as libc::rlim_t),
            ];
            for (resource, lim) in limits {
                let r = libc::rlimit {
                    rlim_cur: lim,
                    rlim_max: lim,
                };
                if libc::setrlimit(resource, &r) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub fn build_sandboxed_command(
    _worker_bin: &Path,
    _extra_args: &[&str],
) -> Result<Command, SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Actual runtime Linux kernel sandbox layers enforced in the worker process.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSandboxStatus {
    pub landlock_enforced: bool,
    pub seccomp_enforced: bool,
}

#[cfg(target_os = "linux")]
impl LinuxSandboxStatus {
    pub const fn mechanism_name(&self) -> &'static str {
        if self.landlock_enforced && self.seccomp_enforced {
            "linux-landlock-seccomp-bpf"
        } else {
            "linux-seccomp-bpf-only"
        }
    }
}

/// Unconditionally install the Linux kernel worker sandbox (`PR_SET_NO_NEW_PRIVS` +
/// `PR_SET_DUMPABLE(0)` + Landlock zero-path filesystem ruleset when supported + strict
/// architecture-verified `seccomp-bpf` syscall allowlist with W^X enforcement).
///
/// Must be called at the very start of `rb-parser-worker`'s `main()` before reading untrusted
/// input. Fails closed on unsupported Linux architectures or kernel filter installation errors.
#[cfg(target_os = "linux")]
pub fn enter_linux_worker_sandbox() -> Result<LinuxSandboxStatus, SandboxError> {
    #[cfg(not(all(
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        return Err(SandboxError::UnsupportedPlatform);
    }

    #[cfg(all(
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_sandbox::install_landlock_and_seccomp()
    }
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_sandbox {
    use super::{LinuxSandboxStatus, SandboxError};

    const BPF_LD: u16 = 0x00;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    const SECCOMP_DATA_NR_OFFSET: u32 = 0;
    const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
    // Little-endian 64-bit `seccomp_data.args[2]` (`prot` in `mmap` and `mprotect`):
    const SECCOMP_DATA_ARG2_LO_OFFSET: u32 = 32;
    const SECCOMP_DATA_ARG2_HI_OFFSET: u32 = 36;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E; // EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7; // EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE

    // Generic Linux UAPI Landlock syscall numbers (identical on x86_64 and aarch64 since 5.13).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    // All 13 Landlock ABI v1 filesystem rights (bits 0..=12).
    const LANDLOCK_ACCESS_FS_ABI_V1: u64 = (1u64 << 13) - 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    fn apply_landlock_zero_fs() -> Result<bool, SandboxError> {
        let attr = LandlockRulesetAttr {
            handled_access_fs: LANDLOCK_ACCESS_FS_ABI_V1,
        };
        // SAFETY: `attr` is a valid repr(C) LandlockRulesetAttr passed with exact byte size.
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        };
        if ruleset_fd < 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            // Older kernels without Landlock LSM still receive mandatory seccomp-bpf below.
            if raw == libc::ENOSYS || raw == libc::EOPNOTSUPP {
                return Ok(false);
            }
            return Err(SandboxError::Launch(format!(
                "landlock_create_ruleset failed: {err}"
            )));
        }
        // SAFETY: `ruleset_fd` is a valid Landlock ruleset FD returned by the kernel above.
        let rc =
            unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd as libc::c_int, 0u32) };
        let restrict_err = if rc < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            libc::close(ruleset_fd as libc::c_int);
        }
        if let Some(err) = restrict_err {
            return Err(SandboxError::Launch(format!(
                "landlock_restrict_self failed: {err}"
            )));
        }
        Ok(true)
    }

    fn build_seccomp_filter() -> Vec<SockFilter> {
        let deny_eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let prot_exec = libc::PROT_EXEC as u32;

        let mut f = Vec::with_capacity(96);

        // 1. Strictly enforce native 64-bit little-endian architecture (blocks 32-bit compat ABI).
        f.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
        f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 1, 0));
        f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        // 2. Load syscall number.
        f.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));

        // 3. On x86_64, reject x32 ABI syscalls (bit 30 set).
        #[cfg(target_arch = "x86_64")]
        {
            f.push(jump(BPF_JMP | BPF_JSET | BPF_K, 0x4000_0000, 0, 1));
            f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        }

        // 4. W^X-checked memory syscalls (`mmap`, `mprotect`): forbid PROT_EXEC & nonzero high bits.
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 7));
            f.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARG2_HI_OFFSET));
            f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
            f.push(stmt(BPF_RET | BPF_K, deny_eperm));
            f.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARG2_LO_OFFSET));
            f.push(jump(BPF_JMP | BPF_JSET | BPF_K, prot_exec, 1, 0));
            f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            f.push(stmt(BPF_RET | BPF_K, deny_eperm));
        }

        // 5. Minimal compute, stdio-pipe, heap, and Rust runtime allowlist.
        //    Every filesystem-path, network, process-spawn, IPC, and kernel-admin syscall
        //    (`openat`, `socket`, `connect`, `clone`, `clone3`, `fork`, `vfork`, `execve`,
        //    `ptrace`, `bpf`, `io_uring_setup`, etc.) is omitted and denied with EPERM.
        let allowed_syscalls: &[libc::c_long] = &[
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_brk,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_madvise,
            libc::SYS_getrandom,
            libc::SYS_futex,
            libc::SYS_clock_gettime,
            libc::SYS_sigaltstack,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_sched_getaffinity,
            libc::SYS_sched_yield,
            libc::SYS_rseq,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_restart_syscall,
        ];

        for &nr in allowed_syscalls {
            f.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            f.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }

        // 6. Default deny with EPERM.
        f.push(stmt(BPF_RET | BPF_K, deny_eperm));
        f
    }

    pub(super) fn install_landlock_and_seccomp() -> Result<LinuxSandboxStatus, SandboxError> {
        // SAFETY: Variadic `prctl` receives `c_int` op and four explicit `c_ulong` machine-word arguments.
        unsafe {
            if libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(SandboxError::Launch(format!(
                    "PR_SET_DUMPABLE failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(SandboxError::Launch(format!(
                    "PR_SET_NO_NEW_PRIVS failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }

        // Defense-in-depth Layer 1: Landlock LSM denying all filesystem paths (0 allowed rules).
        let landlock_enforced = apply_landlock_zero_fs()?;

        // Mandatory Layer 2: strict seccomp-bpf allowlist.
        let filter = build_seccomp_filter();
        let prog = SockFprog {
            len: u16::try_from(filter.len())
                .map_err(|_| SandboxError::Launch("seccomp filter too large".into()))?,
            filter: filter.as_ptr(),
        };
        // SAFETY: `prog` points to `filter` alive across the synchronous `prctl` call; all variadic
        // slots are explicit `c_ulong` machine-word arguments.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                (&prog as *const SockFprog) as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc != 0 {
            return Err(SandboxError::Launch(format!(
                "PR_SET_SECCOMP failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(LinuxSandboxStatus {
            landlock_enforced,
            seccomp_enforced: true,
        })
    }
}

/// Shared bounded subprocess runner with spawn-only mutex scope, wall-clock deadline,
/// capped stdout collection, and kill-and-reap `ChildGuard` on every exit path (M3).
pub fn run_sandboxed_command_bounded(
    mut cmd: Command,
    stdin_payload: Option<Vec<u8>>,
    timeout: Duration,
    max_stdout_bytes: u64,
) -> Result<Vec<u8>, SandboxError> {
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());

    let child = {
        // Participate in the workspace-wide FD creation / spawn lock ONLY during `spawn()`
        // so concurrent spawns inside the same process cannot leak private FDs and waiting
        // on the child never holds the mutex (M3).
        let _spawn_guard = rb_core::acquire_spawn_fd_lock();
        cmd.spawn()
            .map_err(|e| SandboxError::Launch(e.to_string()))?
    };
    let mut guard = ChildGuard::new(child);

    let writer = stdin_payload.map(|payload| {
        let mut stdin = guard.as_mut().stdin.take().expect("piped stdin");
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        })
    });
    let mut stdout = guard.as_mut().stdout.take().expect("piped stdout");
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout
            .by_ref()
            .take(max_stdout_bytes + 1)
            .read_to_end(&mut buf);
        res.map(|_| buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match guard.as_mut().try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    // Drop kills and reaps child cleanly.
                    drop(guard);
                    if let Some(w) = writer {
                        let _ = w.join();
                    }
                    let _ = reader.join();
                    return Err(SandboxError::Timeout(timeout));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(SandboxError::Launch(e.to_string())),
        }
    };
    let _ = guard.take().wait();
    if let Some(w) = writer {
        let _ = w.join();
    }
    let stdout_bytes = reader
        .join()
        .map_err(|_| SandboxError::Launch("reader thread panicked".into()))?
        .map_err(|e| SandboxError::Launch(e.to_string()))?;

    if (stdout_bytes.len() as u64) > max_stdout_bytes {
        return Err(SandboxError::OutputLimitExceeded);
    }
    if !status.success() {
        return Err(SandboxError::WorkerFailed {
            code: status.code(),
        });
    }
    Ok(stdout_bytes)
}

/// Run the live OS sandbox escape probe (`--self-test-sandbox-escape`) with bounded wall-clock
/// timeout (`5s`), capped output (`64 KiB`), kill-and-reap guard, and spawn-only mutex scope (M3).
pub fn run_sandboxed_escape_probe(
    worker_bin: &Path,
    live_tcp_port: u16,
    leaked_fd: Option<i32>,
) -> Result<serde_json::Value, SandboxError> {
    let port_str = live_tcp_port.to_string();
    let fd_str = leaked_fd.map(|fd| fd.to_string());
    let mut args = vec!["--self-test-sandbox-escape", port_str.as_str()];
    if let Some(ref fd_s) = fd_str {
        args.push("--probe-inherited-fd");
        args.push(fd_s.as_str());
    }
    let cmd = build_sandboxed_command(worker_bin, &args)?;
    let stdout_bytes = run_sandboxed_command_bounded(cmd, None, DEFAULT_TIMEOUT, 64 * 1024)?;
    serde_json::from_slice(&stdout_bytes).map_err(|e| SandboxError::InvalidOutput(e.to_string()))
}

/// Run `rb-parser-worker` inside the active OS kernel sandbox with bounded timeout and output caps.
pub fn run_sandboxed_parse(
    worker_bin: &Path,
    req: &ParseRequest,
) -> Result<SemanticDocument, SandboxError> {
    let cmd = build_sandboxed_command(worker_bin, &[])?;
    let payload = serde_json::to_vec(req).map_err(|e| SandboxError::Launch(e.to_string()))?;
    let stdout_bytes =
        run_sandboxed_command_bounded(cmd, Some(payload), DEFAULT_TIMEOUT, MAX_OUTPUT_BYTES)?;
    serde_json::from_slice(&stdout_bytes).map_err(|e| SandboxError::InvalidOutput(e.to_string()))
}
