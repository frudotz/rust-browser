//! OS-level Seatbelt sandbox launcher for `rb-parser-worker` (B1 hardened per Codex #1, #6, #7).
//!
//! Guarantees:
//! - Non-macOS platforms fail closed (`SandboxError::UnsupportedPlatform`) instead of running unsandboxed.
//! - Uses SBPL `-D WORKER_BIN=...` parameter (zero string interpolation into profile source).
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

#[cfg(target_os = "macos")]
pub fn build_sandboxed_command(
    worker_bin: &Path,
    extra_args: &[&str],
) -> Result<Command, SandboxError> {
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
    Ok(cmd)
}

#[cfg(not(target_os = "macos"))]
pub fn build_sandboxed_command(
    _worker_bin: &Path,
    _extra_args: &[&str],
) -> Result<Command, SandboxError> {
    Err(SandboxError::UnsupportedPlatform)
}

/// Run `rb-parser-worker` inside macOS Seatbelt with bounded wall-clock timeout and output caps.
pub fn run_sandboxed_parse(
    worker_bin: &Path,
    req: &ParseRequest,
) -> Result<SemanticDocument, SandboxError> {
    let mut cmd = build_sandboxed_command(worker_bin, &[])?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let child = {
        // Participate in the workspace-wide FD creation / spawn lock so concurrent spawns
        // inside the same process (e.g. `rb-cdp` pipe creation) cannot leak private FDs.
        let _spawn_guard = rb_core::acquire_spawn_fd_lock();
        cmd.spawn()
            .map_err(|e| SandboxError::Launch(e.to_string()))?
    };
    let mut guard = ChildGuard::new(child);

    let payload = serde_json::to_vec(req).map_err(|e| SandboxError::Launch(e.to_string()))?;
    let mut stdin = guard.as_mut().stdin.take().expect("piped stdin");
    let mut stdout = guard.as_mut().stdout.take().expect("piped stdout");

    // Concurrent bounded stdin write + bounded stdout read prevents pipe deadlocks.
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&payload);
        let _ = stdin.flush();
    });
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout
            .by_ref()
            .take(MAX_OUTPUT_BYTES + 1)
            .read_to_end(&mut buf);
        res.map(|_| buf)
    });

    let deadline = Instant::now() + DEFAULT_TIMEOUT;
    let status = loop {
        match guard.as_mut().try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    // Drop kills and reaps child cleanly.
                    drop(guard);
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err(SandboxError::Timeout(DEFAULT_TIMEOUT));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(SandboxError::Launch(e.to_string())),
        }
    };
    let _ = guard.take().wait();
    let _ = writer.join();
    let stdout_bytes = reader
        .join()
        .map_err(|_| SandboxError::Launch("reader thread panicked".into()))?
        .map_err(|e| SandboxError::Launch(e.to_string()))?;

    if (stdout_bytes.len() as u64) > MAX_OUTPUT_BYTES {
        return Err(SandboxError::OutputLimitExceeded);
    }
    if !status.success() {
        return Err(SandboxError::WorkerFailed {
            code: status.code(),
        });
    }

    serde_json::from_slice(&stdout_bytes).map_err(|e| SandboxError::InvalidOutput(e.to_string()))
}
