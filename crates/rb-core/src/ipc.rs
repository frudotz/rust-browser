//! Authenticated, capability-scoped Unix domain socket IPC (B1 hardened).
//!
//! Security guarantees (hardened per Codex B1 review #4, #9, #10):
//! 1. Dedicated owner-verified `0700` runtime directory (`O_NOFOLLOW`, rejects symlinks).
//! 2. Exclusive `flock` lockfile preventing concurrent daemon startup races.
//! 3. Refuses to unlink symlinks or non-sockets; only cleans genuinely stale sockets.
//! 4. OS kernel peer credential verification (`getpeereid` / `SO_PEERCRED`).
//! 5. Constant-time 256-bit bearer token + capability check; redacted `Debug` impls.
//! 6. Strict frame size bound (`MAX_FRAME_BYTES = 1 MiB`) enforced BEFORE reading/allocating.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::crypto::SecretToken;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\rust-browser-";

/// Validate a local Windows Named Pipe path under `\\.\pipe\rust-browser-<suffix>` (strict ASCII
/// `[A-Za-z0-9._-]`, 1..=64 suffix chars, no remote host names, no traversal or control bytes).
pub fn validate_windows_pipe_name(pipe_name: &str) -> Result<(), IpcError> {
    let Some(suffix) = pipe_name.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(IpcError::UnsafeSocketPath(
            "Windows pipe name must start with `\\\\.\\pipe\\rust-browser-`".into(),
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 64
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(IpcError::UnsafeSocketPath(
            "invalid Windows named pipe suffix".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    ParseSemantic,
    GovernorRead,
    GovernorEvict,
    SessionManage,
    CdpNavigate,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub token: String,
    pub required_capability: Capability,
    pub request_id: u64,
    pub method: String,
    pub params: serde_json::Value,
}

impl fmt::Debug for IpcEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcEnvelope")
            .field("token", &"[REDACTED]")
            .field("required_capability", &self.required_capability)
            .field("request_id", &self.request_id)
            .field("method", &self.method)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub request_id: u64,
    pub ok: bool,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("unauthorized: invalid bearer token")]
    InvalidToken,
    #[error("forbidden: missing capability `{0:?}`")]
    MissingCapability(Capability),
    #[error("peer UID mismatch (peer={peer}, expected={expected})")]
    PeerUidMismatch { peer: u32, expected: u32 },
    #[error("unsafe runtime directory or socket path: {0}")]
    UnsafeSocketPath(String),
    #[error("another daemon is already active on this runtime directory")]
    AlreadyRunning,
    #[error("frame too large ({len} > {MAX_FRAME_BYTES} bytes)")]
    FrameTooLarge { len: usize },
    #[error("response request_id mismatch (expected={expected}, got={got})")]
    ResponseIdMismatch { expected: u64, got: u64 },
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

pub struct AuthContext {
    token: SecretToken,
    granted: BTreeSet<Capability>,
}

impl AuthContext {
    pub fn new(token: SecretToken, capabilities: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            token,
            granted: capabilities.into_iter().collect(),
        }
    }

    pub fn token_str(&self) -> &str {
        self.token.as_str()
    }

    /// Whether `cap` was granted to this daemon context (least-privilege checks for composite RPCs).
    pub fn has_capability(&self, cap: Capability) -> bool {
        self.granted.contains(&cap)
    }

    pub fn verify(&self, envelope: &IpcEnvelope) -> Result<(), IpcError> {
        if !self.token.verify_hex(&envelope.token) {
            return Err(IpcError::InvalidToken);
        }
        if !self.granted.contains(&envelope.required_capability) {
            return Err(IpcError::MissingCapability(envelope.required_capability));
        }
        Ok(())
    }
}

/// Write a bounded length-prefixed JSON frame.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<(), IpcError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge { len: payload.len() });
    }
    let len = (payload.len() as u32).to_be_bytes();
    w.write_all(&len)?;
    w.write_all(&payload)?;
    w.flush()?;
    Ok(())
}

/// Read and bounds-check ONLY the 4-byte length prefix of a frame (zero heap allocation).
pub fn read_frame_len<R: Read>(r: &mut R) -> Result<usize, IpcError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge { len });
    }
    Ok(len)
}

/// Read and deserialize a frame body whose length was already validated by `read_frame_len`.
pub fn read_frame_body<R: Read, T: for<'de> Deserialize<'de>>(
    r: &mut R,
    len: usize,
) -> Result<T, IpcError> {
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge { len });
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Read a bounded length-prefixed JSON frame (checks length BEFORE allocating buffer).
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(r: &mut R) -> Result<T, IpcError> {
    let len = read_frame_len(r)?;
    read_frame_body(r, len)
}

/// Bound private Unix listener holding an exclusive runtime directory flock until dropped.
#[cfg(unix)]
pub struct BoundPrivateSocket {
    pub listener: std::os::unix::net::UnixListener,
    pub socket_path: PathBuf,
    _lock_file: File,
}

#[cfg(unix)]
impl Drop for BoundPrivateSocket {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Safely create/verify a dedicated `0700` owner-only runtime directory, take an exclusive flock,
/// reject symlinks and non-sockets, and bind `socket_path` with `0600` permissions.
#[cfg(unix)]
pub fn bind_private_unix_socket(socket_path: &Path) -> Result<BoundPrivateSocket, IpcError> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            IpcError::UnsafeSocketPath("socket path must have a dedicated parent directory".into())
        })?;

    // Reject symlink parent directories; create if absent with mode 0700.
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(IpcError::UnsafeSocketPath(
                    "parent is not a real directory".into(),
                ));
            }
            let euid = unsafe { libc::geteuid() };
            if meta.uid() != euid {
                return Err(IpcError::UnsafeSocketPath(
                    "parent directory not owned by current user".into(),
                ));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(IpcError::UnsafeSocketPath(
                    "parent directory permissions must be 0700 (no group/other access)".into(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(IpcError::Io(e)),
    }

    // Acquire exclusive non-blocking flock on `daemon.lock` inside the private 0700 directory.
    let lock_path = parent.join("daemon.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    // SAFETY: `lock_file` is an open owned file descriptor.
    let lock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if lock_rc != 0 {
        return Err(IpcError::AlreadyRunning);
    }

    // Inspect existing entry at `socket_path`: NEVER unlink symlinks or regular files!
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(IpcError::UnsafeSocketPath(
                    "existing path at socket location is not a Unix socket".into(),
                ));
            }
            // Distinguish live listener from stale socket.
            match std::os::unix::net::UnixStream::connect(socket_path) {
                Ok(_) => return Err(IpcError::AlreadyRunning),
                Err(_) => fs::remove_file(socket_path)?,
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(IpcError::Io(e)),
    }

    let listener = std::os::unix::net::UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(BoundPrivateSocket {
        listener,
        socket_path: socket_path.to_path_buf(),
        _lock_file: lock_file,
    })
}

/// Write a bearer token atomically into a `0600` file (`O_NOFOLLOW`) inside a `0700` directory.
#[cfg(unix)]
pub fn write_private_token_file(path: &Path, token: &str) -> Result<(), IpcError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IpcError::UnsafeSocketPath(
                "token file path is a symlink".into(),
            ));
        }
        fs::remove_file(path)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(token.as_bytes())?;
    f.flush()?;
    Ok(())
}

/// Verify that the connected Unix socket peer runs under the exact same effective UID.
#[cfg(target_os = "macos")]
pub fn verify_peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, IpcError> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `getpeereid` writes to valid stack variables for a live Unix domain socket fd.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let expected = unsafe { libc::geteuid() };
    if euid != expected {
        return Err(IpcError::PeerUidMismatch {
            peer: euid,
            expected,
        });
    }
    Ok(euid)
}

#[cfg(target_os = "linux")]
pub fn verify_peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, IpcError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let expected = unsafe { libc::geteuid() };
    if cred.uid != expected {
        return Err(IpcError::PeerUidMismatch {
            peer: cred.uid,
            expected,
        });
    }
    Ok(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_token_capability_and_redacts_debug() {
        let tok = SecretToken::generate().unwrap();
        let valid_hex = tok.as_str().to_string();
        let auth = AuthContext::new(tok, [Capability::GovernorRead]);

        let good = IpcEnvelope {
            token: valid_hex.clone(),
            required_capability: Capability::GovernorRead,
            request_id: 1,
            method: "governor.status".into(),
            params: serde_json::json!({}),
        };
        assert!(!format!("{good:?}").contains(&valid_hex));
        assert!(auth.verify(&good).is_ok());

        let escalated = IpcEnvelope {
            token: valid_hex,
            required_capability: Capability::GovernorEvict,
            request_id: 2,
            method: "governor.evict".into(),
            params: serde_json::json!({}),
        };
        assert!(matches!(
            auth.verify(&escalated),
            Err(IpcError::MissingCapability(Capability::GovernorEvict))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_socket_file_and_loose_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let loose_dir = tmp.path().join("loose");
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            bind_private_unix_socket(&loose_dir.join("d.sock")),
            Err(IpcError::UnsafeSocketPath(_))
        ));

        let tight_dir = tmp.path().join("tight");
        fs::create_dir(&tight_dir).unwrap();
        fs::set_permissions(&tight_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let victim = tight_dir.join("victim.sock");
        fs::write(&victim, b"do not delete me").unwrap();
        assert!(matches!(
            bind_private_unix_socket(&victim),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(victim.exists(), "regular file must NOT be unlinked");
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut fake = Vec::new();
        fake.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes());
        let mut cursor = std::io::Cursor::new(fake);
        let res: Result<IpcEnvelope, _> = read_frame(&mut cursor);
        assert!(matches!(res, Err(IpcError::FrameTooLarge { .. })));
    }

    #[test]
    fn validates_windows_named_pipe_namespace_and_rejects_remote_or_traversal() {
        assert!(validate_windows_pipe_name(r"\\.\pipe\rust-browser-daemon-01").is_ok());
        assert!(validate_windows_pipe_name(r"\\.\pipe\rust-browser-test_a.1").is_ok());
        assert!(matches!(
            validate_windows_pipe_name(r"\\remote-host\pipe\rust-browser-daemon"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\other-daemon"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\rust-browser-"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\rust-browser-..\escape"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\rust-browser-a\b"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\rust-browser-.leading"),
            Err(IpcError::UnsafeSocketPath(_))
        ));
        assert!(matches!(
            validate_windows_pipe_name(r"\\.\pipe\rust-browser-trailing."),
            Err(IpcError::UnsafeSocketPath(_))
        ));
    }
}
