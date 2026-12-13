//! Safe download filename sanitizer (RTLO/bidi/format controls, path traversal, Microsoft Win32
//! reserved device names including superscripts and post-truncation rechecks, reserved
//! collision-suffix budget) and identity-verified staged streaming saver with OS quarantine /
//! provenance marking applied BEFORE atomic no-replace publication:
//! - **Linux:** Anonymous `O_TMPFILE` (or `0700` staged fallback) + `user.xdg.origin.url` via
//!   `fsetxattr` (`ProvenanceOnly`) + FD-pinned `linkat("/proc/self/fd/<fd>")` publication.
//! - **macOS:** Private `0700` staging dir + open-FD `com.apple.quarantine` via `fsetxattr`
//!   (`EnforcedQuarantine`) + `renameatx_np(RENAME_EXCL)` with pre/post `(st_dev, st_ino)` and
//!   `st_nlink == 1` verification.
//! - **Windows:** Exclusive-locked open handle (`dwShareMode = 0`, `FILE_FLAG_OPEN_REPARSE_POINT`)
//!   + file-identity-verified `:Zone.Identifier` NTFS ADS (`EnforcedQuarantine`, held open with
//!     `GENERIC_READ | GENERIC_WRITE | DELETE` and `FILE_SHARE_DELETE` only through publication,
//!     denying concurrent ADS reads/writes and enforcing pre- and post-rename
//!     `GetFileInformationByHandleEx(FileStandardInfo)` `DeletePending` fail-closed checks with
//!     verified `FileDispositionInfo` / zero-byte truncation & handle-eviction recovery) +
//!     zero-close handle-bound `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=FALSE)`.

#[cfg(windows)]
use crate::vault::win_file;
use rb_core::crypto::SecretToken;
use rb_core::net_policy::NetworkPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(not(any(unix, windows)))]
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

pub const MAX_FILENAME_BYTES: usize = 180;
pub const MAX_COLLISION_ATTEMPTS: usize = 1000;
/// Space reserved for `" (999)"` collision suffix so published filenames NEVER exceed `MAX_FILENAME_BYTES`.
const COLLISION_SUFFIX_RESERVE_BYTES: usize = 8;
const MAX_BASE_FILENAME_BYTES: usize = MAX_FILENAME_BYTES - COLLISION_SUFFIX_RESERVE_BYTES;
const STREAM_BUF_BYTES: usize = 8192;

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid download source URL ({0})")]
    InvalidSourceUrl(&'static str),
    #[error("download directory is a symlink, substituted, or invalid")]
    UnsafeDownloadDirectory,
    #[error("download exceeded maximum allowed size ({0} bytes)")]
    QuotaExceeded(u64),
    #[error("required OS download quarantine metadata could not be attached")]
    QuarantineRequiredFailed,
    #[error("could not allocate a unique filename after {MAX_COLLISION_ATTEMPTS} attempts")]
    FilenameCollisionExhausted,
}

/// Accurate, platform-honest classification of OS-level download metadata attached before publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsDownloadMarking {
    /// OS enforces execution quarantine / Mark-of-the-Web (macOS `com.apple.quarantine`, Windows `:Zone.Identifier`).
    EnforcedQuarantine,
    /// OS records download origin provenance without mandatory Gatekeeper/SmartScreen enforcement (Linux `user.xdg.origin.url`).
    ProvenanceOnly,
    /// Target filesystem does not support extended attributes / alternate data streams (`EOPNOTSUPP`/`ENOTSUP`).
    UnsupportedFilesystem,
    /// Attaching OS download marking failed unexpectedly.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadPolicy {
    pub max_bytes: u64,
    /// When true, fail closed and discard staged download if `OsDownloadMarking::EnforcedQuarantine`
    /// could not be established prior to publication.
    pub require_os_quarantine: bool,
}

impl DownloadPolicy {
    pub fn with_max_bytes(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            require_os_quarantine: cfg!(any(target_os = "macos", target_os = "windows")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDownload {
    pub path: PathBuf,
    pub sanitized_filename: String,
    pub sanitized_source_url: String,
    pub bytes_written: u64,
    pub sha256_hex: String,
    /// Accurate classification of the OS-native download marking established before publication.
    pub os_marking: OsDownloadMarking,
}

fn is_bidi_or_invisible_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let trimmed = stem.trim_end_matches([' ', '.']);
    let upper = trimmed.to_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn neutralize_and_bound_stem(raw_stem: &str, max_stem_bytes: usize) -> String {
    let mut st = truncate_utf8_bytes(raw_stem, max_stem_bytes)
        .trim_end_matches(['.', ' '])
        .to_string();
    if st.is_empty() {
        return "download".to_string();
    }
    // Check AFTER truncation & trailing-space trimming so `"CON" + " ".repeat(200) + "x"`
    // cannot collapse into reserved `"CON"` after truncation (m2)!
    let first_dot = st.split('.').next().unwrap_or(&st);
    if is_windows_reserved_stem(first_dot) {
        let prefixed = format!("_{st}");
        st = truncate_utf8_bytes(&prefixed, max_stem_bytes)
            .trim_end_matches(['.', ' '])
            .to_string();
        if st.is_empty() || st == "_" {
            return "download".to_string();
        }
    }
    st
}

/// Sanitize an untrusted `Content-Disposition` / URL download filename against:
/// - path traversal (`..`, `/`, `\`),
/// - RTLO / Unicode bidi / zero-width / word-joiner (`U+2060`) / soft-hyphen spoofing controls,
/// - ASCII control chars and unsafe shell/filesystem chars (`:`, `*`, `?`, `"`, `<`, `>`, `|`),
/// - Microsoft Win32 reserved device names (`CON`, `NUL`, `COM0..9`, `COM¹/²/³`, `LPT0..9`, `LPT¹/²/³`)
///   verified BOTH before and after UTF-8 byte truncation,
/// - hidden leading dots, trailing spaces/dots, and excessive byte length (reserving space for
///   collision suffixes so published candidates NEVER exceed `MAX_FILENAME_BYTES`).
pub fn sanitize_download_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cleaned = String::with_capacity(leaf.len());
    for c in leaf.chars() {
        if c.is_control() || is_bidi_or_invisible_spoof(c) {
            continue;
        }
        if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(c);
        }
    }

    let trimmed = cleaned
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "download.bin".to_string();
    }

    let (mut stem, ext) = match trimmed.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (
            s.trim_end_matches(['.', ' ']).to_string(),
            Some(e.to_string()),
        ),
        _ => (trimmed.to_string(), None),
    };
    if stem.is_empty() {
        stem = "download".to_string();
    }
    let first_dot_stem = stem.split('.').next().unwrap_or(&stem);
    if is_windows_reserved_stem(first_dot_stem) {
        stem = format!("_{stem}");
    }

    match ext {
        Some(e) => {
            let max_stem = MAX_BASE_FILENAME_BYTES.saturating_sub(e.len() + 1).max(1);
            let st = neutralize_and_bound_stem(&stem, max_stem);
            format!("{st}.{e}")
        }
        None => {
            let st = neutralize_and_bound_stem(&stem, MAX_BASE_FILENAME_BYTES);
            if st == "download" && trimmed != "download" {
                "download.bin".to_string()
            } else {
                st
            }
        }
    }
}

fn candidate_name(base: &str, attempt: usize) -> Result<String, DownloadError> {
    let candidate = if attempt == 0 {
        base.to_string()
    } else {
        match base.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
                format!("{stem} ({attempt}).{ext}")
            }
            _ => format!("{base} ({attempt})"),
        }
    };
    if candidate.len() > MAX_FILENAME_BYTES || candidate.contains('\0') {
        return Err(DownloadError::UnsafeDownloadDirectory);
    }
    Ok(candidate)
}

fn validate_and_sanitize_source_url(raw: &str) -> Result<String, DownloadError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DownloadError::InvalidSourceUrl(
            "empty or control characters",
        ));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| DownloadError::InvalidSourceUrl("malformed URL"))?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(DownloadError::InvalidSourceUrl(
            "scheme must be http or https with host",
        ));
    }
    Ok(NetworkPolicy::default().sanitize_url_for_log(trimmed))
}

#[cfg(target_os = "macos")]
fn apply_os_marking_fd(fd: i32, _sanitized_url: &str) -> OsDownloadMarking {
    use std::ffi::CString;
    let Ok(attr_name) = CString::new("com.apple.quarantine") else {
        return OsDownloadMarking::Failed;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let val = format!("0083;{ts:08x};RustBrowser;");
    let rc = unsafe {
        libc::fsetxattr(
            fd,
            attr_name.as_ptr(),
            val.as_ptr().cast::<libc::c_void>(),
            val.len(),
            0,
            0,
        )
    };
    if rc == 0 {
        return OsDownloadMarking::EnforcedQuarantine;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOTSUP) => OsDownloadMarking::UnsupportedFilesystem,
        _ => OsDownloadMarking::Failed,
    }
}

#[cfg(target_os = "linux")]
fn apply_os_marking_fd(fd: i32, sanitized_url: &str) -> OsDownloadMarking {
    use std::ffi::CString;
    let Ok(attr_name) = CString::new("user.xdg.origin.url") else {
        return OsDownloadMarking::Failed;
    };
    let rc = unsafe {
        libc::fsetxattr(
            fd,
            attr_name.as_ptr(),
            sanitized_url.as_ptr().cast::<libc::c_void>(),
            sanitized_url.len(),
            0,
        )
    };
    if rc == 0 {
        return OsDownloadMarking::ProvenanceOnly;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(code) if code == libc::EOPNOTSUPP || code == libc::ENOTSUP => {
            OsDownloadMarking::UnsupportedFilesystem
        }
        _ => OsDownloadMarking::Failed,
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn apply_os_marking_fd(_fd: i32, _sanitized_url: &str) -> OsDownloadMarking {
    OsDownloadMarking::UnsupportedFilesystem
}

#[cfg(unix)]
fn safe_unlink_if_same_inode(
    dir_fd: i32,
    cname: &std::ffi::CString,
    expected_dev: u64,
    expected_ino: u64,
    flags: libc::c_int,
) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
        && (st.st_dev as u64) == expected_dev
        && (st.st_ino as u64) == expected_ino
    {
        unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), flags) };
    }
}

#[cfg(unix)]
fn stream_into_file<R: Read>(
    file: &mut std::fs::File,
    reader: &mut R,
    max_bytes: u64,
) -> Result<(u64, String), DownloadError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(DownloadError::QuotaExceeded(max_bytes));
        }
        file.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
    }
    file.sync_all()?;
    Ok((total, hex::encode(hasher.finalize())))
}

#[cfg(windows)]
fn dispose_published_windows_handle_with_recovery<F>(
    file: &std::fs::File,
    ads_f: &std::fs::File,
    download_dir: &Path,
    nonce_prefix: &str,
    mut primary_dispose: F,
) -> io::Result<()>
where
    F: FnMut(&std::fs::File) -> io::Result<()>,
{
    // First attempt to revoke any pending ADS deletion so the quarantine stream stays intact
    // even if file disposal fails.
    let clear_res = win_file::clear_delete_on_close(ads_f);
    if primary_dispose(file).is_ok() {
        return Ok(());
    }
    // Handle-bound recovery path when `FileDispositionInfo` fails after publication:
    // 1. Truncate the open file handle to 0 bytes so zero untrusted payload bytes remain on disk.
    let trunc_res = file.set_len(0).and_then(|()| file.sync_all());
    // 2. Evict the handle out of the published filename to a fresh hidden aborted name (no-replace).
    let aborted_path = download_dir.join(format!(".rb-dl-aborted-{nonce_prefix}.part"));
    let rename_res = win_file::rename_open_handle(file, &aborted_path, false);
    // 3. Retry disposal on the moved, zero-length handle.
    let retry_dispose = win_file::mark_delete_on_close(file);
    trunc_res?;
    rename_res?;
    retry_dispose?;
    clear_res?;
    Ok(())
}

/// Stream-save an untrusted download using the platform's default quarantine policy
/// (`require_os_quarantine: true` on macOS/Windows, provenance-only on Linux).
pub fn save_quarantined_download<R: Read>(
    download_dir: &Path,
    suggested_filename: &str,
    source_url: &str,
    reader: R,
    max_bytes: u64,
) -> Result<SavedDownload, DownloadError> {
    save_quarantined_download_with_policy(
        download_dir,
        suggested_filename,
        source_url,
        reader,
        DownloadPolicy::with_max_bytes(max_bytes),
    )
}

/// Stream-save an untrusted download into `download_dir` with explicit [`DownloadPolicy`].
pub fn save_quarantined_download_with_policy<R: Read>(
    download_dir: &Path,
    suggested_filename: &str,
    source_url: &str,
    mut reader: R,
    policy: DownloadPolicy,
) -> Result<SavedDownload, DownloadError> {
    let sanitized_source_url = validate_and_sanitize_source_url(source_url)?;
    let base_name = sanitize_download_filename(suggested_filename);
    let nonce = SecretToken::generate().map_err(|_| {
        DownloadError::Io(io::Error::other("CSPRNG failure generating staging name"))
    })?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let cdir = CString::new(download_dir.as_os_str().as_bytes())
            .map_err(|_| DownloadError::UnsafeDownloadDirectory)?;
        // Pin `download_dir` via `O_DIRECTORY | O_NOFOLLOW` so symlinks are strictly rejected!
        let dir_raw = unsafe {
            libc::open(
                cdir.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if dir_raw < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(DownloadError::UnsafeDownloadDirectory);
            }
            return Err(DownloadError::Io(e));
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

        // Linux fast path: anonymous `O_TMPFILE` inode (no directory entry until FD-pinned `linkat`).
        #[cfg(target_os = "linux")]
        {
            let cdot = CString::new(".").unwrap();
            let tmp_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    cdot.as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if tmp_fd >= 0 {
                let mut file = unsafe { std::fs::File::from_raw_fd(tmp_fd) };
                let os_marking = apply_os_marking_fd(file.as_raw_fd(), &sanitized_source_url);
                if os_marking == OsDownloadMarking::Failed
                    || (policy.require_os_quarantine
                        && os_marking != OsDownloadMarking::EnforcedQuarantine)
                {
                    return Err(DownloadError::QuarantineRequiredFailed);
                }
                let (total, sha256_hex) =
                    stream_into_file(&mut file, &mut reader, policy.max_bytes)?;
                let proc_fd_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
                    .map_err(|_| DownloadError::UnsafeDownloadDirectory)?;
                let mut published_name: Option<String> = None;
                for attempt in 0..MAX_COLLISION_ATTEMPTS {
                    let name = candidate_name(&base_name, attempt)?;
                    let cname = CString::new(name.as_str())
                        .map_err(|_| DownloadError::UnsafeDownloadDirectory)?;
                    let rc = unsafe {
                        libc::linkat(
                            libc::AT_FDCWD,
                            proc_fd_path.as_ptr(),
                            dir_fd.as_raw_fd(),
                            cname.as_ptr(),
                            libc::AT_SYMLINK_FOLLOW,
                        )
                    };
                    if rc == 0 {
                        published_name = Some(name);
                        break;
                    }
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        // If `/proc/self/fd` is unavailable, break to staged fallback only before publishing.
                        return Err(DownloadError::Io(e));
                    }
                }
                let Some(final_name) = published_name else {
                    return Err(DownloadError::FilenameCollisionExhausted);
                };
                let sync_rc = unsafe { libc::fsync(dir_fd.as_raw_fd()) };
                if sync_rc != 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EINVAL) {
                        return Err(DownloadError::Io(e));
                    }
                }
                return Ok(SavedDownload {
                    path: download_dir.join(&final_name),
                    sanitized_filename: final_name,
                    sanitized_source_url,
                    bytes_written: total,
                    sha256_hex,
                    os_marking,
                });
            }
        }

        // Private `0700` per-download staging directory inside `dir_fd` so cross-UID processes
        // cannot list or substitute the staging file even in a shared directory, keeping `file`
        // OPEN across publication and verifying `(st_dev, st_ino)` pre & post publication.
        let stage_dir_name = format!(".rb-dl-stage-{}", &nonce.as_str()[..16]);
        let cstage_dir = CString::new(stage_dir_name.as_str())
            .map_err(|_| DownloadError::UnsafeDownloadDirectory)?;
        if unsafe { libc::mkdirat(dir_fd.as_raw_fd(), cstage_dir.as_ptr(), 0o700) } != 0 {
            return Err(DownloadError::Io(io::Error::last_os_error()));
        }
        let stage_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cstage_dir.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if stage_raw < 0 {
            return Err(DownloadError::Io(io::Error::last_os_error()));
        }
        let stage_dir_fd = unsafe { OwnedFd::from_raw_fd(stage_raw) };
        let mut stage_st: libc::stat = unsafe { std::mem::zeroed() };
        let euid = unsafe { libc::geteuid() };
        if unsafe { libc::fstat(stage_dir_fd.as_raw_fd(), &mut stage_st) } != 0
            || (stage_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || stage_st.st_uid != euid
            || (stage_st.st_mode & 0o077) != 0
        {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        let (stage_dev, stage_ino) = (stage_st.st_dev as u64, stage_st.st_ino as u64);

        let cpart = CString::new(".rb-dl.part").unwrap();
        let part_raw = unsafe {
            libc::openat(
                stage_dir_fd.as_raw_fd(),
                cpart.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if part_raw < 0 {
            let err = io::Error::last_os_error();
            drop(stage_dir_fd);
            safe_unlink_if_same_inode(
                dir_fd.as_raw_fd(),
                &cstage_dir,
                stage_dev,
                stage_ino,
                libc::AT_REMOVEDIR,
            );
            return Err(DownloadError::Io(err));
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(part_raw) };
        let mut part_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut part_st) } != 0
            || (part_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || part_st.st_uid != euid
        {
            // Never perform an unchecked unlink when `fstat` failed!
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        let (part_dev, part_ino) = (part_st.st_dev as u64, part_st.st_ino as u64);

        let cleanup_stage = |file: std::fs::File, stage_fd: OwnedFd| {
            drop(file);
            safe_unlink_if_same_inode(stage_fd.as_raw_fd(), &cpart, part_dev, part_ino, 0);
            drop(stage_fd);
            safe_unlink_if_same_inode(
                dir_fd.as_raw_fd(),
                &cstage_dir,
                stage_dev,
                stage_ino,
                libc::AT_REMOVEDIR,
            );
        };

        // Attach OS quarantine / provenance marking BEFORE writing untrusted payload bytes!
        let os_marking = apply_os_marking_fd(file.as_raw_fd(), &sanitized_source_url);
        if os_marking == OsDownloadMarking::Failed
            || (policy.require_os_quarantine && os_marking != OsDownloadMarking::EnforcedQuarantine)
        {
            cleanup_stage(file, stage_dir_fd);
            return Err(DownloadError::QuarantineRequiredFailed);
        }

        let (total, sha256_hex) = match stream_into_file(&mut file, &mut reader, policy.max_bytes) {
            Ok(v) => v,
            Err(e) => {
                cleanup_stage(file, stage_dir_fd);
                return Err(e);
            }
        };

        // Pre-publication identity verification while `file` remains OPEN!
        let mut pre_path_st: libc::stat = unsafe { std::mem::zeroed() };
        let mut pre_fd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                stage_dir_fd.as_raw_fd(),
                cpart.as_ptr(),
                &mut pre_path_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || unsafe { libc::fstat(file.as_raw_fd(), &mut pre_fd_st) } != 0
            || (pre_path_st.st_dev as u64) != part_dev
            || (pre_path_st.st_ino as u64) != part_ino
            || pre_fd_st.st_nlink != 1
            || (pre_fd_st.st_size as u64) != total
        {
            cleanup_stage(file, stage_dir_fd);
            return Err(DownloadError::UnsafeDownloadDirectory);
        }

        // Publish atomically without replacement while keeping `file` OPEN!
        let mut published_name: Option<String> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = match candidate_name(&base_name, attempt) {
                Ok(n) => n,
                Err(e) => {
                    cleanup_stage(file, stage_dir_fd);
                    return Err(e);
                }
            };
            let cname = match CString::new(name.as_str()) {
                Ok(c) => c,
                Err(_) => {
                    cleanup_stage(file, stage_dir_fd);
                    return Err(DownloadError::UnsafeDownloadDirectory);
                }
            };

            #[cfg(target_os = "macos")]
            let rc = unsafe {
                libc::renameatx_np(
                    stage_dir_fd.as_raw_fd(),
                    cpart.as_ptr(),
                    dir_fd.as_raw_fd(),
                    cname.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };

            #[cfg(target_os = "linux")]
            let rc = {
                // Publish directly from the open FD via `/proc/self/fd/<fd>`!
                let proc_fd = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
                let lrc = unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        proc_fd.as_ptr(),
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                };
                if lrc == 0 {
                    safe_unlink_if_same_inode(
                        stage_dir_fd.as_raw_fd(),
                        &cpart,
                        part_dev,
                        part_ino,
                        0,
                    );
                    0
                } else {
                    let le = io::Error::last_os_error();
                    if le.raw_os_error() == Some(libc::EEXIST) {
                        -1
                    } else {
                        // Fallback if `/proc` is unavailable in container/chroot.
                        unsafe {
                            libc::syscall(
                                libc::SYS_renameat2,
                                stage_dir_fd.as_raw_fd() as libc::c_long,
                                cpart.as_ptr(),
                                dir_fd.as_raw_fd() as libc::c_long,
                                cname.as_ptr(),
                                libc::RENAME_NOREPLACE as libc::c_ulong,
                            ) as libc::c_int
                        }
                    }
                }
            };

            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let rc = {
                let lrc = unsafe {
                    libc::linkat(
                        stage_dir_fd.as_raw_fd(),
                        cpart.as_ptr(),
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        0,
                    )
                };
                if lrc == 0 {
                    safe_unlink_if_same_inode(
                        stage_dir_fd.as_raw_fd(),
                        &cpart,
                        part_dev,
                        part_ino,
                        0,
                    );
                }
                lrc
            };

            if rc == 0 {
                // Post-publication identity verification: confirm published name resolves to OUR exact inode!
                let mut post_st: libc::stat = unsafe { std::mem::zeroed() };
                let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        &mut post_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                    || unsafe { libc::fstat(file.as_raw_fd(), &mut fd_st) } != 0
                    || (post_st.st_dev as u64) != part_dev
                    || (post_st.st_ino as u64) != part_ino
                    || fd_st.st_nlink != 1
                    || (fd_st.st_size as u64) != total
                {
                    cleanup_stage(file, stage_dir_fd);
                    return Err(DownloadError::UnsafeDownloadDirectory);
                }
                published_name = Some(name);
                break;
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                cleanup_stage(file, stage_dir_fd);
                return Err(DownloadError::Io(e));
            }
        }

        drop(file);
        if published_name.is_none() {
            safe_unlink_if_same_inode(stage_dir_fd.as_raw_fd(), &cpart, part_dev, part_ino, 0);
        }
        drop(stage_dir_fd);
        safe_unlink_if_same_inode(
            dir_fd.as_raw_fd(),
            &cstage_dir,
            stage_dev,
            stage_ino,
            libc::AT_REMOVEDIR,
        );

        let Some(final_name) = published_name else {
            return Err(DownloadError::FilenameCollisionExhausted);
        };
        let sync_rc = unsafe { libc::fsync(dir_fd.as_raw_fd()) };
        if sync_rc != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINVAL) {
                return Err(DownloadError::Io(e));
            }
        }

        Ok(SavedDownload {
            path: download_dir.join(&final_name),
            sanitized_filename: final_name,
            sanitized_source_url,
            bytes_written: total,
            sha256_hex,
            os_marking,
        })
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lp_file_name: *const u16,
                dw_desired_access: u32,
                dw_share_mode: u32,
                lp_security_attributes: *const c_void,
                dw_creation_disposition: u32,
                dw_flags_and_attributes: u32,
                h_template_file: *mut c_void,
            ) -> *mut c_void;
            fn GetFileInformationByHandle(
                h_file: *mut c_void,
                lp_file_information: *mut win_file::ByHandleFileInformation,
            ) -> i32;
        }

        // Pin `download_dir` without `FILE_SHARE_DELETE` and reject reparse points!
        let mut dir_wide: Vec<u16> = download_dir.as_os_str().encode_wide().collect();
        if dir_wide.contains(&0) {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        dir_wide.push(0);
        let dir_raw = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                0x0001, // FILE_LIST_DIRECTORY
                win_file::FILE_SHARE_READ | win_file::FILE_SHARE_WRITE,
                core::ptr::null(),
                3, // OPEN_EXISTING
                0x0200_0000 | win_file::FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if dir_raw == win_file::INVALID_HANDLE_VALUE {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        let _dir_handle = unsafe { OwnedHandle::from_raw_handle(dir_raw as RawHandle) };
        let mut dir_info = win_file::ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(dir_raw, &mut dir_info) } == 0
            || (dir_info.dw_file_attributes & win_file::FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (dir_info.dw_file_attributes & win_file::FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }

        // Create private `.part` file with `dwShareMode = 0` so NO concurrent process can read,
        // write, rename, delete, or substitute the payload stream while open!
        let part_path = download_dir.join(format!(".rb-dl-{}.part", &nonce.as_str()[..16]));
        let mut file = win_file::create_new_file(
            &part_path,
            win_file::GENERIC_READ | win_file::GENERIC_WRITE | win_file::DELETE,
            0,
        )?;
        let part_info = match win_file::query_file_info(&file) {
            Ok(i) => i,
            Err(e) => {
                let _ = win_file::mark_delete_on_close(&file);
                return Err(DownloadError::Io(e));
            }
        };
        if (part_info.dw_file_attributes & win_file::FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (part_info.dw_file_attributes & win_file::FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            let _ = win_file::mark_delete_on_close(&file);
            return Err(DownloadError::UnsafeDownloadDirectory);
        }

        // Attach `:Zone.Identifier` ADS BEFORE writing untrusted payload bytes, verifying identical
        // NTFS `(volume_serial, file_index)` and keeping `ads_guard` OPEN with `DELETE` access and
        // `FILE_SHARE_DELETE` only (denying all concurrent ADS reads/writes; NTFS requires
        // `FILE_SHARE_DELETE` while our primary `file` handle owns `DELETE`, so we additionally
        // perform point-in-time `FileStandardInfo.DeletePending == 0` checks both before and after
        // atomic rename and fail closed if concurrent ADS deletion is detected).
        let mut ads_os = part_path.as_os_str().to_os_string();
        ads_os.push(":Zone.Identifier");
        let ads_path = PathBuf::from(ads_os);
        let mut ads_guard: Option<std::fs::File> = None;
        let os_marking = match win_file::create_new_file(
            &ads_path,
            win_file::GENERIC_READ | win_file::GENERIC_WRITE | win_file::DELETE,
            win_file::FILE_SHARE_DELETE,
        ) {
            Ok(mut ads_f) => match win_file::query_file_info(&ads_f) {
                Ok(ads_info)
                    if (ads_info.dw_file_attributes & win_file::FILE_ATTRIBUTE_REPARSE_POINT)
                        == 0
                        && ads_info.dw_volume_serial_number
                            == part_info.dw_volume_serial_number
                        && ads_info.n_file_index_high == part_info.n_file_index_high
                        && ads_info.n_file_index_low == part_info.n_file_index_low =>
                {
                    let content =
                        format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={sanitized_source_url}\r\n");
                    if ads_f
                        .write_all(content.as_bytes())
                        .and_then(|()| ads_f.sync_all())
                        .is_ok()
                    {
                        ads_guard = Some(ads_f);
                        OsDownloadMarking::EnforcedQuarantine
                    } else {
                        OsDownloadMarking::Failed
                    }
                }
                _ => OsDownloadMarking::Failed,
            },
            Err(e) if e.raw_os_error() == Some(1) || e.raw_os_error() == Some(50) => {
                OsDownloadMarking::UnsupportedFilesystem
            }
            Err(_) => OsDownloadMarking::Failed,
        };

        if os_marking == OsDownloadMarking::Failed
            || (policy.require_os_quarantine && os_marking != OsDownloadMarking::EnforcedQuarantine)
        {
            let _ = win_file::mark_delete_on_close(&file);
            return Err(DownloadError::QuarantineRequiredFailed);
        }

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; STREAM_BUF_BYTES];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = win_file::mark_delete_on_close(&file);
                    return Err(DownloadError::Io(e));
                }
            };
            total = total.saturating_add(n as u64);
            if total > policy.max_bytes {
                let _ = win_file::mark_delete_on_close(&file);
                return Err(DownloadError::QuotaExceeded(policy.max_bytes));
            }
            if let Err(e) = file.write_all(&buf[..n]) {
                let _ = win_file::mark_delete_on_close(&file);
                return Err(DownloadError::Io(e));
            }
            hasher.update(&buf[..n]);
        }
        if let Err(e) = file.sync_all() {
            let _ = win_file::mark_delete_on_close(&file);
            return Err(DownloadError::Io(e));
        }

        // Pre-publication check: fail closed and discard staged file if any concurrent process
        // marked `:Zone.Identifier` for deletion while streaming!
        if let Some(ref ads_f) = ads_guard {
            match win_file::is_delete_pending(ads_f) {
                Ok(false) => {}
                Ok(true) | Err(_) => {
                    let _ = win_file::clear_delete_on_close(ads_f);
                    let _ = file.set_len(0);
                    let _ = win_file::mark_delete_on_close(&file);
                    return Err(DownloadError::QuarantineRequiredFailed);
                }
            }
        }

        // Publish atomically WITHOUT closing `file` via handle-bound `SetFileInformationByHandle`!
        let mut published: Option<(String, PathBuf)> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = match candidate_name(&base_name, attempt) {
                Ok(n) => n,
                Err(e) => {
                    let _ = win_file::mark_delete_on_close(&file);
                    return Err(e);
                }
            };
            let candidate_path = download_dir.join(&name);
            match win_file::rename_open_handle(&file, &candidate_path, false) {
                Ok(()) => {
                    published = Some((name, candidate_path));
                    break;
                }
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        || matches!(
                            e.raw_os_error(),
                            Some(win_file::ERROR_ALREADY_EXISTS | win_file::ERROR_FILE_EXISTS)
                        ) =>
                {
                    continue;
                }
                Err(e) => {
                    let _ = win_file::mark_delete_on_close(&file);
                    return Err(DownloadError::Io(e));
                }
            }
        }
        let Some((final_name, final_path)) = published else {
            let _ = win_file::mark_delete_on_close(&file);
            return Err(DownloadError::FilenameCollisionExhausted);
        };

        // Post-publication check while `ads_guard` is STILL open: verify `:Zone.Identifier` was
        // NOT marked `DeletePending` during rename. On detection (or query failure), run verified
        // handle-bound disposal with zero-byte truncation & eviction recovery if disposal fails!
        if let Some(ref ads_f) = ads_guard {
            match win_file::is_delete_pending(ads_f) {
                Ok(false) => {}
                Ok(true) | Err(_) => {
                    dispose_published_windows_handle_with_recovery(
                        &file,
                        ads_f,
                        download_dir,
                        &nonce.as_str()[..16],
                        win_file::mark_delete_on_close,
                    )?;
                    return Err(DownloadError::QuarantineRequiredFailed);
                }
            }
        }

        Ok(SavedDownload {
            path: final_path,
            sanitized_filename: final_name,
            sanitized_source_url,
            bytes_written: total,
            sha256_hex: hex::encode(hasher.finalize()),
            os_marking,
        })
    }

    #[cfg(not(any(unix, windows)))]
    {
        let md = fs::symlink_metadata(download_dir)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        let os_marking = OsDownloadMarking::UnsupportedFilesystem;
        if policy.require_os_quarantine {
            return Err(DownloadError::QuarantineRequiredFailed);
        }
        let part_path = download_dir.join(format!(".rb-dl-{}.part", &nonce.as_str()[..16]));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; STREAM_BUF_BYTES];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(file);
                    let _ = fs::remove_file(&part_path);
                    return Err(DownloadError::Io(e));
                }
            };
            total = total.saturating_add(n as u64);
            if total > policy.max_bytes {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(DownloadError::QuotaExceeded(policy.max_bytes));
            }
            if let Err(e) = file.write_all(&buf[..n]) {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(DownloadError::Io(e));
            }
            hasher.update(&buf[..n]);
        }
        if let Err(e) = file.sync_all() {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(DownloadError::Io(e));
        }
        drop(file);
        let mut published: Option<(String, PathBuf)> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = match candidate_name(&base_name, attempt) {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&part_path);
                    return Err(e);
                }
            };
            let candidate_path = download_dir.join(&name);
            match fs::hard_link(&part_path, &candidate_path) {
                Ok(()) => {
                    published = Some((name, candidate_path));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    let _ = fs::remove_file(&part_path);
                    return Err(DownloadError::Io(e));
                }
            }
        }
        let _ = fs::remove_file(&part_path);
        let Some((final_name, final_path)) = published else {
            return Err(DownloadError::FilenameCollisionExhausted);
        };
        Ok(SavedDownload {
            path: final_path,
            sanitized_filename: final_name,
            sanitized_source_url,
            bytes_written: total,
            sha256_hex: hex::encode(hasher.finalize()),
            os_marking,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_rtlo_invisible_chars_traversal_win32_reserved_and_suffix_budget() {
        // Classic RTLO + Word Joiner (U+2060) + Soft Hyphen (U+00AD) stripped!
        let rtlo = sanitize_download_filename("invoice_\u{202E}\u{2060}\u{00AD}gpj.exe");
        assert_eq!(rtlo, "invoice_gpj.exe");
        assert!(!rtlo.contains('\u{202E}'));
        assert!(!rtlo.contains('\u{2060}'));

        // Path traversal stripped to leaf
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_download_filename("..\\..\\evil.bat"), "evil.bat");

        // Windows reserved device names including superscripts, trailing space before dot,
        // AND post-truncation reserved-stem reconstruction (m2)!
        assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("CON .txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("CON .a.txt"), "_CON .a.txt");
        let trunc_reserved = format!("CON{}x.txt", " ".repeat(220));
        let sanitized_trunc = sanitize_download_filename(&trunc_reserved);
        assert_eq!(sanitized_trunc, "_CON.txt");
        assert_eq!(
            sanitize_download_filename("COM\u{00B9}.log"),
            "_COM\u{00B9}.log"
        );
        assert_eq!(sanitize_download_filename("LPT\u{00B3}"), "_LPT\u{00B3}");
        assert_eq!(sanitize_download_filename("nul"), "_nul");
        assert_eq!(sanitize_download_filename("..."), "download.bin");

        // Collision suffix budget strictly stays <= MAX_FILENAME_BYTES even at attempt 999 (m3)!
        let long_raw = format!("{}.pdf", "a".repeat(250));
        let sanitized = sanitize_download_filename(&long_raw);
        let cand_999 = candidate_name(&sanitized, 999).unwrap();
        assert!(
            cand_999.len() <= MAX_FILENAME_BYTES,
            "expected <= {MAX_FILENAME_BYTES}, got {}",
            cand_999.len()
        );

        // Invalid source URL error NEVER leaks raw URL credentials (M8)!
        let err = validate_and_sanitize_source_url("ftp://user:superpass@evil.example/a?k=tok99")
            .unwrap_err();
        assert!(!err.to_string().contains("superpass"));
        assert!(!err.to_string().contains("tok99"));
    }

    #[test]
    fn saves_staged_non_overwriting_quarantined_download_with_quota_and_macos_xattr() {
        let tmp = tempfile::tempdir().unwrap();
        let d1 = save_quarantined_download(
            tmp.path(),
            "report\u{202E}.pdf",
            "https://files.example/r.pdf?token=secret123",
            io::Cursor::new(b"hello-download"),
            1024,
        )
        .unwrap();
        assert_eq!(d1.sanitized_filename, "report.pdf");
        assert!(!d1.sanitized_source_url.contains("secret123"));
        assert_eq!(d1.bytes_written, 14);

        // Second save with same name MUST NOT overwrite first!
        let d2 = save_quarantined_download(
            tmp.path(),
            "report.pdf",
            "https://files.example/r2.pdf",
            io::Cursor::new(b"second-file"),
            1024,
        )
        .unwrap();
        assert_eq!(d2.sanitized_filename, "report (1).pdf");
        assert_eq!(std::fs::read(&d1.path).unwrap(), b"hello-download");
        assert_eq!(std::fs::read(&d2.path).unwrap(), b"second-file");

        // Quota exceeded unlinks private staging file & staging dir and never publishes final file!
        let err = save_quarantined_download(
            tmp.path(),
            "huge.bin",
            "https://files.example/huge.bin",
            io::Cursor::new(vec![0xABu8; 2048]),
            512,
        )
        .unwrap_err();
        assert!(matches!(err, DownloadError::QuotaExceeded(512)));
        assert!(!tmp.path().join("huge.bin").exists());
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|n| n.starts_with(".rb-dl")));

        // On macOS, positively verify `EnforcedQuarantine` + `com.apple.quarantine` xattr!
        #[cfg(target_os = "macos")]
        {
            assert_eq!(d1.os_marking, OsDownloadMarking::EnforcedQuarantine);
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let cpath = CString::new(d1.path.as_os_str().as_bytes()).unwrap();
            let cattr = CString::new("com.apple.quarantine").unwrap();
            let mut val = [0u8; 128];
            let len = unsafe {
                libc::getxattr(
                    cpath.as_ptr(),
                    cattr.as_ptr(),
                    val.as_mut_ptr().cast::<libc::c_void>(),
                    val.len(),
                    0,
                    libc::XATTR_NOFOLLOW,
                )
            };
            assert!(len > 0, "expected com.apple.quarantine xattr on macOS");
            let s = std::str::from_utf8(&val[..len as usize]).unwrap();
            assert!(
                s.contains("RustBrowser"),
                "unexpected quarantine xattr: {s}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_staged_download_blocks_concurrent_payload_and_ads_writes_through_publication() {
        struct ConcurrentTamperReader {
            dir: PathBuf,
            data: io::Cursor<Vec<u8>>,
            checked: bool,
        }

        impl Read for ConcurrentTamperReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.checked {
                    self.checked = true;
                    let part_path = std::fs::read_dir(&self.dir)?
                        .filter_map(Result::ok)
                        .map(|e| e.path())
                        .find(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with(".rb-dl-") && n.ends_with(".part"))
                        })
                        .expect("expected active .rb-dl-*.part staging file mid-stream");

                    // 1. Concurrent write to staged payload stream MUST be denied!
                    assert!(
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(&part_path)
                            .is_err(),
                        "concurrent write to staged payload stream must fail with sharing violation"
                    );

                    // 2. Concurrent write to `:Zone.Identifier` ADS MUST be denied!
                    let mut ads_os = part_path.as_os_str().to_os_string();
                    ads_os.push(":Zone.Identifier");
                    let ads_path = PathBuf::from(ads_os);
                    assert!(
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(&ads_path)
                            .is_err(),
                        "concurrent write to staged Zone.Identifier ADS must fail with sharing violation"
                    );
                }
                self.data.read(buf)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let reader = ConcurrentTamperReader {
            dir: tmp.path().to_path_buf(),
            data: io::Cursor::new(b"windows-quarantined-payload".to_vec()),
            checked: false,
        };
        let saved = save_quarantined_download(
            tmp.path(),
            "installer.exe",
            "https://files.example/installer.exe?token=secret99",
            reader,
            4096,
        )
        .unwrap();
        assert_eq!(saved.os_marking, OsDownloadMarking::EnforcedQuarantine);
        assert_eq!(
            std::fs::read(&saved.path).unwrap(),
            b"windows-quarantined-payload"
        );
        // Positively verify `:Zone.Identifier` ADS survived atomic handle rename!
        let mut ads_os = saved.path.as_os_str().to_os_string();
        ads_os.push(":Zone.Identifier");
        let ads_content = std::fs::read_to_string(PathBuf::from(ads_os)).unwrap();
        assert!(ads_content.contains("ZoneId=3"));
        assert!(!ads_content.contains("secret99"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_staged_download_fails_closed_if_ads_marked_for_deletion() {
        struct AdsDeleteTamperReader {
            dir: PathBuf,
            data: io::Cursor<Vec<u8>>,
            deleted: bool,
        }

        impl Read for AdsDeleteTamperReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.deleted {
                    self.deleted = true;
                    let part_path = std::fs::read_dir(&self.dir)?
                        .filter_map(Result::ok)
                        .map(|e| e.path())
                        .find(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with(".rb-dl-") && n.ends_with(".part"))
                        })
                        .expect("expected active .rb-dl-*.part staging file mid-stream");
                    let mut ads_os = part_path.as_os_str().to_os_string();
                    ads_os.push(":Zone.Identifier");
                    // Attempt to delete the staged `:Zone.Identifier` stream mid-stream!
                    let _ = std::fs::remove_file(PathBuf::from(ads_os));
                }
                self.data.read(buf)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let reader = AdsDeleteTamperReader {
            dir: tmp.path().to_path_buf(),
            data: io::Cursor::new(b"should-never-publish".to_vec()),
            deleted: false,
        };
        let err = save_quarantined_download(
            tmp.path(),
            "victim.exe",
            "https://files.example/victim.exe",
            reader,
            4096,
        )
        .unwrap_err();
        assert!(
            matches!(err, DownloadError::QuarantineRequiredFailed),
            "expected QuarantineRequiredFailed when ADS marked DeletePending, got {err:?}"
        );
        // Final file MUST NOT be published and `.part` MUST be cleaned up!
        assert!(!tmp.path().join("victim.exe").exists());
        let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected no leftover staged files after fail-closed abort"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_post_rename_cleanup_failure_truncates_and_evicts_published_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let published_path = tmp.path().join("published.exe");
        let mut file = win_file::create_new_file(
            &published_path,
            win_file::GENERIC_READ | win_file::GENERIC_WRITE | win_file::DELETE,
            0,
        )
        .unwrap();
        file.write_all(b"untrusted-published-payload").unwrap();
        file.sync_all().unwrap();

        let mut ads_os = published_path.as_os_str().to_os_string();
        ads_os.push(":Zone.Identifier");
        let ads_path = PathBuf::from(ads_os);
        let mut ads_f = win_file::create_new_file(
            &ads_path,
            win_file::GENERIC_READ | win_file::GENERIC_WRITE | win_file::DELETE,
            win_file::FILE_SHARE_DELETE,
        )
        .unwrap();
        ads_f.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        ads_f.sync_all().unwrap();

        // Simulate concurrent deletion marking ADS `DeletePending` right after rename.
        let _ = std::fs::remove_file(&ads_path);
        assert!(win_file::is_delete_pending(&ads_f).unwrap());

        // Inject a primary `FileDispositionInfo` failure to exercise the handle-bound recovery path!
        dispose_published_windows_handle_with_recovery(
            &file,
            &ads_f,
            tmp.path(),
            "deadbeef01234567",
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated FileDispositionInfo failure",
                ))
            },
        )
        .unwrap();

        // Recovery must have evicted `published.exe` BEFORE handle closure, truncated payload to
        // 0 bytes, and marked the evicted file handle for deletion on close!
        assert!(!published_path.exists());
        assert_eq!(file.metadata().unwrap().len(), 0);
        assert!(win_file::is_delete_pending(&file).unwrap());
        drop(ads_f);
        drop(file);

        // Published filename MUST NOT exist and directory must be clean after handles close!
        assert!(!published_path.exists());
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
    }
}
