//! Safe download filename sanitizer (RTLO/bidi/format controls, path traversal, Microsoft Win32
//! reserved device names including superscripts, reserved collision-suffix budget) and private
//! staged streaming saver with OS quarantine / provenance marking applied BEFORE atomic
//! no-replace publication:
//! - macOS: `com.apple.quarantine` via `fsetxattr` (`EnforcedQuarantine`)
//! - Windows: `:Zone.Identifier` NTFS Alternate Data Stream (`EnforcedQuarantine`)
//! - Linux: `user.xdg.origin.url` via `fsetxattr` (`ProvenanceOnly`)

use rb_core::crypto::SecretToken;
use rb_core::net_policy::NetworkPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(not(unix))]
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
    #[error("download directory is a symlink or invalid")]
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
    // Strip trailing ASCII spaces/dots per Win32 filename normalization rules before matching.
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

/// Sanitize an untrusted `Content-Disposition` / URL download filename against:
/// - path traversal (`..`, `/`, `\`),
/// - RTLO / Unicode bidi / zero-width / word-joiner (`U+2060`) / soft-hyphen spoofing controls,
/// - ASCII control chars and unsafe shell/filesystem chars (`:`, `*`, `?`, `"`, `<`, `>`, `|`),
/// - Microsoft Win32 reserved device names (`CON`, `NUL`, `COM0..9`, `COM¹/²/³`, `LPT0..9`, `LPT¹/²/³`),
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
            let st = truncate_utf8_bytes(&stem, max_stem).trim_end_matches(['.', ' ']);
            let st = if st.is_empty() { "download" } else { st };
            format!("{st}.{e}")
        }
        None => {
            let st =
                truncate_utf8_bytes(&stem, MAX_BASE_FILENAME_BYTES).trim_end_matches(['.', ' ']);
            if st.is_empty() {
                "download.bin".to_string()
            } else {
                st.to_string()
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
    // Standard macOS LaunchServices quarantine format: flags;hex_timestamp;agent_name;uuid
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

#[cfg(windows)]
fn apply_windows_zone_identifier(part_path: &Path, sanitized_url: &str) -> OsDownloadMarking {
    use std::os::windows::fs::OpenOptionsExt;
    let mut ads = part_path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let content = format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={sanitized_url}\r\n");
    let res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(PathBuf::from(ads))
        .and_then(|mut f| f.write_all(content.as_bytes()).and_then(|()| f.sync_all()));
    match res {
        Ok(()) => OsDownloadMarking::EnforcedQuarantine,
        Err(e) if e.raw_os_error() == Some(1) || e.raw_os_error() == Some(50) => {
            // ERROR_INVALID_FUNCTION (1) or ERROR_NOT_SUPPORTED (50) on non-NTFS volumes (e.g. FAT32)
            OsDownloadMarking::UnsupportedFilesystem
        }
        Err(_) => OsDownloadMarking::Failed,
    }
}

#[cfg(unix)]
fn safe_unlink_part(dir_fd: i32, cpart: &std::ffi::CString, expected_dev: u64, expected_ino: u64) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, cpart.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0
        && (st.st_dev as u64) == expected_dev
        && (st.st_ino as u64) == expected_ino
    {
        unsafe { libc::unlinkat(dir_fd, cpart.as_ptr(), 0) };
    }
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

/// Stream-save an untrusted download into `download_dir` with explicit [`DownloadPolicy`]:
/// 1. Sanitizes filename against RTLO/bidi/traversal/Win32 reserved names with reserved suffix budget.
/// 2. Stages privately in a hidden `0600` `.rb-dl-<nonce>.part` file (never visible at final name).
/// 3. Streams & computes SHA-256 while enforcing `policy.max_bytes` (cleaning up on EVERY error,
///    including `sync_all()` failure, using inode-verified `unlinkat` on Unix).
/// 4. Attaches OS quarantine / provenance metadata BEFORE publication (failing closed & unlinking
///    if marking fails unexpectedly or `policy.require_os_quarantine` is unmet).
/// 5. Publishes atomically without replacement via `linkat` (Unix) or `hard_link` (Windows), then
///    unlinks the private staging entry and `fsync`s the directory on Unix.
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
    let part_name = format!(".rb-dl-{}.part", &nonce.as_str()[..16]);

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

        let cpart =
            CString::new(part_name.as_str()).map_err(|_| DownloadError::UnsafeDownloadDirectory)?;
        let part_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cpart.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if part_raw < 0 {
            return Err(DownloadError::Io(io::Error::last_os_error()));
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(part_raw) };
        let mut part_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut part_st) } != 0 {
            let err = io::Error::last_os_error();
            drop(file);
            unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cpart.as_ptr(), 0) };
            return Err(DownloadError::Io(err));
        }
        let (part_dev, part_ino) = (part_st.st_dev as u64, part_st.st_ino as u64);

        // Attach OS quarantine / provenance marking BEFORE writing untrusted payload bytes!
        let os_marking = apply_os_marking_fd(file.as_raw_fd(), &sanitized_source_url);
        if os_marking == OsDownloadMarking::Failed
            || (policy.require_os_quarantine && os_marking != OsDownloadMarking::EnforcedQuarantine)
        {
            drop(file);
            safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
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
                    drop(file);
                    safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                    return Err(DownloadError::Io(e));
                }
            };
            total = total.saturating_add(n as u64);
            if total > policy.max_bytes {
                drop(file);
                safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                return Err(DownloadError::QuotaExceeded(policy.max_bytes));
            }
            if let Err(e) = file.write_all(&buf[..n]) {
                drop(file);
                safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                return Err(DownloadError::Io(e));
            }
            hasher.update(&buf[..n]);
        }
        if let Err(e) = file.sync_all() {
            drop(file);
            safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
            return Err(DownloadError::Io(e));
        }
        drop(file);

        // Atomically publish without replacement via `linkat`!
        let mut published_name: Option<String> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = match candidate_name(&base_name, attempt) {
                Ok(n) => n,
                Err(e) => {
                    safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                    return Err(e);
                }
            };
            let cname = match CString::new(name.as_str()) {
                Ok(c) => c,
                Err(_) => {
                    safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                    return Err(DownloadError::UnsafeDownloadDirectory);
                }
            };
            let rc = unsafe {
                libc::linkat(
                    dir_fd.as_raw_fd(),
                    cpart.as_ptr(),
                    dir_fd.as_raw_fd(),
                    cname.as_ptr(),
                    0,
                )
            };
            if rc == 0 {
                published_name = Some(name);
                break;
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);
                return Err(DownloadError::Io(e));
            }
        }
        safe_unlink_part(dir_fd.as_raw_fd(), &cpart, part_dev, part_ino);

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
            sha256_hex: hex::encode(hasher.finalize()),
            os_marking,
        })
    }

    #[cfg(not(unix))]
    {
        let md = fs::symlink_metadata(download_dir)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(DownloadError::UnsafeDownloadDirectory);
        }
        let part_path = download_dir.join(&part_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut file = opts.open(&part_path)?;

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

        // Attach `:Zone.Identifier` ADS onto the private `.part` file BEFORE atomic publication!
        #[cfg(windows)]
        let os_marking = apply_windows_zone_identifier(&part_path, &sanitized_source_url);
        #[cfg(not(windows))]
        let os_marking = OsDownloadMarking::UnsupportedFilesystem;

        if os_marking == OsDownloadMarking::Failed
            || (policy.require_os_quarantine && os_marking != OsDownloadMarking::EnforcedQuarantine)
        {
            let _ = fs::remove_file(&part_path);
            return Err(DownloadError::QuarantineRequiredFailed);
        }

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

        // Windows reserved device names including superscripts & trailing space before dot (m2)
        assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("CON .txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("CON .a.txt"), "_CON .a.txt");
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

        // Quota exceeded unlinks private staging file and never publishes final file!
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
        // No leftover `.part` files in directory!
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|n| n.ends_with(".part")));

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
}
