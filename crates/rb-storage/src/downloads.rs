//! Safe download filename sanitizer (RTLO/bidi, path traversal, Windows reserved device names)
//! and descriptor-relative non-overwriting streaming saver with OS quarantine / Mark-of-the-Web
//! metadata (`com.apple.quarantine` via `fsetxattr` on macOS, `user.xdg.origin.url` on Linux,
//! `Zone.Identifier` ADS on Windows).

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
const STREAM_BUF_BYTES: usize = 8192;

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid download source URL `{0}`")]
    InvalidSourceUrl(String),
    #[error("download directory is a symlink or invalid: `{0}`")]
    UnsafeDownloadDirectory(String),
    #[error("download exceeded maximum allowed size ({0} bytes)")]
    QuotaExceeded(u64),
    #[error("could not allocate a unique filename after {MAX_COLLISION_ATTEMPTS} attempts")]
    FilenameCollisionExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDownload {
    pub path: PathBuf,
    pub sanitized_filename: String,
    pub sanitized_source_url: String,
    pub bytes_written: u64,
    pub sha256_hex: String,
    /// True when OS-native quarantine / Mark-of-the-Web metadata was attached to the file.
    pub os_quarantine_applied: bool,
}

fn is_bidi_or_invisible_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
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
/// - RTLO / Unicode bidi extension-spoofing controls (`U+202E` etc.),
/// - ASCII control chars and unsafe shell/filesystem chars (`:`, `*`, `?`, `"`, `<`, `>`, `|`),
/// - Windows reserved device names (`CON`, `NUL`, `COM1`, etc., even with extensions),
/// - hidden leading dots, trailing spaces/dots, and excessive byte length.
pub fn sanitize_download_filename(raw: &str) -> String {
    // Take only the last path segment across both POSIX and Windows separators.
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

    // Strip leading dots/spaces and trailing dots/spaces.
    let trimmed = cleaned
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "download.bin".to_string();
    }

    // Split stem and optional extension (preserving final extension cleanly).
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
    // Neutralize Windows reserved device stems (e.g., `CON.txt` -> `_CON.txt`).
    let first_dot_stem = stem.split('.').next().unwrap_or(&stem);
    if is_windows_reserved_stem(first_dot_stem) {
        stem = format!("_{stem}");
    }

    match ext {
        Some(e) => {
            let max_stem = MAX_FILENAME_BYTES.saturating_sub(e.len() + 1).max(1);
            let st = truncate_utf8_bytes(&stem, max_stem).trim_end_matches(['.', ' ']);
            let st = if st.is_empty() { "download" } else { st };
            format!("{st}.{e}")
        }
        None => {
            let st = truncate_utf8_bytes(&stem, MAX_FILENAME_BYTES).trim_end_matches(['.', ' ']);
            if st.is_empty() {
                "download.bin".to_string()
            } else {
                st.to_string()
            }
        }
    }
}

fn candidate_name(base: &str, attempt: usize) -> String {
    if attempt == 0 {
        return base.to_string();
    }
    match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem} ({attempt}).{ext}")
        }
        _ => format!("{base} ({attempt})"),
    }
}

fn validate_and_sanitize_source_url(raw: &str) -> Result<String, DownloadError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DownloadError::InvalidSourceUrl(raw.to_string()));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| DownloadError::InvalidSourceUrl(raw.to_string()))?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(DownloadError::InvalidSourceUrl(raw.to_string()));
    }
    Ok(NetworkPolicy::default().sanitize_url_for_log(trimmed))
}

#[cfg(target_os = "macos")]
fn apply_os_quarantine_fd(fd: i32, _sanitized_url: &str) -> bool {
    use std::ffi::CString;
    let Ok(attr_name) = CString::new("com.apple.quarantine") else {
        return false;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Standard macOS LaunchServices quarantine format: flags;hex_timestamp;agent_name;uuid
    let val = format!("0083;{ts:08x};RustBrowser;");
    // SAFETY: `fd` is an open file descriptor; `attr_name` is NUL-terminated; `val` buffer valid.
    unsafe {
        libc::fsetxattr(
            fd,
            attr_name.as_ptr(),
            val.as_ptr().cast::<libc::c_void>(),
            val.len(),
            0,
            0,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
fn apply_os_quarantine_fd(fd: i32, sanitized_url: &str) -> bool {
    use std::ffi::CString;
    let Ok(attr_name) = CString::new("user.xdg.origin.url") else {
        return false;
    };
    // SAFETY: `fd` is an open file descriptor; `attr_name` is NUL-terminated; `sanitized_url` valid.
    unsafe {
        libc::fsetxattr(
            fd,
            attr_name.as_ptr(),
            sanitized_url.as_ptr().cast::<libc::c_void>(),
            sanitized_url.len(),
            0,
        ) == 0
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn apply_os_quarantine_fd(_fd: i32, _sanitized_url: &str) -> bool {
    false
}

#[cfg(windows)]
fn apply_windows_zone_identifier(path: &Path, sanitized_url: &str) -> bool {
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let content = format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={sanitized_url}\r\n");
    fs::write(PathBuf::from(ads), content).is_ok()
}

/// Stream-save an untrusted download into `download_dir` with:
/// - RTLO/traversal/reserved-name sanitization,
/// - descriptor-relative `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` non-overwriting creation on Unix,
/// - streaming `max_bytes` quota enforcement (unlinking partial file on violation),
/// - SHA-256 verification and OS-native quarantine / Mark-of-the-Web metadata attachment.
pub fn save_quarantined_download<R: Read>(
    download_dir: &Path,
    suggested_filename: &str,
    source_url: &str,
    mut reader: R,
    max_bytes: u64,
) -> Result<SavedDownload, DownloadError> {
    let sanitized_source_url = validate_and_sanitize_source_url(source_url)?;
    let base_name = sanitize_download_filename(suggested_filename);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let cdir = CString::new(download_dir.as_os_str().as_bytes()).map_err(|_| {
            DownloadError::UnsafeDownloadDirectory(download_dir.display().to_string())
        })?;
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
                return Err(DownloadError::UnsafeDownloadDirectory(
                    download_dir.display().to_string(),
                ));
            }
            return Err(DownloadError::Io(e));
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

        let mut chosen: Option<(String, CString, std::fs::File)> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = candidate_name(&base_name, attempt);
            let cname = CString::new(name.as_str()).map_err(|_| {
                DownloadError::UnsafeDownloadDirectory("NUL in candidate name".into())
            })?;
            let fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd >= 0 {
                let file = unsafe { std::fs::File::from_raw_fd(fd) };
                chosen = Some((name, cname, file));
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(DownloadError::Io(e));
            }
        }
        let Some((final_name, cname, mut file)) = chosen else {
            return Err(DownloadError::FilenameCollisionExhausted);
        };

        // Attach OS quarantine xattr BEFORE writing untrusted payload bytes!
        let quarantine_applied = apply_os_quarantine_fd(file.as_raw_fd(), &sanitized_source_url);

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; STREAM_BUF_BYTES];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(file);
                    unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) };
                    return Err(DownloadError::Io(e));
                }
            };
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                drop(file);
                unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) };
                return Err(DownloadError::QuotaExceeded(max_bytes));
            }
            if let Err(e) = file.write_all(&buf[..n]) {
                drop(file);
                unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) };
                return Err(DownloadError::Io(e));
            }
            hasher.update(&buf[..n]);
        }
        file.sync_all()?;

        Ok(SavedDownload {
            path: download_dir.join(&final_name),
            sanitized_filename: final_name,
            sanitized_source_url,
            bytes_written: total,
            sha256_hex: hex::encode(hasher.finalize()),
            os_quarantine_applied: quarantine_applied,
        })
    }

    #[cfg(not(unix))]
    {
        let md = fs::symlink_metadata(download_dir)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(DownloadError::UnsafeDownloadDirectory(
                download_dir.display().to_string(),
            ));
        }
        let mut chosen: Option<(String, PathBuf, fs::File)> = None;
        for attempt in 0..MAX_COLLISION_ATTEMPTS {
            let name = candidate_name(&base_name, attempt);
            let candidate_path = download_dir.join(&name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate_path)
            {
                Ok(f) => {
                    chosen = Some((name, candidate_path, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(DownloadError::Io(e)),
            }
        }
        let Some((final_name, final_path, mut file)) = chosen else {
            return Err(DownloadError::FilenameCollisionExhausted);
        };

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; STREAM_BUF_BYTES];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(file);
                    let _ = fs::remove_file(&final_path);
                    return Err(DownloadError::Io(e));
                }
            };
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                drop(file);
                let _ = fs::remove_file(&final_path);
                return Err(DownloadError::QuotaExceeded(max_bytes));
            }
            if let Err(e) = file.write_all(&buf[..n]) {
                drop(file);
                let _ = fs::remove_file(&final_path);
                return Err(DownloadError::Io(e));
            }
            hasher.update(&buf[..n]);
        }
        file.sync_all()?;
        drop(file);

        #[cfg(windows)]
        let quarantine_applied = apply_windows_zone_identifier(&final_path, &sanitized_source_url);
        #[cfg(not(windows))]
        let quarantine_applied = false;

        Ok(SavedDownload {
            path: final_path,
            sanitized_filename: final_name,
            sanitized_source_url,
            bytes_written: total,
            sha256_hex: hex::encode(hasher.finalize()),
            os_quarantine_applied: quarantine_applied,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_rtlo_traversal_and_windows_reserved_names() {
        // Classic RTLO spoofing: `invoice_\u{202E}gpj.exe` -> stripped bidi override!
        let rtlo = sanitize_download_filename("invoice_\u{202E}gpj.exe");
        assert_eq!(rtlo, "invoice_gpj.exe");
        assert!(!rtlo.contains('\u{202E}'));

        // Path traversal stripped to leaf
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_download_filename("..\\..\\evil.bat"), "evil.bat");

        // Windows reserved device name neutralized
        assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_download_filename("nul"), "_nul");
        assert_eq!(sanitize_download_filename("..."), "download.bin");
    }

    #[test]
    fn saves_non_overwriting_quarantined_download_with_quota_and_macos_xattr() {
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

        // Quota exceeded unlinks partial file!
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

        // On macOS, positively verify `com.apple.quarantine` xattr is attached!
        #[cfg(target_os = "macos")]
        {
            assert!(d1.os_quarantine_applied);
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
