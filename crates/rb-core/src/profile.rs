//! Strict Agent vs. Human vs. Ephemeral Profile Isolation (B1, cross-platform).

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProfileKind {
    Human,
    Agent,
    Ephemeral,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("invalid profile id `{0}`: must be 1..=48 ASCII alphanumeric, `-` or `_`")]
    InvalidId(String),
    #[error(
        "profile path escaped root boundary, contained symlink, or failed ownership/inode check"
    )]
    PathBoundaryViolation,
    #[error(
        "cross-profile access denied: caller ({caller:?}:{caller_id}) cannot access ({target:?}:{target_id})"
    )]
    CrossProfileDenied {
        caller: ProfileKind,
        caller_id: String,
        target: ProfileKind,
        target_id: String,
    },
    #[error("I/O error: {0}")]
    Io(String),
}

#[cfg(windows)]
pub(crate) mod win_dir {
    use super::ProfileError;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(crate) struct FileTime {
        pub(crate) dw_low_date_time: u32,
        pub(crate) dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(crate) struct ByHandleFileInformation {
        pub(crate) dw_file_attributes: u32,
        pub(crate) ft_creation_time: FileTime,
        pub(crate) ft_last_access_time: FileTime,
        pub(crate) ft_last_write_time: FileTime,
        pub(crate) dw_volume_serial_number: u32,
        pub(crate) n_file_size_high: u32,
        pub(crate) n_file_size_low: u32,
        pub(crate) n_number_of_links: u32,
        pub(crate) n_file_index_high: u32,
        pub(crate) n_file_index_low: u32,
    }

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
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    /// Open a directory handle WITHOUT following reparse points and WITHOUT `FILE_SHARE_DELETE`
    /// (preventing concurrent rename/replacement while held), returning `(handle, volume_serial, file_index)`.
    pub(super) fn open_pinned_dir(
        path: &Path,
    ) -> Result<Option<(OwnedHandle, u64, u64)>, ProfileError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(ProfileError::PathBoundaryViolation);
        }
        wide.push(0);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(ProfileError::PathBoundaryViolation);
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
            return Err(ProfileError::PathBoundaryViolation);
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let dev = info.dw_volume_serial_number as u64;
        let ino = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        Ok(Some((handle, dev, ino)))
    }
}

/// Opaque, non-forgeable profile handle (cannot be deserialized from untrusted input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileHandle {
    kind: ProfileKind,
    id: String,
    data_dir: PathBuf,
    #[serde(skip)]
    dev: u64,
    #[serde(skip)]
    ino: u64,
}

impl ProfileHandle {
    pub fn kind(&self) -> ProfileKind {
        self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    #[cfg(unix)]
    pub fn verify_directory_identity(&self) -> Result<(), ProfileError> {
        let _fd = self.open_verified_dir_fd()?;
        Ok(())
    }

    /// Open and pin the profile directory descriptor on Unix (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`)
    /// and verify `fstat` ownership and `(dev, ino)` identity against this handle.
    #[cfg(unix)]
    pub fn open_verified_dir_fd(&self) -> Result<std::os::fd::OwnedFd, ProfileError> {
        use std::os::fd::FromRawFd;
        let cpath = CString::new(self.data_dir.as_os_str().as_bytes())
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        let raw_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let euid = unsafe { libc::geteuid() };
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || st.st_uid != euid
            || (st.st_dev as u64) != self.dev
            || (st.st_ino as u64) != self.ino
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(fd)
    }

    /// Open and pin the profile directory handle on Windows (`FILE_FLAG_OPEN_REPARSE_POINT`,
    /// omitting `FILE_SHARE_DELETE` so the kernel blocks directory rename/deletion while held)
    /// and verify persistent `(dwVolumeSerialNumber, nFileIndex)` identity against this handle.
    #[cfg(windows)]
    pub fn open_verified_dir_handle(
        &self,
    ) -> Result<std::os::windows::io::OwnedHandle, ProfileError> {
        let Some((handle, dev, ino)) = win_dir::open_pinned_dir(&self.data_dir)? else {
            return Err(ProfileError::PathBoundaryViolation);
        };
        if dev != self.dev || ino != self.ino {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(handle)
    }

    #[cfg(windows)]
    pub fn verify_directory_identity(&self) -> Result<(), ProfileError> {
        let _handle = self.open_verified_dir_handle()?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    pub fn verify_directory_identity(&self) -> Result<(), ProfileError> {
        let meta = fs::symlink_metadata(&self.data_dir)
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(())
    }
}

pub struct ProfileManager {
    root: PathBuf,
    #[cfg(any(unix, windows))]
    root_dev: u64,
    #[cfg(any(unix, windows))]
    root_ino: u64,
}

impl ProfileManager {
    #[cfg(unix)]
    pub fn new(root: impl AsRef<Path>) -> Result<Self, ProfileError> {
        use std::os::unix::fs::PermissionsExt;
        let root_path = root.as_ref();
        if let Ok(meta) = fs::symlink_metadata(root_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        fs::create_dir_all(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let canonical = fs::canonicalize(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let meta = fs::symlink_metadata(&canonical).map_err(|e| ProfileError::Io(e.to_string()))?;
        let euid = unsafe { libc::geteuid() };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid {
            return Err(ProfileError::PathBoundaryViolation);
        }
        fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700))
            .map_err(|e| ProfileError::Io(e.to_string()))?;
        Ok(Self {
            root: canonical,
            root_dev: meta.dev(),
            root_ino: meta.ino(),
        })
    }

    #[cfg(windows)]
    pub fn new(root: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let root_path = root.as_ref();
        if let Ok(meta) = fs::symlink_metadata(root_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        fs::create_dir_all(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let canonical = fs::canonicalize(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let Some((_h, root_dev, root_ino)) = win_dir::open_pinned_dir(&canonical)? else {
            return Err(ProfileError::PathBoundaryViolation);
        };
        Ok(Self {
            root: canonical,
            root_dev,
            root_ino,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub fn new(root: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let root_path = root.as_ref();
        if let Ok(meta) = fs::symlink_metadata(root_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        fs::create_dir_all(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let canonical = fs::canonicalize(root_path).map_err(|e| ProfileError::Io(e.to_string()))?;
        Ok(Self { root: canonical })
    }

    pub fn validate_id(id: &str) -> Result<(), ProfileError> {
        if id.is_empty()
            || id.len() > 48
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProfileError::InvalidId(id.to_string()));
        }
        Ok(())
    }

    fn folder_name(kind: ProfileKind, id: &str) -> String {
        let slug = id.to_ascii_lowercase();
        match kind {
            ProfileKind::Human => format!("human-{slug}"),
            ProfileKind::Agent => format!("agent-{slug}"),
            ProfileKind::Ephemeral => format!("ephemeral-{slug}"),
        }
    }

    #[cfg(unix)]
    pub fn open_or_create(
        &self,
        kind: ProfileKind,
        id: &str,
    ) -> Result<ProfileHandle, ProfileError> {
        Self::validate_id(id)?;
        let folder = Self::folder_name(kind, id);
        let root_c = CString::new(self.root.as_os_str().as_bytes())
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        let folder_c =
            CString::new(folder.as_bytes()).map_err(|_| ProfileError::PathBoundaryViolation)?;

        let (dev, ino, created) = unsafe {
            let root_fd = libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if root_fd < 0 {
                return Err(ProfileError::PathBoundaryViolation);
            }
            let mut root_st: libc::stat = std::mem::zeroed();
            let euid = libc::geteuid();
            if libc::fstat(root_fd, &mut root_st) != 0
                || root_st.st_uid != euid
                || (root_st.st_dev as u64) != self.root_dev
                || (root_st.st_ino as u64) != self.root_ino
            {
                libc::close(root_fd);
                return Err(ProfileError::PathBoundaryViolation);
            }

            let mk_rc = libc::mkdirat(root_fd, folder_c.as_ptr(), 0o700);
            let created = mk_rc == 0;
            if mk_rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    libc::close(root_fd);
                    return Err(ProfileError::Io(err.to_string()));
                }
            }

            let dir_fd = libc::openat(
                root_fd,
                folder_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if dir_fd < 0 {
                if created {
                    libc::unlinkat(root_fd, folder_c.as_ptr(), libc::AT_REMOVEDIR);
                }
                libc::close(root_fd);
                return Err(ProfileError::PathBoundaryViolation);
            }

            let mut dir_st: libc::stat = std::mem::zeroed();
            if libc::fstat(dir_fd, &mut dir_st) != 0
                || (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || dir_st.st_uid != euid
            {
                libc::close(dir_fd);
                if created {
                    libc::unlinkat(root_fd, folder_c.as_ptr(), libc::AT_REMOVEDIR);
                }
                libc::close(root_fd);
                return Err(ProfileError::PathBoundaryViolation);
            }
            if libc::fchmod(dir_fd, 0o700) != 0 {
                libc::close(dir_fd);
                if created {
                    libc::unlinkat(root_fd, folder_c.as_ptr(), libc::AT_REMOVEDIR);
                }
                libc::close(root_fd);
                return Err(ProfileError::Io(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            libc::close(dir_fd);
            libc::close(root_fd);
            (dir_st.st_dev as u64, dir_st.st_ino as u64, created)
        };

        let expected_path = self.root.join(&folder);
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: expected_path.clone(),
            dev,
            ino,
        };
        if let Err(error) = handle.verify_directory_identity() {
            if created
                && let Ok(meta) = fs::symlink_metadata(&expected_path)
                && !meta.file_type().is_symlink()
                && meta.dev() == dev
                && meta.ino() == ino
            {
                fs::remove_dir(&expected_path).map_err(|e| ProfileError::Io(e.to_string()))?;
            }
            return Err(error);
        }
        Ok(handle)
    }

    #[cfg(windows)]
    pub fn open_or_create(
        &self,
        kind: ProfileKind,
        id: &str,
    ) -> Result<ProfileHandle, ProfileError> {
        Self::validate_id(id)?;
        // Pin & verify root directory identity while creating/opening profile subdirectory.
        let Some((_root_h, rdev, rino)) = win_dir::open_pinned_dir(&self.root)? else {
            return Err(ProfileError::PathBoundaryViolation);
        };
        if rdev != self.root_dev || rino != self.root_ino {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let folder = Self::folder_name(kind, id);
        let dir = self.root.join(&folder);
        let created = match fs::create_dir(&dir) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(ProfileError::Io(error.to_string())),
        };
        let pinned = match win_dir::open_pinned_dir(&dir) {
            Ok(Some(pinned)) => pinned,
            Ok(None) | Err(_) => {
                if created {
                    let _ = fs::remove_dir(&dir);
                }
                return Err(ProfileError::PathBoundaryViolation);
            }
        };
        let (dir_h, dev, ino) = pinned;
        let canon = match fs::canonicalize(&dir) {
            Ok(canon) => canon,
            Err(error) => {
                drop(dir_h);
                if created {
                    let _ = fs::remove_dir(&dir);
                }
                return Err(ProfileError::Io(error.to_string()));
            }
        };
        if !canon.starts_with(&self.root) || canon == self.root {
            drop(dir_h);
            if created {
                let _ = fs::remove_dir(&dir);
            }
            return Err(ProfileError::PathBoundaryViolation);
        }
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev,
            ino,
        };
        let verification = handle.verify_directory_identity();
        drop(dir_h);
        if let Err(error) = verification {
            let same_directory = created
                && win_dir::open_pinned_dir(&dir).ok().flatten().is_some_and(
                    |(current_handle, current_dev, current_ino)| {
                        drop(current_handle);
                        current_dev == dev && current_ino == ino
                    },
                );
            if same_directory {
                fs::remove_dir(&dir).map_err(|cleanup| ProfileError::Io(cleanup.to_string()))?;
            }
            return Err(error);
        }
        Ok(handle)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn open_or_create(
        &self,
        kind: ProfileKind,
        id: &str,
    ) -> Result<ProfileHandle, ProfileError> {
        Self::validate_id(id)?;
        let folder = Self::folder_name(kind, id);
        let dir = self.root.join(&folder);
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ProfileError::PathBoundaryViolation);
            }
        }
        let created = match fs::create_dir(&dir) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(ProfileError::Io(error.to_string())),
        };
        let canon = match fs::canonicalize(&dir) {
            Ok(canon) => canon,
            Err(error) => {
                if created {
                    let _ = fs::remove_dir(&dir);
                }
                return Err(ProfileError::Io(error.to_string()));
            }
        };
        if !canon.starts_with(&self.root) || canon == self.root {
            if created {
                let _ = fs::remove_dir(&dir);
            }
            return Err(ProfileError::PathBoundaryViolation);
        }
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev: 0,
            ino: 0,
        };
        if let Err(error) = handle.verify_directory_identity() {
            if created {
                let _ = fs::remove_dir(&dir);
            }
            return Err(error);
        }
        Ok(handle)
    }

    /// Genuinely read-only lookup for an existing profile without creating directories,
    /// modifying permissions, or acquiring locks. Returns `Ok(None)` if `root` or the profile
    /// directory does not exist.
    #[cfg(unix)]
    pub fn open_existing_readonly(
        root: impl AsRef<Path>,
        kind: ProfileKind,
        id: &str,
    ) -> Result<Option<ProfileHandle>, ProfileError> {
        Self::validate_id(id)?;
        let root_path = root.as_ref();
        let root_c = CString::new(root_path.as_os_str().as_bytes())
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        let root_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(ProfileError::PathBoundaryViolation);
        }
        let mut root_st: libc::stat = unsafe { std::mem::zeroed() };
        let euid = unsafe { libc::geteuid() };
        if unsafe { libc::fstat(root_fd, &mut root_st) } != 0
            || (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || root_st.st_uid != euid
        {
            unsafe { libc::close(root_fd) };
            return Err(ProfileError::PathBoundaryViolation);
        }

        let folder = Self::folder_name(kind, id);
        let folder_c =
            CString::new(folder.as_bytes()).map_err(|_| ProfileError::PathBoundaryViolation)?;
        let dir_fd = unsafe {
            libc::openat(
                root_fd,
                folder_c.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(root_fd) };
        if dir_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(ProfileError::PathBoundaryViolation);
        }
        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::fstat(dir_fd, &mut dir_st) } == 0
            && (dir_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            && dir_st.st_uid == euid;
        unsafe { libc::close(dir_fd) };
        if !ok {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let canonical_root =
            fs::canonicalize(root_path).map_err(|_| ProfileError::PathBoundaryViolation)?;
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canonical_root.join(&folder),
            dev: dir_st.st_dev as u64,
            ino: dir_st.st_ino as u64,
        };
        handle.verify_directory_identity()?;
        Ok(Some(handle))
    }

    /// Genuinely read-only lookup for an existing profile on Windows without creating directories
    /// or modifying permissions, using reparse-point-safe handle pinning and persistent file IDs.
    #[cfg(windows)]
    pub fn open_existing_readonly(
        root: impl AsRef<Path>,
        kind: ProfileKind,
        id: &str,
    ) -> Result<Option<ProfileHandle>, ProfileError> {
        Self::validate_id(id)?;
        let root_path = root.as_ref();
        let Some((_root_h, _rdev, _rino)) = win_dir::open_pinned_dir(root_path)? else {
            return Ok(None);
        };
        let canonical_root =
            fs::canonicalize(root_path).map_err(|_| ProfileError::PathBoundaryViolation)?;
        let folder = Self::folder_name(kind, id);
        let dir = canonical_root.join(&folder);
        let Some((_dir_h, dev, ino)) = win_dir::open_pinned_dir(&dir)? else {
            return Ok(None);
        };
        let canon = fs::canonicalize(&dir).map_err(|_| ProfileError::PathBoundaryViolation)?;
        if !canon.starts_with(&canonical_root) || canon == canonical_root {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev,
            ino,
        };
        handle.verify_directory_identity()?;
        Ok(Some(handle))
    }

    /// Genuinely read-only lookup for an existing profile without creating directories
    /// or modifying permissions. Returns `Ok(None)` if `root` or the profile directory does not exist.
    #[cfg(not(any(unix, windows)))]
    pub fn open_existing_readonly(
        root: impl AsRef<Path>,
        kind: ProfileKind,
        id: &str,
    ) -> Result<Option<ProfileHandle>, ProfileError> {
        Self::validate_id(id)?;
        let root_path = root.as_ref();
        match fs::symlink_metadata(root_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ProfileError::PathBoundaryViolation);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ProfileError::PathBoundaryViolation),
        }
        let canonical_root =
            fs::canonicalize(root_path).map_err(|_| ProfileError::PathBoundaryViolation)?;
        let folder = Self::folder_name(kind, id);
        let dir = canonical_root.join(&folder);
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ProfileError::PathBoundaryViolation);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ProfileError::PathBoundaryViolation),
        }
        let canon = fs::canonicalize(&dir).map_err(|_| ProfileError::PathBoundaryViolation)?;
        if !canon.starts_with(&canonical_root) || canon == canonical_root {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(Some(ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev: 0,
            ino: 0,
        }))
    }

    pub fn destroy_ephemeral(&self, handle: &ProfileHandle) -> Result<(), ProfileError> {
        if handle.kind != ProfileKind::Ephemeral {
            return Err(ProfileError::PathBoundaryViolation);
        }
        handle.verify_directory_identity()?;
        fs::remove_dir_all(&handle.data_dir).map_err(|e| ProfileError::Io(e.to_string()))
    }

    pub fn authorize_access(
        caller: &ProfileHandle,
        target: &ProfileHandle,
    ) -> Result<(), ProfileError> {
        if caller.kind != target.kind
            || caller.id != target.id
            || caller.data_dir != target.data_dir
            || caller.dev != target.dev
            || caller.ino != target.ino
        {
            return Err(ProfileError::CrossProfileDenied {
                caller: caller.kind,
                caller_id: caller.id.clone(),
                target: target.kind,
                target_id: target.id.clone(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_and_human_profiles_never_collide() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "default").unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "default").unwrap();
        assert_ne!(human.data_dir(), agent.data_dir());
        assert!(ProfileManager::authorize_access(&agent, &human).is_err());
        assert!(ProfileManager::authorize_access(&agent, &agent).is_ok());
    }

    #[test]
    fn rejects_traversal_and_symlinks_with_nofollow() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        assert!(mgr.open_or_create(ProfileKind::Agent, "../etc").is_err());
        assert!(mgr.open_or_create(ProfileKind::Agent, "a/b").is_err());

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), tmp.path().join("agent-evil")).unwrap();
            assert_eq!(
                mgr.open_or_create(ProfileKind::Agent, "evil"),
                Err(ProfileError::PathBoundaryViolation)
            );
        }
    }

    #[test]
    fn open_existing_readonly_has_zero_filesystem_side_effects() {
        let tmp = tempfile::tempdir().unwrap();
        let missing_root = tmp.path().join("does-not-exist");
        assert_eq!(
            ProfileManager::open_existing_readonly(&missing_root, ProfileKind::Human, "alice")
                .unwrap(),
            None
        );
        assert!(!missing_root.exists());

        let mgr = ProfileManager::new(tmp.path()).unwrap();
        assert_eq!(
            ProfileManager::open_existing_readonly(tmp.path(), ProfileKind::Human, "bob").unwrap(),
            None
        );
        assert!(!tmp.path().join("human-bob").exists());

        let created = mgr.open_or_create(ProfileKind::Human, "alice").unwrap();
        let found = ProfileManager::open_existing_readonly(tmp.path(), ProfileKind::Human, "alice")
            .unwrap()
            .expect("existing profile should be found");
        assert_eq!(found, created);
    }
}
