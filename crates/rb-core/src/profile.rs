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
    #[error("refusing to delete across a mount point or device boundary: {0}")]
    MountBoundary(String),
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

    /// `Ok(true)` if a real (non-reparse) directory directly under `root` carries the file
    /// identity `(dev, ino)`, i.e. the original directory survives under another name. Any
    /// enumeration/open error other than an entry vanishing is propagated (fail closed).
    pub(super) fn identity_present_under(
        root: &Path,
        dev: u64,
        ino: u64,
    ) -> Result<bool, ProfileError> {
        let entries = std::fs::read_dir(root).map_err(|e| ProfileError::Io(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| ProfileError::Io(e.to_string()))?;
            let Ok(ft) = entry.file_type() else {
                return Err(ProfileError::PathBoundaryViolation);
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            if let Some((_h, d, i)) = open_pinned_dir(&entry.path())?
                && d == dev
                && i == ino
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // `st_dev`/`st_ino` widths differ per platform
mod unix_rm {
    //! fd-relative, symlink-free recursive removal primitives.
    use super::ProfileError;
    use std::ffi::{CStr, CString};
    use std::os::fd::{FromRawFd, OwnedFd};

    const MAX_DEPTH: usize = 256;

    /// Decides whether descending into a child directory would cross a filesystem boundary.
    /// Same-device bind mounts keep `st_dev`, so the device comparison is only the first check; the
    /// platform check (mountinfo on Linux, `fstatfs` fsid elsewhere) covers the rest.
    pub(super) struct MountGuard {
        /// Injectable device check: `(child_dev, root_dev) -> crosses`.
        dev_crosses: fn(u64, u64) -> bool,
        #[cfg(not(target_os = "linux"))]
        root_fsid: (i32, i32),
        /// Mount id of the *manager root* descriptor (Linux fallback for descriptors that were
        /// not opened with openat2). Every descendant, the profile directory included, is
        /// compared against it, so the root -> profile crossing is covered as well.
        #[cfg(target_os = "linux")]
        root_mnt: Option<u64>,
    }

    fn default_dev_crosses(child: u64, root: u64) -> bool {
        child != root
    }

    /// Extracts the `mnt_id:` value from the contents of `/proc/<pid>/fdinfo/<fd>`.
    ///
    /// The mount id of an *open file description* is fixed for the lifetime of the descriptor, so
    /// comparing ids of two already-open directory descriptors identifies a mount crossing (bind
    /// mounts included) without re-resolving any path.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn parse_fdinfo_mnt_id(fdinfo: &[u8]) -> Option<u64> {
        for line in fdinfo.split(|b| *b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"mnt_id:") {
                let text = std::str::from_utf8(rest).ok()?.trim();
                return text.parse::<u64>().ok();
            }
        }
        None
    }

    /// Mount id of the already-open descriptor `fd`; fails closed when it cannot be determined.
    #[cfg(target_os = "linux")]
    fn mnt_id_of(fd: libc::c_int) -> Result<u64, ProfileError> {
        let data = std::fs::read(format!("/proc/self/fdinfo/{fd}"))
            .map_err(|e| ProfileError::MountBoundary(format!("cannot read fd mount id: {e}")))?;
        parse_fdinfo_mnt_id(&data)
            .ok_or_else(|| ProfileError::MountBoundary("fd mount id unavailable".into()))
    }

    /// Pure decision for the no-openat2 fallback: the child must provably share the root's mount.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn same_mount_or_refuse(
        root_mnt: Option<u64>,
        child_mnt: Result<u64, ProfileError>,
    ) -> Result<(), ProfileError> {
        let child_mnt = child_mnt?;
        match root_mnt {
            Some(root) if root == child_mnt => Ok(()),
            Some(_) => {
                tracing_log("mount point");
                Err(ProfileError::MountBoundary(
                    "directory is on another mount (mount id differs from root)".into(),
                ))
            }
            None => Err(ProfileError::MountBoundary(
                "root mount id unavailable".into(),
            )),
        }
    }

    /// 0 = unknown, 1 = openat2 works (kernel-atomic RESOLVE_NO_XDEV), 2 = unavailable.
    #[cfg(target_os = "linux")]
    static OPENAT2_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    #[cfg(target_os = "linux")]
    const SYS_OPENAT2: libc::c_long = 437;
    #[cfg(target_os = "linux")]
    const RESOLVE_NO_XDEV: u64 = 0x01;
    #[cfg(target_os = "linux")]
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    #[cfg(target_os = "linux")]
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;

    /// `openat2` refusing mount crossings and symlinks atomically in the kernel.
    /// `Ok(None)` means openat2 is unavailable (caller falls back).
    #[cfg(target_os = "linux")]
    fn openat2_dir(parent: libc::c_int, name: &CStr) -> Result<Option<libc::c_int>, ProfileError> {
        use std::sync::atomic::Ordering::Relaxed;
        if OPENAT2_STATE.load(Relaxed) == 2 {
            return Ok(None);
        }
        let how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        let fd = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                parent as libc::c_long,
                name.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            OPENAT2_STATE.store(1, Relaxed);
            return Ok(Some(fd as libc::c_int));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EINVAL)
                if OPENAT2_STATE.load(Relaxed) != 1 =>
            {
                OPENAT2_STATE.store(2, Relaxed);
                Ok(None)
            }
            Some(libc::EXDEV) => {
                tracing_log("mount point");
                Err(ProfileError::MountBoundary(
                    "directory is on another mount (openat2 RESOLVE_NO_XDEV)".into(),
                ))
            }
            Some(libc::ENOENT) => Ok(Some(-1)),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(ProfileError::PathBoundaryViolation),
            _ => Err(io_err()),
        }
    }

    impl MountGuard {
        pub(super) fn new(root_fd: libc::c_int) -> Result<Self, ProfileError> {
            Self::with_dev_check(root_fd, default_dev_crosses)
        }

        pub(super) fn with_dev_check(
            root_fd: libc::c_int,
            dev_crosses: fn(u64, u64) -> bool,
        ) -> Result<Self, ProfileError> {
            #[cfg(target_os = "linux")]
            {
                // Read from the already-open descriptor; `None` makes the fallback fail closed.
                Ok(Self {
                    dev_crosses,
                    root_mnt: mnt_id_of(root_fd).ok(),
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let fsid = fsid_of(root_fd)?;
                Ok(Self {
                    dev_crosses,
                    root_fsid: fsid,
                })
            }
        }

        /// Test hook: a guard whose recorded root mount id is forced.
        #[cfg(all(test, target_os = "linux"))]
        pub(super) fn with_root_mnt_for_test(root_mnt: Option<u64>) -> Self {
            Self {
                dev_crosses: default_dev_crosses,
                root_mnt,
            }
        }

        /// `Err(MountBoundary)` when `child` (already opened, `child_dev` from its fstat) is on
        /// another device or is itself a mount point.
        ///
        /// `via_openat2` is the per-call result of the open that produced `child`: only a
        /// descriptor the kernel opened with `RESOLVE_NO_XDEV` is exempt from the mount-id
        /// comparison. Nothing is inferred from global state.
        pub(super) fn check(
            &self,
            child: libc::c_int,
            child_dev: u64,
            root_dev: u64,
            via_openat2: bool,
        ) -> Result<(), ProfileError> {
            if (self.dev_crosses)(child_dev, root_dev) {
                tracing_log("device boundary");
                return Err(ProfileError::MountBoundary(
                    "device differs from root".into(),
                ));
            }
            #[cfg(target_os = "linux")]
            {
                // This very descriptor was opened by openat2 + RESOLVE_NO_XDEV: the kernel already
                // refused any mount crossing atomically.
                if via_openat2 {
                    return Ok(());
                }
                // Fallback: compare the mount id of the already-open child descriptor with the
                // root's. No path is re-resolved, so a concurrent rename/mount cannot race it.
                same_mount_or_refuse(self.root_mnt, mnt_id_of(child))?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = via_openat2;
                if fsid_of(child)? != self.root_fsid {
                    tracing_log("filesystem id");
                    return Err(ProfileError::MountBoundary(
                        "filesystem differs from root".into(),
                    ));
                }
            }
            Ok(())
        }
    }

    fn tracing_log(what: &str) {
        // Non-panicking: `eprintln!` panics on a broken stderr, which must not abort a delete.
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "rb-core: refusing recursive delete across {what}"
        );
    }

    #[cfg(not(target_os = "linux"))]
    fn fsid_of(fd: libc::c_int) -> Result<(i32, i32), ProfileError> {
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd, &mut sfs) } != 0 {
            return Err(io_err());
        }
        // SAFETY-free reinterpretation: fsid_t is two 32-bit ints on the supported unixes.
        let raw: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };
        Ok((raw[0], raw[1]))
    }

    fn io_err() -> ProfileError {
        ProfileError::Io(std::io::Error::last_os_error().to_string())
    }

    /// A directory descriptor together with how *this* open was performed.
    pub(super) struct OpenedDir {
        pub(super) fd: OwnedFd,
        /// `true` only when this descriptor came from `openat2` with `RESOLVE_NO_XDEV`; every
        /// other descriptor must pass the [`MountGuard`] mount-id comparison.
        pub(super) via_openat2: bool,
    }

    /// `openat(parent, name, O_DIRECTORY|O_NOFOLLOW)`; `Ok(None)` when absent, boundary violation
    /// when the entry is a symlink or not a directory.
    pub(super) fn open_dir_at(
        parent: libc::c_int,
        name: &CStr,
    ) -> Result<Option<OpenedDir>, ProfileError> {
        open_dir_at_with(parent, name, true)
    }

    /// As [`open_dir_at`]; `try_openat2 == false` forces the plain-`openat` fallback (tests).
    pub(super) fn open_dir_at_with(
        parent: libc::c_int,
        name: &CStr,
        try_openat2: bool,
    ) -> Result<Option<OpenedDir>, ProfileError> {
        #[cfg(target_os = "linux")]
        if try_openat2 {
            match openat2_dir(parent, name)? {
                Some(-1) => return Ok(None),
                Some(fd) => {
                    return Ok(Some(OpenedDir {
                        fd: unsafe { OwnedFd::from_raw_fd(fd) },
                        via_openat2: true,
                    }));
                }
                None => {}
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = try_openat2;
        Ok(openat_plain(parent, name)?.map(|fd| OpenedDir {
            fd,
            via_openat2: false,
        }))
    }

    /// Opens the (absolute) private root: ordinary resolution of the path itself, but the final
    /// component must be a real directory (`O_NOFOLLOW|O_DIRECTORY`). `Ok(None)` when absent.
    /// The caller verifies `(dev, ino, uid)` of the result; children are then opened *relative to
    /// this descriptor* with [`open_dir_at`] (`RESOLVE_NO_XDEV` applies only there, never to the
    /// absolute path, whose ancestors may legitimately sit on other mounts).
    pub(super) fn open_root_dir(path: &CStr) -> Result<Option<OwnedFd>, ProfileError> {
        openat_plain(libc::AT_FDCWD, path)
    }

    fn openat_plain(parent: libc::c_int, name: &CStr) -> Result<Option<OwnedFd>, ProfileError> {
        let fd = unsafe {
            libc::openat(
                parent,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(ProfileError::PathBoundaryViolation),
            _ => Err(io_err()),
        }
    }

    pub(super) fn fstat(fd: libc::c_int) -> Result<libc::stat, ProfileError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io_err());
        }
        Ok(st)
    }

    pub(super) fn fstatat_nofollow(
        dir: libc::c_int,
        name: &CStr,
    ) -> Result<Option<libc::stat>, ProfileError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ENOENT) => Ok(None),
                _ => Err(io_err()),
            };
        }
        Ok(Some(st))
    }

    fn list_names(dir: libc::c_int) -> Result<Vec<CString>, ProfileError> {
        let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io_err());
        }
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let e = io_err();
            unsafe { libc::close(dup) };
            return Err(e);
        }
        let mut out = Vec::new();
        let mut read_err = None;
        loop {
            // A null return is EOF only if errno stayed 0; otherwise it is a read error and the
            // listing is incomplete (so the directory must NOT be treated as emptied).
            clear_errno();
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                if let Some(code) = std::io::Error::last_os_error().raw_os_error()
                    && code != 0
                {
                    read_err = Some(ProfileError::Io(
                        std::io::Error::from_raw_os_error(code).to_string(),
                    ));
                }
                break;
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let b = name.to_bytes();
            if b != b"." && b != b".." {
                out.push(name.to_owned());
            }
        }
        let close_rc = unsafe { libc::closedir(dirp) };
        if let Some(e) = read_err {
            return Err(e);
        }
        if close_rc != 0 {
            return Err(io_err());
        }
        Ok(out)
    }

    fn clear_errno() {
        // SAFETY: the errno location is a valid thread-local `c_int`.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "emscripten"))]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        unsafe {
            *libc::__error() = 0;
        }
        #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
        unsafe {
            *libc::__errno() = 0;
        }
    }

    /// Remove everything inside the verified directory `dir` using only `*at` calls relative to it.
    /// Symlinks are unlinked, never followed; subdirectories are re-opened with `O_NOFOLLOW` and
    /// must stay on device `root_dev`.
    pub(super) fn remove_contents(
        dir: libc::c_int,
        root_dev: u64,
        guard: &MountGuard,
        depth: usize,
    ) -> Result<(), ProfileError> {
        if depth > MAX_DEPTH {
            return Err(ProfileError::Io("profile tree too deep".into()));
        }
        for name in list_names(dir)? {
            let Some(st) = fstatat_nofollow(dir, &name)? else {
                continue;
            };
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                let Some(opened) = open_dir_at(dir, &name)? else {
                    continue;
                };
                let via_openat2 = opened.via_openat2;
                let child = opened.fd;
                let cst = fstat(std::os::fd::AsRawFd::as_raw_fd(&child))?;
                guard.check(
                    std::os::fd::AsRawFd::as_raw_fd(&child),
                    cst.st_dev as u64,
                    root_dev,
                    via_openat2,
                )?;
                if (cst.st_dev as u64) != root_dev
                    || (cst.st_dev as u64) != (st.st_dev as u64)
                    || (cst.st_ino as u64) != (st.st_ino as u64)
                {
                    return Err(ProfileError::PathBoundaryViolation);
                }
                remove_contents(
                    std::os::fd::AsRawFd::as_raw_fd(&child),
                    root_dev,
                    guard,
                    depth + 1,
                )?;
                drop(child);
                if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::ENOENT) {
                        return Err(ProfileError::Io(e.to_string()));
                    }
                }
            } else if unsafe { libc::unlinkat(dir, name.as_ptr(), 0) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(ProfileError::Io(e.to_string()));
                }
            }
        }
        Ok(())
    }
}

/// Descriptor pinning the *opened profile directory* recorded at creation. Holding it lets the
/// destroy/confirm paths tell "the directory was deleted" from "the directory was renamed away
/// (inside or outside the root) and its contents survive", which a by-name lookup cannot.
/// Equality deliberately ignores the descriptor; identity is compared via `(dev, ino)`.
#[cfg(unix)]
#[derive(Debug, Clone, Default)]
struct DirPin(Option<std::sync::Arc<std::os::fd::OwnedFd>>);

#[cfg(unix)]
impl PartialEq for DirPin {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[cfg(unix)]
impl Eq for DirPin {}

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
    /// `(dev, ino)` of the private root this handle was created under; a manager whose root has
    /// a different identity (e.g. after root replacement) must not claim the handle.
    #[serde(skip)]
    root_dev: u64,
    #[serde(skip)]
    root_ino: u64,
    #[cfg(unix)]
    #[serde(skip)]
    pin: DirPin,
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

    /// Opens the verified directory descriptor and keeps it as this handle's identity pin.
    #[cfg(unix)]
    fn with_pin(mut self) -> Result<Self, ProfileError> {
        let fd = self.open_verified_dir_fd()?;
        self.pin = DirPin(Some(std::sync::Arc::new(fd)));
        Ok(self)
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

#[cfg(unix)]
enum RootState {
    /// The private root path still names the original directory (descriptor opened just now).
    Intact(std::os::fd::OwnedFd),
    /// The original root was removed; nothing of it (or its profiles) survives.
    Removed,
}

pub struct ProfileManager {
    root: PathBuf,
    #[cfg(any(unix, windows))]
    root_dev: u64,
    #[cfg(any(unix, windows))]
    root_ino: u64,
    /// Descriptor pinning the *original* private root. It lets the destroy path tell "the root was
    /// deleted" (`st_nlink == 0`) from "the root was renamed away / replaced", where the
    /// original profile may still exist.
    #[cfg(unix)]
    root_pin: std::os::fd::OwnedFd,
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
        let canonical_c = CString::new(canonical.as_os_str().as_bytes())
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        let root_pin =
            unix_rm::open_root_dir(&canonical_c)?.ok_or(ProfileError::PathBoundaryViolation)?;
        let pst = unix_rm::fstat(std::os::fd::AsRawFd::as_raw_fd(&root_pin))?;
        if (pst.st_dev as u64) != meta.dev() || (pst.st_ino as u64) != meta.ino() {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(Self {
            root: canonical,
            root_dev: meta.dev(),
            root_ino: meta.ino(),
            root_pin,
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

        let (dev, ino) = unsafe {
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
            libc::close(root_fd);
            if dir_fd < 0 {
                return Err(ProfileError::PathBoundaryViolation);
            }

            let mut dir_st: libc::stat = std::mem::zeroed();
            if libc::fstat(dir_fd, &mut dir_st) != 0
                || (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || dir_st.st_uid != euid
            {
                libc::close(dir_fd);
                return Err(ProfileError::PathBoundaryViolation);
            }
            if libc::fchmod(dir_fd, 0o700) != 0 {
                libc::close(dir_fd);
                return Err(ProfileError::Io(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            libc::close(dir_fd);
            (dir_st.st_dev as u64, dir_st.st_ino as u64)
        };

        let expected_path = self.root.join(&folder);
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: expected_path,
            dev,
            ino,
            root_dev: self.root_dev,
            root_ino: self.root_ino,
            pin: DirPin::default(),
        }
        .with_pin()?;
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
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        fs::create_dir_all(&dir).map_err(|e| ProfileError::Io(e.to_string()))?;
        let Some((_dir_h, dev, ino)) = win_dir::open_pinned_dir(&dir)? else {
            return Err(ProfileError::PathBoundaryViolation);
        };
        let canon = fs::canonicalize(&dir).map_err(|e| ProfileError::Io(e.to_string()))?;
        if !canon.starts_with(&self.root) || canon == self.root {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let handle = ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev,
            ino,
            root_dev: self.root_dev,
            root_ino: self.root_ino,
        };
        handle.verify_directory_identity()?;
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
        fs::create_dir_all(&dir).map_err(|e| ProfileError::Io(e.to_string()))?;
        let canon = fs::canonicalize(&dir).map_err(|e| ProfileError::Io(e.to_string()))?;
        if !canon.starts_with(&self.root) || canon == self.root {
            return Err(ProfileError::PathBoundaryViolation);
        }
        Ok(ProfileHandle {
            kind,
            id: id.to_ascii_lowercase(),
            data_dir: canon,
            dev: 0,
            ino: 0,
            root_dev: 0,
            root_ino: 0,
        })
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
            root_dev: root_st.st_dev as u64,
            root_ino: root_st.st_ino as u64,
            pin: DirPin::default(),
        }
        .with_pin()?;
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
        let Some((_root_h, rdev, rino)) = win_dir::open_pinned_dir(root_path)? else {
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
            root_dev: rdev,
            root_ino: rino,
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
            root_dev: 0,
            root_ino: 0,
        }))
    }

    /// Race-safe destruction of an ephemeral profile directory (Unix).
    ///
    /// The directory is opened relative to the identity-verified manager root with
    /// `O_DIRECTORY | O_NOFOLLOW`, `fstat`-checked (type, owner, `(dev, ino)`) against the identity
    /// recorded at creation, and its contents are then removed strictly through that verified
    /// descriptor (`openat`/`unlinkat`, never following symlinks, never crossing devices). A
    /// replaced directory, a symlink swap, or an ownership change is refused with
    /// [`ProfileError::PathBoundaryViolation`] and NOTHING is deleted, so the caller keeps its
    /// registry entry.
    ///
    /// Residual assumption: the manager root is a private (`0700`, owner-only) directory, so no other
    /// principal can race entries inside it. Even so, the only operation addressed by *name* after
    /// verification is the final `rmdir` of the (by then empty) directory, which is re-checked by
    /// `(dev, ino)` immediately before and can never remove a non-empty or symlinked target.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)] // `st_dev`/`st_ino` widths differ per platform
    pub fn destroy_ephemeral(&self, handle: &ProfileHandle) -> Result<(), ProfileError> {
        self.destroy_ephemeral_with(handle, None)
    }

    /// Re-validates the private root *by path, now*, against the identity pinned at creation.
    ///
    /// * path resolves to the original directory (owner, `(dev, ino)`) -> [`RootState::Intact`];
    /// * path is absent and the pinned original has been removed (`st_nlink == 0`)
    ///   -> [`RootState::Removed`] (nothing of it can survive);
    /// * path is absent but the original still exists (renamed away), or it now resolves to a
    ///   different directory -> `Err(PathBoundaryViolation)`: neither deletion nor absence of a
    ///   profile can be claimed.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn check_root(&self) -> Result<RootState, ProfileError> {
        use std::os::fd::AsRawFd;
        let root_c = CString::new(self.root.as_os_str().as_bytes())
            .map_err(|_| ProfileError::PathBoundaryViolation)?;
        let euid = unsafe { libc::geteuid() };
        match unix_rm::open_root_dir(&root_c)? {
            Some(fd) => {
                let st = unix_rm::fstat(fd.as_raw_fd())?;
                if st.st_uid != euid
                    || (st.st_dev as u64) != self.root_dev
                    || (st.st_ino as u64) != self.root_ino
                {
                    return Err(ProfileError::PathBoundaryViolation);
                }
                Ok(RootState::Intact(fd))
            }
            None => {
                let pinned = unix_rm::fstat(self.root_pin.as_raw_fd())?;
                if pinned.st_nlink == 0 {
                    Ok(RootState::Removed)
                } else {
                    Err(ProfileError::PathBoundaryViolation)
                }
            }
        }
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn destroy_ephemeral_with(
        &self,
        handle: &ProfileHandle,
        dev_check: Option<fn(u64, u64) -> bool>,
    ) -> Result<(), ProfileError> {
        use std::os::fd::AsRawFd;
        if handle.kind != ProfileKind::Ephemeral {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let folder = Self::folder_name(handle.kind, &handle.id);
        if !self.owns(handle)
            || handle.data_dir.file_name().and_then(|n| n.to_str()) != Some(folder.as_str())
        {
            return Err(ProfileError::PathBoundaryViolation);
        }
        let folder_c =
            CString::new(folder.as_bytes()).map_err(|_| ProfileError::PathBoundaryViolation)?;
        let euid = unsafe { libc::geteuid() };

        let root_fd = match self.check_root()? {
            RootState::Intact(fd) => fd,
            // The original private root is verifiably gone => nothing left to destroy.
            RootState::Removed => return Ok(()),
        };
        let rst = unix_rm::fstat(root_fd.as_raw_fd())?;
        // The guard is anchored at the *manager root*: the root -> profile crossing and every
        // descended directory are compared against it (openat2 per call, else mount ids).
        let guard = match dev_check {
            Some(f) => unix_rm::MountGuard::with_dev_check(root_fd.as_raw_fd(), f)?,
            None => unix_rm::MountGuard::new(root_fd.as_raw_fd())?,
        };
        let Some(opened) = unix_rm::open_dir_at(root_fd.as_raw_fd(), &folder_c)? else {
            // The name is absent. That only means "nothing to destroy" if the *pinned original*
            // directory is provably removed; if it was renamed away (inside or outside the root)
            // its contents survive and this must fail so the caller keeps its retry tracking.
            if Self::pin_proves_removed(handle) {
                drop(root_fd);
                return self.check_root().map(|_| ());
            }
            return Err(ProfileError::PathBoundaryViolation);
        };
        {
            let dir_fd = opened.fd;
            let dst = unix_rm::fstat(dir_fd.as_raw_fd())?;
            if (dst.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || dst.st_uid != euid
                || (dst.st_dev as u64) != handle.dev
                || (dst.st_ino as u64) != handle.ino
            {
                return Err(ProfileError::PathBoundaryViolation);
            }
            guard.check(
                dir_fd.as_raw_fd(),
                dst.st_dev as u64,
                rst.st_dev as u64,
                opened.via_openat2,
            )?;
            unix_rm::remove_contents(dir_fd.as_raw_fd(), rst.st_dev as u64, &guard, 0)?;
            drop(dir_fd);

            // Final unlink by name: re-check identity, and `AT_REMOVEDIR` only ever removes an
            // empty directory (never follows or removes a symlink).
            match unix_rm::fstatat_nofollow(root_fd.as_raw_fd(), &folder_c)? {
                None => {
                    // Contents were removed but the directory vanished by name before our
                    // `rmdir`: only accept it if the pinned original is provably removed.
                    if !Self::pin_proves_removed(handle) {
                        return Err(ProfileError::PathBoundaryViolation);
                    }
                }
                Some(st)
                    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                        && (st.st_dev as u64) == handle.dev
                        && (st.st_ino as u64) == handle.ino =>
                {
                    let rc = unsafe {
                        libc::unlinkat(root_fd.as_raw_fd(), folder_c.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    if rc != 0 {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() != Some(libc::ENOENT) {
                            return Err(ProfileError::Io(e.to_string()));
                        }
                    }
                }
                Some(_) => return Err(ProfileError::PathBoundaryViolation),
            }
        }
        drop(root_fd);
        // Verification time: the path must still be the same private root we operated on. If it
        // was renamed away or replaced meanwhile, the deletion above happened in a directory that
        // is no longer where the caller (and its registry) expects it, so it cannot be reported
        // as success; the caller keeps its retry tracking.
        self.check_root().map(|_| ())
    }

    /// `true` only if the directory pinned when `handle` was created provably no longer exists
    /// (i.e. it was deleted, not renamed): a missing pin, an identity mismatch, or any inability
    /// to prove removal is `false` (fail closed).
    ///
    /// * Linux: a removed directory has `st_nlink == 0` on the pinned descriptor.
    /// * macOS: `st_nlink` is unreliable, but `F_GETPATH` follows renames, so the pinned
    ///   descriptor must still resolve to the recorded path (or the path be gone).
    /// * Other unixes: cannot be proven, so `false`.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn pin_proves_removed(handle: &ProfileHandle) -> bool {
        use std::os::fd::AsRawFd;
        let Some(pin) = handle.pin.0.as_ref() else {
            return false;
        };
        let Ok(st) = unix_rm::fstat(pin.as_raw_fd()) else {
            return false;
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || (st.st_dev as u64) != handle.dev
            || (st.st_ino as u64) != handle.ino
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            st.st_nlink == 0
        }
        #[cfg(target_os = "macos")]
        {
            let mut buf = [0 as libc::c_char; libc::PATH_MAX as usize];
            if unsafe { libc::fcntl(pin.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
                return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
            }
            let cur = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
            cur.to_bytes() == handle.data_dir.as_os_str().as_bytes()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = st;
            false
        }
    }

    /// Destroys `handle` and verifies, in the same pass, that it is gone: success requires both a
    /// successful [`Self::destroy_ephemeral`] and a fresh identity-checked confirmation that the
    /// profile folder is absent from the *original* private root ([`Self::confirm_gone`]).
    pub fn destroy_and_verify(&self, handle: &ProfileHandle) -> bool {
        self.destroy_ephemeral(handle).is_ok() && self.confirm_gone(handle)
    }

    /// `true` only if the profile folder is verifiably absent from the original private root:
    /// the root path is re-resolved *now* and compared by `(dev, ino)` with the pinned identity.
    /// A renamed/replaced root (original profile possibly alive) or any error is `false`.
    #[cfg(unix)]
    pub fn confirm_gone(&self, handle: &ProfileHandle) -> bool {
        use std::os::fd::AsRawFd;
        if !self.owns(handle) {
            return false;
        }
        let Some(name) = handle.data_dir.file_name() else {
            return false;
        };
        let Ok(folder_c) = CString::new(name.as_bytes()) else {
            return false;
        };
        match self.check_root() {
            Ok(RootState::Removed) => true,
            Ok(RootState::Intact(fd)) => {
                matches!(
                    unix_rm::fstatat_nofollow(fd.as_raw_fd(), &folder_c),
                    Ok(None)
                ) && Self::pin_proves_removed(handle)
            }
            Err(_) => false,
        }
    }

    /// Windows: absence by path alone cannot distinguish deletion from a rename. Success requires
    /// the manager root to still be the original directory (volume serial + file index), the
    /// profile path to be absent, and no directory directly under the root to carry the
    /// profile's recorded `(volume serial, file index)` identity. Any error is `false`.
    #[cfg(windows)]
    pub fn confirm_gone(&self, handle: &ProfileHandle) -> bool {
        self.windows_absence_proven(handle).unwrap_or(false)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn confirm_gone(&self, handle: &ProfileHandle) -> bool {
        self.owns(handle) && Self::is_verifiably_gone(handle)
    }

    /// Re-validates the private root against the identity recorded at manager creation.
    #[cfg(windows)]
    fn windows_check_root(&self) -> Result<(), ProfileError> {
        match win_dir::open_pinned_dir(&self.root)? {
            Some((_h, dev, ino)) if dev == self.root_dev && ino == self.root_ino => Ok(()),
            _ => Err(ProfileError::PathBoundaryViolation),
        }
    }

    /// `Ok(true)` only if the profile directory is provably deleted (not renamed): see
    /// [`Self::confirm_gone`].
    #[cfg(windows)]
    fn windows_absence_proven(&self, handle: &ProfileHandle) -> Result<bool, ProfileError> {
        if !self.owns(handle) {
            return Ok(false);
        }
        self.windows_check_root()?;
        match fs::symlink_metadata(&handle.data_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Ok(false),
        }
        Ok(!win_dir::identity_present_under(
            &self.root, handle.dev, handle.ino,
        )?)
    }

    #[cfg(not(unix))]
    pub fn destroy_ephemeral(&self, handle: &ProfileHandle) -> Result<(), ProfileError> {
        if handle.kind != ProfileKind::Ephemeral || !self.owns(handle) {
            return Err(ProfileError::PathBoundaryViolation);
        }
        match fs::symlink_metadata(&handle.data_dir) {
            // Absent by path: only "nothing left to destroy" if it was not merely renamed away.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(windows)]
                {
                    return if self.windows_absence_proven(handle)? {
                        Ok(())
                    } else {
                        Err(ProfileError::PathBoundaryViolation)
                    };
                }
                #[cfg(not(windows))]
                return Ok(());
            }
            // Inaccessible (permission, I/O): cannot claim the directory is gone.
            Err(e) => return Err(ProfileError::Io(e.to_string())),
            Ok(_) => {}
        }
        #[cfg(windows)]
        self.windows_check_root()?;
        handle.verify_directory_identity()?;
        match fs::remove_dir_all(&handle.data_dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ProfileError::Io(e.to_string())),
        }
    }

    /// `true` if `handle`'s directory lives directly under this manager's root *and* the handle
    /// was created under the same root identity (`(dev, ino)`): after a root replacement a new
    /// manager at the same path must not claim another manager's handles.
    pub fn owns(&self, handle: &ProfileHandle) -> bool {
        if handle.data_dir.parent() != Some(self.root.as_path()) {
            return false;
        }
        #[cfg(any(unix, windows))]
        {
            handle.root_dev == self.root_dev && handle.root_ino == self.root_ino
        }
        #[cfg(not(any(unix, windows)))]
        {
            true
        }
    }

    /// `true` only if the handle's directory is verifiably absent (`NotFound`); any other
    /// metadata error (e.g. permission denied) is NOT treated as absent.
    ///
    /// Path-only: it cannot tell a deleted private root from one renamed away, so deletion
    /// verification must use [`ProfileManager::confirm_gone`] / [`ProfileManager::destroy_and_verify`].
    pub fn is_verifiably_gone(handle: &ProfileHandle) -> bool {
        matches!(
            fs::symlink_metadata(&handle.data_dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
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

    #[cfg(unix)]
    fn ephemeral(mgr: &ProfileManager, id: &str) -> ProfileHandle {
        let h = mgr.open_or_create(ProfileKind::Ephemeral, id).unwrap();
        std::fs::create_dir_all(h.data_dir().join("a/b")).unwrap();
        std::fs::write(h.data_dir().join("a/b/f"), b"x").unwrap();
        h
    }

    #[cfg(unix)]
    #[test]
    fn destroy_ephemeral_removes_tree_without_following_inner_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"k").unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let h = ephemeral(&mgr, "ok1");
        std::os::unix::fs::symlink(outside.path(), h.data_dir().join("a/link")).unwrap();
        mgr.destroy_ephemeral(&h).unwrap();
        assert!(ProfileManager::is_verifiably_gone(&h));
        assert!(outside.path().join("keep").exists());
        // Idempotent when already gone.
        mgr.destroy_ephemeral(&h).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn destroy_ephemeral_refuses_symlink_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"k").unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let h = ephemeral(&mgr, "swap1");
        let moved = tmp.path().join("moved");
        std::fs::rename(h.data_dir(), &moved).unwrap();
        std::os::unix::fs::symlink(outside.path(), h.data_dir()).unwrap();
        assert_eq!(
            mgr.destroy_ephemeral(&h),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(outside.path().join("keep").exists());
        assert!(
            std::fs::symlink_metadata(h.data_dir())
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(moved.join("a/b/f").exists());
    }

    #[cfg(unix)]
    #[test]
    fn destroy_ephemeral_refuses_replaced_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let h = ephemeral(&mgr, "repl1");
        let moved = tmp.path().join("moved");
        std::fs::rename(h.data_dir(), &moved).unwrap();
        std::fs::create_dir(h.data_dir()).unwrap();
        std::fs::write(h.data_dir().join("unrelated"), b"u").unwrap();
        assert_eq!(
            mgr.destroy_ephemeral(&h),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(h.data_dir().join("unrelated").exists());
        assert!(moved.join("a/b/f").exists());
    }

    #[cfg(unix)]
    #[test]
    fn destroy_ephemeral_refuses_non_ephemeral_and_foreign_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "x").unwrap();
        assert!(mgr.destroy_ephemeral(&agent).is_err());
        assert!(agent.data_dir().exists());
        let other = ProfileManager::new(tmp.path().join("root2")).unwrap();
        let h = ephemeral(&other, "foreign");
        assert!(mgr.destroy_ephemeral(&h).is_err());
        assert!(h.data_dir().exists());
    }

    #[cfg(unix)]
    #[test]
    fn destroy_ephemeral_refuses_simulated_device_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let h = ephemeral(&mgr, "xdev1");
        let err = mgr
            .destroy_ephemeral_with(&h, Some(|_child, _root| true))
            .unwrap_err();
        assert!(matches!(err, ProfileError::MountBoundary(_)));
        // The mount-crossing subtree is untouched and the profile stays in place.
        assert!(h.data_dir().join("a/b/f").exists());
        // With the real check the same profile is removable.
        mgr.destroy_ephemeral(&h).unwrap();
        assert!(!h.data_dir().exists());
    }

    #[cfg(unix)]
    #[test]
    fn fdinfo_mount_id_parsing_is_strict() {
        let ok = b"pos:\t0\nflags:\t02000000\nmnt_id:\t47\nino:\t5\n";
        assert_eq!(unix_rm::parse_fdinfo_mnt_id(ok), Some(47));
        assert_eq!(unix_rm::parse_fdinfo_mnt_id(b"pos:\t0\n"), None);
        assert_eq!(unix_rm::parse_fdinfo_mnt_id(b"mnt_id:\tabc\n"), None);
        assert_eq!(unix_rm::parse_fdinfo_mnt_id(b""), None);
    }

    #[cfg(unix)]
    #[test]
    fn mount_fallback_fails_closed_without_provable_same_mount() {
        use unix_rm::same_mount_or_refuse as check;
        assert!(check(Some(7), Ok(7)).is_ok());
        assert!(matches!(
            check(Some(7), Ok(8)),
            Err(ProfileError::MountBoundary(_))
        ));
        assert!(matches!(
            check(None, Ok(7)),
            Err(ProfileError::MountBoundary(_))
        ));
        assert!(matches!(
            check(Some(7), Err(ProfileError::MountBoundary("x".into()))),
            Err(ProfileError::MountBoundary(_))
        ));
    }

    /// Opens `c` below a real root both normally (openat2 where available) and through the forced
    /// plain-`openat` fallback, and runs the guard on each result with its per-call flag.
    #[cfg(unix)]
    #[test]
    fn real_directory_fds_pass_guard_on_openat2_and_forced_fallback_paths() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("c/d")).unwrap();
        let root_c = CString::new(tmp.path().as_os_str().as_bytes()).unwrap();
        let root = unix_rm::open_root_dir(&root_c).unwrap().unwrap();
        let guard = unix_rm::MountGuard::new(root.as_raw_fd()).unwrap();
        let rdev = unix_rm::fstat(root.as_raw_fd()).unwrap().st_dev as u64;
        let name = CString::new("c").unwrap();
        let sub = CString::new("d").unwrap();

        for try_openat2 in [true, false] {
            // root -> profile-like dir, then one descended level.
            let c = unix_rm::open_dir_at_with(root.as_raw_fd(), &name, try_openat2)
                .unwrap()
                .unwrap();
            if !try_openat2 {
                assert!(!c.via_openat2, "forced fallback must report a plain open");
            }
            let cst = unix_rm::fstat(c.fd.as_raw_fd()).unwrap();
            guard
                .check(c.fd.as_raw_fd(), cst.st_dev as u64, rdev, c.via_openat2)
                .unwrap();
            let d = unix_rm::open_dir_at_with(c.fd.as_raw_fd(), &sub, try_openat2)
                .unwrap()
                .unwrap();
            let dst = unix_rm::fstat(d.fd.as_raw_fd()).unwrap();
            guard
                .check(d.fd.as_raw_fd(), dst.st_dev as u64, rdev, d.via_openat2)
                .unwrap();
            // The fallback check is also valid for a descriptor that *was* opened via openat2:
            // forcing `false` makes the guard verify it instead of trusting the kernel.
            guard
                .check(d.fd.as_raw_fd(), dst.st_dev as u64, rdev, false)
                .unwrap();
        }
    }

    /// Fallback verification must refuse a descriptor whose mount differs from the manager root
    /// (the root -> profile crossing included) or whose mount id cannot be proven; a descriptor
    /// opened via openat2 is trusted only because *its own* open said so.
    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_guard_refuses_mismatch_and_unprovable_root_but_not_per_call_openat2() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let root_c = CString::new(tmp.path().as_os_str().as_bytes()).unwrap();
        let fd = unix_rm::open_root_dir(&root_c).unwrap().unwrap();
        let st = unix_rm::fstat(fd.as_raw_fd()).unwrap();
        let dev = st.st_dev as u64;
        // Root mount id forced to something the real fd cannot have.
        let wrong = unix_rm::MountGuard::with_root_mnt_for_test(Some(u64::MAX));
        assert!(matches!(
            wrong.check(fd.as_raw_fd(), dev, dev, false),
            Err(ProfileError::MountBoundary(_))
        ));
        // Unknown root mount id fails closed on the fallback path.
        let unknown = unix_rm::MountGuard::with_root_mnt_for_test(None);
        assert!(matches!(
            unknown.check(fd.as_raw_fd(), dev, dev, false),
            Err(ProfileError::MountBoundary(_))
        ));
        // Only a descriptor flagged as opened by openat2 skips the comparison.
        assert!(wrong.check(fd.as_raw_fd(), dev, dev, true).is_ok());
        // Unreadable child mount id (invalid fd) fails closed.
        assert!(matches!(
            wrong.check(-1, dev, dev, false),
            Err(ProfileError::MountBoundary(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn destroy_refuses_when_private_root_is_renamed_away_and_keeps_original() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let mgr = ProfileManager::new(&root).unwrap();
        let h = ephemeral(&mgr, "mv1");
        let moved = tmp.path().join("moved-root");
        std::fs::rename(&root, &moved).unwrap();
        // Path-only absence is misleading: the original profile survives in the moved root.
        assert!(ProfileManager::is_verifiably_gone(&h));
        assert!(!mgr.confirm_gone(&h));
        assert_eq!(
            mgr.destroy_ephemeral(&h),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(!mgr.destroy_and_verify(&h));
        assert!(moved.join("ephemeral-mv1/a/b/f").exists());
        // Replacing the path with a different directory is refused too.
        std::fs::create_dir(&root).unwrap();
        assert!(!mgr.confirm_gone(&h));
        assert_eq!(
            mgr.destroy_ephemeral(&h),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(moved.join("ephemeral-mv1/a/b/f").exists());
    }

    #[cfg(unix)]
    #[test]
    fn renaming_the_profile_dir_is_not_deletion_and_keeps_retry_tracking() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let mgr = ProfileManager::new(&root).unwrap();

        // Renamed to another name *inside* the root.
        let h = ephemeral(&mgr, "rn1");
        let moved = root.join("hidden-copy");
        std::fs::rename(h.data_dir(), &moved).unwrap();
        assert!(ProfileManager::is_verifiably_gone(&h));
        assert!(!mgr.confirm_gone(&h));
        assert_eq!(
            mgr.destroy_ephemeral(&h),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(!mgr.destroy_and_verify(&h));
        assert!(moved.join("a/b/f").exists());

        // Renamed *outside* the root.
        let h2 = ephemeral(&mgr, "rn2");
        let outside = tmp.path().join("outside-copy");
        std::fs::rename(h2.data_dir(), &outside).unwrap();
        assert!(!mgr.confirm_gone(&h2));
        assert_eq!(
            mgr.destroy_ephemeral(&h2),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(!mgr.destroy_and_verify(&h2));
        assert!(outside.join("a/b/f").exists());

        // A clone of the handle shares the pin and is refused identically.
        assert!(!mgr.confirm_gone(&h2.clone()));
    }

    #[cfg(unix)]
    #[test]
    fn externally_deleted_profile_dir_is_provably_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("root")).unwrap();
        let h = ephemeral(&mgr, "del1");
        std::fs::remove_dir_all(h.data_dir()).unwrap();
        assert!(mgr.confirm_gone(&h));
        assert!(mgr.destroy_and_verify(&h));
    }

    #[cfg(unix)]
    #[test]
    fn owns_refuses_handles_from_a_replaced_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let a = ProfileManager::new(&root).unwrap();
        let ha = ephemeral(&a, "own1");
        assert!(a.owns(&ha));
        // Replace the root: a brand-new manager at the same path has a different identity.
        let moved = tmp.path().join("old-root");
        std::fs::rename(&root, &moved).unwrap();
        let b = ProfileManager::new(&root).unwrap();
        assert_eq!(ha.data_dir().parent(), Some(b.root.as_path()));
        assert!(!b.owns(&ha));
        assert!(!b.confirm_gone(&ha));
        assert_eq!(
            b.destroy_ephemeral(&ha),
            Err(ProfileError::PathBoundaryViolation)
        );
        assert!(!b.destroy_and_verify(&ha));
        assert!(moved.join("ephemeral-own1/a/b/f").exists());
        let hb = ephemeral(&b, "own2");
        assert!(b.owns(&hb));
        assert!(!a.owns(&hb));
    }

    #[cfg(unix)]
    #[test]
    fn destroy_and_verify_succeeds_normally() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let mgr = ProfileManager::new(&root).unwrap();
        let h = ephemeral(&mgr, "ok2");
        assert!(!mgr.confirm_gone(&h));
        assert!(mgr.destroy_and_verify(&h));
        assert!(mgr.confirm_gone(&h));
    }

    /// Original root deleted outright: nothing can survive, so absence is genuine. Detected via
    /// `st_nlink == 0` on the pinned descriptor (Linux); other unixes fail closed instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn destroy_and_verify_treats_deleted_root_as_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let mgr = ProfileManager::new(&root).unwrap();
        let h = ephemeral(&mgr, "ok3");
        std::fs::remove_dir_all(&root).unwrap();
        assert!(mgr.destroy_and_verify(&h));
        assert!(mgr.confirm_gone(&h));
    }

    #[cfg(unix)]
    #[test]
    fn root_open_allows_symlinked_ancestors_but_refuses_symlinked_root() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(real.join("root")).unwrap();
        std::os::unix::fs::symlink(&real, tmp.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(real.join("root"), tmp.path().join("rootlink")).unwrap();
        let open = |p: std::path::PathBuf| {
            unix_rm::open_root_dir(&CString::new(p.as_os_str().as_bytes()).unwrap())
        };
        // Ancestor symlink: root itself is a real directory, opened normally.
        assert!(open(tmp.path().join("alias/root")).unwrap().is_some());
        // Final-component symlink is refused (O_NOFOLLOW).
        assert!(matches!(
            open(tmp.path().join("rootlink")),
            Err(ProfileError::PathBoundaryViolation)
        ));
        // Absent root is verifiably nothing to destroy.
        assert!(open(tmp.path().join("missing")).unwrap().is_none());
    }
}
