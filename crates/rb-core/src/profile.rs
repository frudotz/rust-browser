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

    #[cfg(not(unix))]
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
    #[cfg(unix)]
    root_dev: u64,
    #[cfg(unix)]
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

    #[cfg(not(unix))]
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
        };
        handle.verify_directory_identity()?;
        Ok(handle)
    }

    #[cfg(not(unix))]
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
        };
        handle.verify_directory_identity()?;
        Ok(Some(handle))
    }

    /// Genuinely read-only lookup for an existing profile without creating directories
    /// or modifying permissions. Returns `Ok(None)` if `root` or the profile directory does not exist.
    #[cfg(not(unix))]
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
