use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempDir};

const SESSION_PREFIX: &str = "session-";

pub(crate) struct EphemeralSessionDir {
    dir: Option<TempDir>,
    lease: Option<File>,
}

impl EphemeralSessionDir {
    pub(crate) fn create(root: &Path) -> io::Result<Self> {
        let parent = private_parent(root)?;
        let cleanup = open_lease(&parent.join(".cleanup.lock"))?;
        cleanup.lock()?;
        reclaim_abandoned_sessions_locked(&parent)?;
        let dir = Builder::new().prefix(SESSION_PREFIX).tempdir_in(&parent)?;
        let lease = open_lease(&dir.path().join(".session.lock"))?;
        lease.try_lock().map_err(io::Error::other)?;
        fs::create_dir(dir.path().join("downloads"))?;
        set_private_permissions(&dir.path().join("downloads"))?;
        drop(cleanup);
        Ok(Self {
            dir: Some(dir),
            lease: Some(lease),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.as_ref().expect("live ephemeral directory").path()
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        let result = self.dir.take().expect("live ephemeral directory").close();
        self.lease.take();
        result
    }
}

impl Drop for EphemeralSessionDir {
    fn drop(&mut self) {
        self.lease.take();
        self.dir.take();
    }
}

fn private_parent(root: &Path) -> io::Result<PathBuf> {
    rb_core::profile::ProfileManager::new(root).map_err(io::Error::other)?;
    let profile_root = fs::canonicalize(root)?;
    let parent = profile_root.join("ephemeral-sessions");
    match fs::symlink_metadata(&parent) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(io::Error::other(
                "ephemeral session parent is not a real directory",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(&parent)?,
        Err(error) => return Err(error),
    }
    set_private_permissions(&parent)?;
    let canonical = fs::canonicalize(&parent)?;
    if canonical.parent() != Some(profile_root.as_path()) {
        return Err(io::Error::other(
            "ephemeral session parent escaped profile root",
        ));
    }
    Ok(canonical)
}

#[cfg(all(feature = "gpui-window", target_os = "macos"))]
pub(crate) fn verify_private_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other(
            "ephemeral staging path is not a real directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || (metadata.mode() & 0o077) != 0 {
            return Err(io::Error::other("ephemeral staging path is not private"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::{fs::MetadataExt, fs::PermissionsExt};
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other(
            "ephemeral path ownership or type check failed",
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_permissions(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other("ephemeral path type check failed"));
    }
    Ok(())
}

#[cfg(unix)]
fn open_lease(path: &Path) -> io::Result<File> {
    use std::{os::unix::fs::OpenOptionsExt, os::unix::fs::PermissionsExt};
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || (metadata.permissions().mode() & 0o077) != 0 {
        return Err(io::Error::other("unsafe ephemeral session lease"));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_lease(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
}

#[cfg(test)]
fn reclaim_abandoned_sessions(parent: &Path) -> io::Result<()> {
    let cleanup = open_lease(&parent.join(".cleanup.lock"))?;
    cleanup.lock()?;
    reclaim_abandoned_sessions_locked(parent)
}

fn reclaim_abandoned_sessions_locked(parent: &Path) -> io::Result<()> {
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(SESSION_PREFIX) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let lease_path = path.join(".session.lock");
        let lease = open_lease(&lease_path)?;
        match lease.try_lock() {
            Ok(()) => {
                drop(lease);
                remove_session_tree(parent, &name)?;
            }
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn remove_session_tree(parent: &Path, name: &std::ffi::OsStr) -> io::Result<()> {
    use std::{
        ffi::{CStr, CString},
        os::{fd::AsRawFd, unix::ffi::OsStrExt},
    };

    unsafe fn remove_contents(fd: libc::c_int) -> io::Result<()> {
        unsafe extern "C" {
            fn fdopendir(fd: libc::c_int) -> *mut libc::DIR;
            fn readdir(dir: *mut libc::DIR) -> *mut libc::dirent;
            fn closedir(dir: *mut libc::DIR) -> libc::c_int;
        }

        let duplicate = unsafe { libc::dup(fd) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        let dir = unsafe { fdopendir(duplicate) };
        if dir.is_null() {
            unsafe { libc::close(duplicate) };
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            loop {
                let entry = unsafe { readdir(dir) };
                if entry.is_null() {
                    break;
                }
                let raw_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                let bytes = raw_name.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                let child = CString::new(bytes)
                    .map_err(|_| io::Error::other("invalid ephemeral directory entry"))?;
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(fd, child.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW)
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    let child_fd = unsafe {
                        libc::openat(
                            fd,
                            child.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if child_fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let child_fd = unsafe { File::from_raw_fd(child_fd) };
                    unsafe { remove_contents(child_fd.as_raw_fd())? };
                    if unsafe { libc::unlinkat(fd, child.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                } else if unsafe { libc::unlinkat(fd, child.as_ptr(), 0) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        })();
        unsafe { closedir(dir) };
        result
    }

    use std::os::fd::FromRawFd;
    let parent_path = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid ephemeral parent path"))?;
    let parent_fd = unsafe {
        libc::open(
            parent_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let parent_dir = unsafe { File::from_raw_fd(parent_fd) };
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::other("invalid ephemeral session directory name"))?;
    let child_fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if child_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let child_fd = unsafe { File::from_raw_fd(child_fd) };
    unsafe { remove_contents(child_fd.as_raw_fd())? };
    drop(child_fd);
    if unsafe { libc::unlinkat(parent_dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn remove_session_tree(parent: &Path, name: &std::ffi::OsStr) -> io::Result<()> {
    let path = parent.join(name);
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }
    fs::remove_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_reclaims_abandoned_sessions_but_preserves_live_leases() {
        let root = tempfile::tempdir().unwrap();
        let live = EphemeralSessionDir::create(root.path()).unwrap();
        let parent = private_parent(root.path()).unwrap();
        let abandoned = Builder::new()
            .prefix(SESSION_PREFIX)
            .tempdir_in(&parent)
            .unwrap();
        fs::write(abandoned.path().join("partial-download"), b"partial").unwrap();
        let abandoned_path = abandoned.keep();

        reclaim_abandoned_sessions(&parent).unwrap();

        assert!(live.path().exists());
        assert!(!abandoned_path.exists());
        live.close().unwrap();
    }
}
