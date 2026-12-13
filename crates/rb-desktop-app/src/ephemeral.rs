#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::{
    ffi::{CStr, CString},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempDir};

const SESSION_PREFIX: &str = "session-";

pub(crate) struct EphemeralSessionDir {
    dir: Option<TempDir>,
    lease: Option<File>,
    #[cfg(unix)]
    parent: Option<File>,
    #[cfg(unix)]
    directory: Option<File>,
}

impl EphemeralSessionDir {
    pub(crate) fn create(root: &Path) -> io::Result<Self> {
        let parent_path = private_parent(root)?;
        #[cfg(unix)]
        let parent = open_directory(&parent_path)?;
        #[cfg(unix)]
        let cleanup = open_at_lease(parent.as_raw_fd(), c".cleanup.lock")?;
        #[cfg(not(unix))]
        let cleanup = open_lease(&parent_path.join(".cleanup.lock"))?;
        cleanup.lock()?;
        #[cfg(unix)]
        reclaim_abandoned_sessions_locked(&parent)?;
        #[cfg(not(unix))]
        reclaim_abandoned_sessions_locked(&parent_path)?;

        let dir = Builder::new()
            .prefix(SESSION_PREFIX)
            .tempdir_in(&parent_path)?;
        #[cfg(unix)]
        let (directory, lease) = {
            let name = dir
                .path()
                .file_name()
                .ok_or_else(|| io::Error::other("ephemeral session has no directory name"))?;
            let name = CString::new(name.as_bytes())
                .map_err(|_| io::Error::other("invalid ephemeral session directory name"))?;
            let directory = open_at_directory(parent.as_raw_fd(), &name)?;
            if unsafe { libc::mkdirat(directory.as_raw_fd(), c"downloads".as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let lease = open_at_lease(directory.as_raw_fd(), c".session.lock")?;
            lease.try_lock().map_err(io::Error::other)?;
            (directory, lease)
        };
        #[cfg(not(unix))]
        let lease = open_lease(&dir.path().join(".session.lock"))?;
        #[cfg(not(unix))]
        lease.try_lock().map_err(io::Error::other)?;
        #[cfg(not(unix))]
        {
            fs::create_dir(dir.path().join("downloads"))?;
            set_private_permissions(&dir.path().join("downloads"))?;
        }
        drop(cleanup);
        Ok(Self {
            dir: Some(dir),
            lease: Some(lease),
            #[cfg(unix)]
            parent: Some(parent),
            #[cfg(unix)]
            directory: Some(directory),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.as_ref().expect("live ephemeral directory").path()
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.remove_while_locked()?;
            let dir = self.dir.take().expect("live ephemeral directory");
            let _ = dir.keep();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let result = self.dir.take().expect("live ephemeral directory").close();
            self.lease.take();
            result
        }
    }

    #[cfg(unix)]
    fn remove_while_locked(&self) -> io::Result<()> {
        let dir = self.dir.as_ref().expect("live ephemeral directory");
        let name = dir
            .path()
            .file_name()
            .ok_or_else(|| io::Error::other("ephemeral session has no directory name"))?;
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::other("invalid ephemeral session directory name"))?;
        let parent = self.parent.as_ref().expect("live ephemeral parent");
        let cleanup = open_at_lease(parent.as_raw_fd(), c".cleanup.lock")?;
        cleanup.lock()?;
        let result = remove_session_tree_locked(
            parent,
            &name,
            self.directory
                .as_ref()
                .expect("live ephemeral directory fd"),
            self.lease.as_ref().expect("live ephemeral lease"),
        );
        drop(cleanup);
        result
    }
}

impl Drop for EphemeralSessionDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.dir.is_some() {
                if let Err(error) = self.remove_while_locked() {
                    eprintln!("failed to remove ephemeral session while locked: {error}");
                }
                if let Some(dir) = self.dir.take() {
                    let _ = dir.keep();
                }
            }
        }
        #[cfg(not(unix))]
        {
            self.lease.take();
            self.dir.take();
        }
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
    #[cfg(unix)]
    {
        let parent = open_directory(parent)?;
        let cleanup = open_at_lease(parent.as_raw_fd(), c".cleanup.lock")?;
        cleanup.lock()?;
        reclaim_abandoned_sessions_locked(&parent)
    }
    #[cfg(not(unix))]
    {
        let cleanup = open_lease(&parent.join(".cleanup.lock"))?;
        cleanup.lock()?;
        reclaim_abandoned_sessions_locked(parent)
    }
}

#[cfg(unix)]
fn reclaim_abandoned_sessions_locked(parent: &File) -> io::Result<()> {
    let parent_fd = parent.as_raw_fd();
    for name in directory_entries(parent_fd)? {
        if !name.as_bytes().starts_with(SESSION_PREFIX.as_bytes()) {
            continue;
        }
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::other("invalid ephemeral session directory name"))?;
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd,
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let kind = metadata.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(io::Error::other(
                "ephemeral session candidate is a symbolic link",
            ));
        }
        if kind != libc::S_IFDIR {
            continue;
        }
        let directory = open_at_directory(parent_fd, &name)?;
        let lease = open_at_lease(directory.as_raw_fd(), c".session.lock")?;
        match lease.try_lock() {
            Ok(()) => remove_session_tree_locked(parent, &name, &directory, &lease)?,
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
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
fn open_directory(path: &Path) -> io::Result<File> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid ephemeral directory path"))?;
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_at_directory(parent_fd: libc::c_int, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_at_lease(parent_fd: libc::c_int, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || (metadata.permissions().mode() & 0o077) != 0
    {
        return Err(io::Error::other("unsafe ephemeral session lease"));
    }
    Ok(file)
}

#[cfg(unix)]
fn directory_entries(fd: libc::c_int) -> io::Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStringExt;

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
    let mut entries = Vec::new();
    loop {
        let entry = unsafe { readdir(dir) };
        if entry.is_null() {
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes != b"." && bytes != b".." {
            entries.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    unsafe { closedir(dir) };
    Ok(entries)
}

#[cfg(unix)]
fn remove_session_tree_locked(
    parent: &File,
    name: &CStr,
    directory: &File,
    lease: &File,
) -> io::Result<()> {
    use std::{
        ffi::{CStr, CString},
        os::fd::AsRawFd,
    };

    unsafe fn remove_contents(fd: libc::c_int, preserve_session_lock: bool) -> io::Result<()> {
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
                if preserve_session_lock && bytes == b".session.lock" {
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
                    unsafe { remove_contents(child_fd.as_raw_fd(), false)? };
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

    if !lease.metadata()?.is_file() {
        return Err(io::Error::other(
            "ephemeral session lease is not a regular file",
        ));
    }
    unsafe { remove_contents(directory.as_raw_fd(), true)? };
    if unsafe { libc::unlinkat(directory.as_raw_fd(), c".session.lock".as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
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

    #[cfg(unix)]
    #[test]
    fn reclamation_rejects_symlinked_session_lock_without_following_it() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let parent = private_parent(root.path()).unwrap();
        let target = tempfile::tempdir().unwrap();
        let target_file = target.path().join("keep");
        fs::write(&target_file, b"outside session").unwrap();
        let session = Builder::new()
            .prefix(SESSION_PREFIX)
            .tempdir_in(&parent)
            .unwrap();
        let session_path = session.keep();
        symlink(&target_file, session_path.join(".session.lock")).unwrap();

        assert!(reclaim_abandoned_sessions(&parent).is_err());
        assert_eq!(fs::read(&target_file).unwrap(), b"outside session");
        assert!(session_path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn reclamation_rejects_symlinked_session_directory_without_following_it() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let parent = private_parent(root.path()).unwrap();
        let target = tempfile::tempdir().unwrap();
        let target_file = target.path().join("keep");
        fs::write(&target_file, b"outside session").unwrap();
        let session_link = parent.join(format!("{SESSION_PREFIX}link"));
        symlink(target.path(), &session_link).unwrap();

        assert!(reclaim_abandoned_sessions(&parent).is_err());
        assert_eq!(fs::read(&target_file).unwrap(), b"outside session");
        assert!(
            fs::symlink_metadata(session_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
