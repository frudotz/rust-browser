//! The checks around Orbit's agent socket, made by both ends.
//!
//! What keeps other people off the socket is the account: only the person
//! whose Orbit it is may connect. So:
//!
//! - Orbit serves the socket only from a folder that is the person's own and
//!   that nobody else can write to, so no one can put a socket of their own in
//!   its place or move it.
//! - The socket is made readable and writable by its owner only. Connecting
//!   needs write permission, so nobody else can connect.
//! - Orbit asks the kernel who is on the other end of each connection, and
//!   hangs up on anyone who isn't the person. The client asks the same of
//!   Orbit before it sends anything.
//! - One copy of Orbit serves the socket: it holds a lock beside it for as
//!   long as it does, and only the holder removes an old socket.
//!
//! Any program the person runs can connect. That is the point of the switch
//! in Settings, which is off until they turn it on, and of the agent window,
//! which shows whenever an agent is at work.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
};

use crate::protocol::{LOCK_SUFFIX, MAX_SOCKET_PATH as MAX_PATH};

/// Orbit's end: the socket while it serves it. Dropping it removes the
/// socket, if it is still the one this made, and lets go of the lock.
#[derive(Debug)]
pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
    /// The file the lock is held on. Closing it releases the lock.
    _lock: File,
    /// The socket file this made, to tell it from one made since.
    made: (u64, u64),
}

impl Listener {
    /// Serves a socket at `path`, after the checks in the module docs.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if path.as_os_str().len() > MAX_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the socket's path is longer than the {MAX_PATH} bytes macOS allows: {}",
                    path.display()
                ),
            ));
        }
        let folder = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "the socket needs a folder")
        })?;
        check_private_folder(folder)?;
        let mut lock_name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the socket needs a name"))?
            .to_os_string();
        lock_name.push(LOCK_SUFFIX);
        let lock = take_lock(&folder.join(lock_name))?;
        remove_old_socket(path)?;
        let listener = UnixListener::bind(path)?;
        // Made with the process's umask, so most likely 0755: nobody else
        // could connect even before this, since connecting needs write
        // permission. Now nobody else can read its name either.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            _lock: lock,
            made: (metadata.dev(), metadata.ino()),
        })
    }

    /// The next connection, from the person themselves. A connection from
    /// anyone else is hung up on and answered with an error of kind
    /// `PermissionDenied`, so the caller can log it and go on accepting.
    pub fn accept(&self) -> io::Result<UnixStream> {
        let (stream, _) = self.listener.accept()?;
        check_peer_is_me(&stream)?;
        Ok(stream)
    }

    /// The next connection, as [`Listener::accept`] gives it, or `None` once
    /// `stop` has been asked to stop the wait, or dropped. The wait doesn't
    /// depend on the socket's file, so it ends even if the file is gone.
    pub fn accept_until(&self, stop: &Stopped) -> io::Result<Option<UnixStream>> {
        let mut waiting = [
            libc::pollfd {
                fd: stop.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: `waiting` is two pollfds of sockets we own, and poll
            // writes only their `revents`.
            let ready = unsafe { libc::poll(waiting.as_mut_ptr(), 2, -1) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            // A byte from the `Stop`, or its end closed.
            if waiting[0].revents != 0 {
                return Ok(None);
            }
            if waiting[1].revents != 0 {
                return self.accept().map(Some);
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Ends a [`Listener::accept_until`] wait from another thread.
#[derive(Debug)]
pub struct Stop(UnixStream);

/// The waiting thread's end of a [`Stop`].
#[derive(Debug)]
pub struct Stopped(UnixStream);

/// A [`Stop`] and the [`Stopped`] it stops.
pub fn stop_pair() -> io::Result<(Stop, Stopped)> {
    let (stop, stopped) = UnixStream::pair()?;
    Ok((Stop(stop), Stopped(stopped)))
}

impl Stop {
    /// Ends the wait, now and every time after.
    pub fn stop(&self) {
        use std::io::Write;
        // If this fails the other end is gone, and so is the wait.
        (&self.0).write_all(&[1]).ok();
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let still_ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.made);
        if still_ours {
            fs::remove_file(&self.path).ok();
        }
    }
}

/// The client's end: connects to the socket at `path`, and makes sure it is
/// the person's own Orbit on the other end before anything is sent.
pub fn connect(path: &Path) -> io::Result<UnixStream> {
    if path.as_os_str().len() > MAX_PATH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a socket's path can be {MAX_PATH} bytes at most, and this is longer"),
        ));
    }
    let stream = UnixStream::connect(path)?;
    check_peer_is_me(&stream)?;
    Ok(stream)
}

/// Fails unless `folder` is a real folder (not a link to one) owned by this
/// user, which no group or other user can write to.
pub fn check_private_folder(folder: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(folder)?;
    let refuse = |why: &str| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} {why}", folder.display()),
        ))
    };
    if !metadata.file_type().is_dir() {
        return refuse("is not a folder");
    }
    if metadata.uid() != my_uid() {
        return refuse("belongs to someone else");
    }
    if metadata.mode() & 0o022 != 0 {
        return refuse("can be written to by others");
    }
    Ok(())
}

fn take_lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        // Never through a link someone left there.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // SAFETY: flock on a descriptor this function owns.
    let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    if !taken {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another copy of Orbit is serving agents",
        ));
    }
    Ok(file)
}

/// A socket left by a copy that has gone. Only ever a socket: anything else
/// in its place is left alone, and binding then fails.
fn remove_old_socket(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("something that isn't a socket is at {}", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn check_peer_is_me(stream: &UnixStream) -> io::Result<()> {
    let peer = peer_uid(stream)?;
    if peer != my_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("user {peer} is on the other end, not this user"),
        ));
    }
    Ok(())
}

fn my_uid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

/// Who is on the other end of `stream`, as the kernel knows it.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid writes the two ids of a connected socket we own.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
    #[cfg(target_os = "linux")]
    {
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: SO_PEERCRED fills a ucred of the size given, for a
        // connected Unix socket we own.
        let failed = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0;
        if failed {
            return Err(io::Error::last_os_error());
        }
        Ok(credentials.uid)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    /// A private folder for one test, removed afterwards.
    pub(crate) struct Folder(pub PathBuf);

    impl Folder {
        pub(crate) fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "orbit-agent-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            fs::remove_dir_all(&path).ok();
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn it_serves_and_the_owner_can_connect() {
        let folder = Folder::new("serve");
        let path = folder.0.join("agent.sock");
        let listener = Listener::bind(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mut client = connect(&path).unwrap();
        let server = listener.accept().unwrap();
        client.write_all(b"hi\n").unwrap();
        let mut line = String::new();
        BufReader::new(server).read_line(&mut line).unwrap();
        assert_eq!(line, "hi\n");
    }

    #[test]
    fn a_wait_can_be_stopped_even_with_the_socket_gone() {
        let folder = Folder::new("stop");
        let path = folder.0.join("agent.sock");
        let listener = Listener::bind(&path).unwrap();
        let (stop, stopped) = stop_pair().unwrap();
        let _client = connect(&path).unwrap();
        assert!(listener.accept_until(&stopped).unwrap().is_some());

        fs::remove_file(&path).unwrap();
        let waiting = std::thread::spawn(move || listener.accept_until(&stopped).unwrap());
        stop.stop();
        assert!(waiting.join().unwrap().is_none());
    }

    #[test]
    fn a_second_copy_is_turned_away_and_the_first_cleans_up() {
        let folder = Folder::new("twice");
        let path = folder.0.join("agent.sock");
        let first = Listener::bind(&path).unwrap();
        let second = Listener::bind(&path).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::AddrInUse);
        assert!(
            path.exists(),
            "the second copy must not touch the first's socket"
        );
        drop(first);
        assert!(!path.exists());
        // And it can be served again.
        Listener::bind(&path).unwrap();
    }

    #[test]
    fn an_old_socket_is_replaced_but_nothing_else_is() {
        let folder = Folder::new("old");
        let path = folder.0.join("agent.sock");
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        drop(Listener::bind(&path).unwrap());

        fs::write(&path, "not a socket").unwrap();
        let error = Listener::bind(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&path).unwrap(), "not a socket");
    }

    #[test]
    fn a_folder_others_can_write_to_is_refused() {
        let folder = Folder::new("open");
        fs::set_permissions(&folder.0, fs::Permissions::from_mode(0o777)).unwrap();
        let error = Listener::bind(&folder.0.join("agent.sock")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_linked_folder_is_refused() {
        let folder = Folder::new("link");
        let real = folder.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = folder.0.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = Listener::bind(&link.join("agent.sock")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_path_too_long_for_the_kernel_says_so() {
        let long = PathBuf::from(format!("/tmp/{}/agent.sock", "x".repeat(120)));
        let error = Listener::bind(&long).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn the_peer_is_known() {
        let (one, _other) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&one).unwrap(), my_uid());
    }
}
