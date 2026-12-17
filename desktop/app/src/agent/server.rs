//! The agent socket's threads: one accepts connections, and each connection
//! has one that reads its requests and one that writes its replies.
//!
//! Nothing here decides anything. Requests go to the main thread as
//! [`Inbound`] messages, and replies come back as lines on the connection's
//! [`Replies`]. A line that isn't a request is answered here, since there is
//! nothing to decide about it.

use std::{
    io,
    path::Path,
    sync::mpsc,
};

use futures::channel::mpsc::UnboundedSender;
use orbit_agent::protocol::Request;

#[cfg(unix)]
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
};

#[cfg(unix)]
use orbit_agent::{
    protocol::{Error, Reply, MAX_LINE},
    socket::{stop_pair, Listener, Stop, Stopped},
};

/// Where a connection's replies go, one line each, without the newline.
pub type Replies = mpsc::Sender<String>;

/// What the socket's threads tell the main thread.
pub enum Inbound {
    /// Someone connected. Answer them on `replies`.
    Opened {
        connection: u64,
        replies: Replies,
    },
    Request {
        connection: u64,
        request: Request,
    },
    /// They hung up, or the line broke. Their replies go nowhere now.
    Closed {
        connection: u64,
    },
}

/// The socket while it is served. [`Serving::stop`] ends it.
#[cfg(unix)]
pub struct Serving {
    /// Ends the accepting thread's wait for a connection.
    stop: Stop,
    accepting: Option<JoinHandle<()>>,
    /// Every open connection, to hang up on when serving stops.
    open: Arc<Mutex<HashMap<u64, UnixStream>>>,
}

/// Serves the socket at `path`, telling `inbound` what happens on it.
#[cfg(unix)]
pub fn serve(path: &Path, inbound: UnboundedSender<Inbound>) -> io::Result<Serving> {
    let listener = Listener::bind(path)?;
    let (stop, stopped) = stop_pair()?;
    let open: Arc<Mutex<HashMap<u64, UnixStream>>> = Arc::default();
    let accepting = {
        let open = open.clone();
        std::thread::Builder::new()
            .name("agent-socket".into())
            .spawn(move || accept(listener, &stopped, &open, &inbound))?
    };
    Ok(Serving {
        stop,
        accepting: Some(accepting),
        open,
    })
}

#[cfg(unix)]
impl Serving {
    /// Stops accepting, hangs up on everyone, and removes the socket.
    pub fn stop(mut self) {
        // The accepting thread is waiting for a connection. This ends the
        // wait whatever has become of the socket's file, so the join below
        // can't wait for ever.
        self.stop.stop();
        if let Some(accepting) = self.accepting.take() {
            accepting.join().ok();
        }
        let open = std::mem::take(&mut *lock(&self.open));
        for stream in open.values() {
            stream.shutdown(std::net::Shutdown::Both).ok();
        }
    }
}

#[cfg(unix)]
fn accept(
    listener: Listener,
    stopped: &Stopped,
    open: &Arc<Mutex<HashMap<u64, UnixStream>>>,
    inbound: &UnboundedSender<Inbound>,
) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    loop {
        let stream = match listener.accept_until(stopped) {
            Ok(Some(stream)) => stream,
            // Dropping the listener removes the socket.
            Ok(None) => return,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("agent socket: turned away a connection: {error}");
                continue;
            }
            Err(error) => {
                log::warn!("agent socket: {error}");
                continue;
            }
        };
        let connection = NEXT.fetch_add(1, Ordering::Relaxed);
        if let Err(error) = start_connection(connection, stream, open, inbound) {
            log::warn!("agent socket: could not take a connection: {error}");
        }
    }
}

#[cfg(unix)]
fn start_connection(
    connection: u64,
    stream: UnixStream,
    open: &Arc<Mutex<HashMap<u64, UnixStream>>>,
    inbound: &UnboundedSender<Inbound>,
) -> io::Result<()> {
    let reader = stream.try_clone()?;
    let writer = stream.try_clone()?;
    lock(open).insert(connection, stream);
    let (replies, outgoing) = mpsc::channel::<String>();
    std::thread::Builder::new()
        .name("agent-replies".into())
        .spawn(move || write_replies(writer, &outgoing))?;
    inbound
        .unbounded_send(Inbound::Opened {
            connection,
            replies: replies.clone(),
        })
        .ok();
    let open = open.clone();
    let inbound = inbound.clone();
    std::thread::Builder::new()
        .name("agent-requests".into())
        .spawn(move || {
            read_requests(connection, reader, &replies, &inbound);
            if let Some(stream) = lock(&open).remove(&connection) {
                stream.shutdown(std::net::Shutdown::Both).ok();
            }
            inbound.unbounded_send(Inbound::Closed { connection }).ok();
        })?;
    Ok(())
}

#[cfg(unix)]
fn read_requests(
    connection: u64,
    stream: UnixStream,
    replies: &Replies,
    inbound: &UnboundedSender<Inbound>,
) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match (&mut reader).take(MAX_LINE as u64 + 1).read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) if line.len() > MAX_LINE => {
                let error = Error::new(
                    orbit_agent::protocol::code::BAD_REQUEST,
                    "That line is too long.",
                );
                replies.send(Reply::line_without_id(&error)).ok();
                return;
            }
            Ok(_) => {}
        }
        if line.trim().is_empty() {
            continue;
        }
        match Request::from_line(line.trim_end()) {
            Ok(request) => {
                let sent = inbound.unbounded_send(Inbound::Request {
                    connection,
                    request,
                });
                if sent.is_err() {
                    return;
                }
            }
            Err((Some(id), error)) => {
                replies.send(Reply::error(id, error).to_line()).ok();
            }
            Err((None, error)) => {
                replies.send(Reply::line_without_id(&error)).ok();
            }
        }
    }
}

/// Ends when everyone holding the connection's [`Replies`] has let go, or the
/// connection breaks.
#[cfg(unix)]
fn write_replies(mut stream: UnixStream, outgoing: &mpsc::Receiver<String>) {
    for mut line in outgoing {
        line.push('\n');
        if stream.write_all(line.as_bytes()).is_err() {
            return;
        }
    }
}

#[cfg(unix)]
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Placeholder for platforms where the agent IPC transport is not yet wired.
#[cfg(not(unix))]
pub struct Serving;

#[cfg(not(unix))]
impl Serving {
    pub fn stop(self) {}
}

#[cfg(not(unix))]
pub fn serve(_path: &Path, _inbound: UnboundedSender<Inbound>) -> io::Result<Serving> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "agent socket is unsupported on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use futures::channel::mpsc::{unbounded, UnboundedReceiver};
    use orbit_agent::protocol::code;
    use serde_json::json;
    use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("orbit-server-{name}-{}", std::process::id()));
            std::fs::remove_dir_all(&path).ok();
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// The next message, waiting up to five seconds for it.
    fn next(received: &mut UnboundedReceiver<Inbound>) -> Inbound {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(message) = received.try_recv() {
                return message;
            }
            assert!(std::time::Instant::now() < until, "nothing arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn read_line(stream: &UnixStream) -> String {
        let mut line = String::new();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        BufReader::new(stream).read_line(&mut line).unwrap();
        line
    }

    #[test]
    fn requests_arrive_and_replies_go_back() {
        let folder = Folder::new("round");
        let path = folder.0.join("agent.sock");
        let (inbound, mut received) = unbounded();
        let serving = serve(&path, inbound).unwrap();

        let mut client = UnixStream::connect(&path).unwrap();
        let Inbound::Opened {
            connection,
            replies,
        } = next(&mut received)
        else {
            panic!("expected Opened");
        };
        client
            .write_all(b"{\"id\": 1, \"method\": \"tabs\"}\n")
            .unwrap();
        let Inbound::Request {
            connection: from,
            request,
        } = next(&mut received)
        else {
            panic!("expected a request");
        };
        assert_eq!(from, connection);
        assert_eq!(request.method, "tabs");
        replies
            .send(Reply::ok(request.id, json!(["w1-t1"])).to_line())
            .unwrap();
        let reply = Reply::from_line(read_line(&client).trim_end()).unwrap();
        assert_eq!(reply.outcome, Ok(json!(["w1-t1"])));

        drop(client);
        assert!(matches!(next(&mut received), Inbound::Closed { .. }));
        serving.stop();
        assert!(!path.exists());
    }

    #[test]
    fn a_bad_line_is_answered_without_bothering_anyone() {
        let folder = Folder::new("bad");
        let path = folder.0.join("agent.sock");
        let (inbound, mut received) = unbounded();
        let serving = serve(&path, inbound).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let _opened = next(&mut received);
        client.write_all(b"{\"id\": 7}\n").unwrap();
        let reply = Reply::from_line(read_line(&client).trim_end()).unwrap();
        assert_eq!(reply.id, 7);
        assert_eq!(reply.outcome.unwrap_err().code, code::BAD_REQUEST);
        serving.stop();
    }

    #[test]
    fn stopping_hangs_up_on_everyone() {
        let folder = Folder::new("stop");
        let path = folder.0.join("agent.sock");
        let (inbound, mut received) = unbounded();
        let serving = serve(&path, inbound).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let _opened = next(&mut received);
        serving.stop();
        let mut line = String::new();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let read = BufReader::new(&client).read_line(&mut line).unwrap();
        assert_eq!(read, 0, "the connection should have ended");
        assert!(!path.exists());
    }

    #[test]
    fn stopping_ends_even_if_the_socket_is_gone() {
        let folder = Folder::new("gone");
        let path = folder.0.join("agent.sock");
        let (inbound, _received) = unbounded();
        let serving = serve(&path, inbound).unwrap();
        std::fs::remove_file(&path).unwrap();
        let (done, stopped) = mpsc::channel();
        std::thread::spawn(move || {
            serving.stop();
            done.send(()).ok();
        });
        stopped
            .recv_timeout(Duration::from_secs(5))
            .expect("stop should not wait for a connection that can't come");
        // And the lock is let go of, so agents can be turned on again.
        serve(&path, unbounded().0).unwrap().stop();
    }
}
