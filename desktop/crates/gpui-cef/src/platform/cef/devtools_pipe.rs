//! A private line to Chromium's DevTools, inside this process.
//!
//! Chromium can install and remove extensions while running, but only for a
//! client on `--remote-debugging-pipe`: commands arrive on file descriptor 3
//! and answers leave on 4. A launcher normally owns the other ends. Here this
//! process does, so unlike `--remote-debugging-port` nothing else on the Mac
//! can reach it.
//!
//! Two things come with the switch and have to be dealt with:
//! - Chromium takes a debugging pipe for automation and sets
//!   `navigator.webdriver`, which gets people locked out of Google sign-in
//!   and bot-checked elsewhere. See [`add_switches`].
//! - It shuts the browser down when the pipe closes. Our ends are kept for
//!   the life of the process.

use std::{
    fs::File,
    io::{BufRead, BufReader, Write},
    os::fd::{FromRawFd, RawFd},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use cef::{CefString, CommandLine, ImplCommandLine as _};
use serde_json::{json, Value};

use crate::devtools_router::{Answer, Event, Router};

/// Which file descriptors Chromium reads commands from and writes answers to.
const CHROMIUM_READS: RawFd = 3;
const CHROMIUM_WRITES: RawFd = 4;

/// How long to wait for an answer. Chromium does not always answer
/// `Extensions.uninstall`, though it does the uninstalling.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

struct Pipe {
    commands: Mutex<File>,
    router: Arc<Router>,
    next_id: AtomicU64,
}

static PIPE: OnceLock<Pipe> = OnceLock::new();

/// Puts the pipe in place. Has to run before Chromium starts.
pub(crate) fn open() -> Result<(), String> {
    // SAFETY: plain file descriptor calls on descriptors made here. Chromium
    // is not running yet, so nothing else is using 3 and 4 for it; the process
    // has not opened anything of its own there this early in `main`.
    let (commands, answers) = unsafe {
        let mut to_chromium = [0; 2];
        let mut from_chromium = [0; 2];
        if libc::pipe(to_chromium.as_mut_ptr()) != 0 || libc::pipe(from_chromium.as_mut_ptr()) != 0
        {
            return Err("could not open the DevTools pipe".into());
        }
        // Up out of the way first: the pipes themselves may have landed on 3
        // and 4.
        let high = |fd: RawFd| libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10);
        let [ours, theirs_read, theirs_write, answers] = [
            high(to_chromium[1]),
            high(to_chromium[0]),
            high(from_chromium[1]),
            high(from_chromium[0]),
        ];
        if [ours, theirs_read, theirs_write, answers].contains(&-1) {
            return Err("could not place the DevTools pipe".into());
        }
        for fd in to_chromium.into_iter().chain(from_chromium) {
            libc::close(fd);
        }
        if libc::dup2(theirs_read, CHROMIUM_READS) == -1
            || libc::dup2(theirs_write, CHROMIUM_WRITES) == -1
        {
            return Err("could not hand the DevTools pipe over".into());
        }
        libc::close(theirs_read);
        libc::close(theirs_write);
        // Helper processes have no business with them.
        libc::fcntl(CHROMIUM_READS, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(CHROMIUM_WRITES, libc::F_SETFD, libc::FD_CLOEXEC);
        (File::from_raw_fd(ours), File::from_raw_fd(answers))
    };

    let router = Arc::new(Router::default());
    let reader_router = router.clone();
    std::thread::Builder::new()
        .name("devtools-pipe".into())
        .spawn(move || read_messages(answers, &reader_router))
        .map_err(|error| error.to_string())?;
    PIPE.set(Pipe {
        commands: Mutex::new(commands),
        router,
        next_id: AtomicU64::new(1),
    })
    .map_err(|_| "the DevTools pipe was opened twice".to_string())
}

/// Chromium separates messages with a NUL. Answers and events alike go to
/// the router, which knows who is waiting for them.
fn read_messages(messages: File, router: &Router) {
    let mut messages = BufReader::new(messages);
    let mut line = Vec::new();
    loop {
        line.clear();
        match messages.read_until(0, &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.last() == Some(&0) {
            line.pop();
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            log::warn!("unreadable message on the DevTools pipe");
            continue;
        };
        router.handle(&message);
    }
}

/// The switches that go with the pipe, for the browser process.
pub(crate) fn add_switches(command_line: &mut CommandLine, extensions: &[PathBuf]) {
    command_line.append_switch(Some(&"remote-debugging-pipe".into()));
    // Required, not a leftover: DevTools only offers `Extensions.loadUnpacked`
    // and `Extensions.uninstall`, which install and remove without a
    // relaunch, to a pipe client with this switch. The pipe is held inside
    // this process, so no other program reaches those commands. What the
    // switch means for `chrome.debugger` is not proven: Chromium's debugger
    // API refuses another extension's pages by a rule of its own, which should
    // keep a third-party extension off Orbit's, but no test has tried it yet.
    command_line.append_switch(Some(&"enable-unsafe-extension-debugging".into()));
    // The pipe would otherwise mark every page as automated.
    command_line.append_switch_with_value(
        Some(&"disable-blink-features".into()),
        Some(&"AutomationControlled".into()),
    );
    if extensions.is_empty() {
        return;
    }
    let paths: Vec<_> = extensions
        .iter()
        .map(|path| path.to_string_lossy())
        .collect();
    command_line.append_switch_with_value(
        Some(&"load-extension".into()),
        Some(&paths.join(",").as_str().into()),
    );
    disable_feature(command_line, "DisableLoadExtensionCommandLineSwitch");
}

/// Switches one of Chromium's features off, keeping every feature that is
/// off already. CEF puts its own list in `disable-features` before it hands
/// us the command line, and what is on it has to stay there: from Chromium
/// 158 it has `AperitifHelpers`, without which the browser starts its helper
/// processes from helper apps a CEF bundle does not have, and none of them
/// starts. Setting the switch to a value of our own took CEF's list away.
pub(crate) fn disable_feature(command_line: &mut CommandLine, feature: &str) {
    let name: CefString = "disable-features".into();
    let already = CefString::from(&command_line.switch_value(Some(&name))).to_string();
    let features = with_feature(&already, feature);
    command_line.append_switch_with_value(Some(&name), Some(&features.as_str().into()));
}

/// A comma-separated list of features with one more on it, once.
fn with_feature(already: &str, feature: &str) -> String {
    let mut features: Vec<&str> = already
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if !features.contains(&feature) {
        features.push(feature);
    }
    features.join(",")
}

/// Sends a command and waits for its answer. Blocks, so keep it off the main
/// thread: Chromium runs there, and would never get to answer.
fn call(method: &str, params: Value) -> Answer {
    send(None, method, params, ANSWER_TIMEOUT)
}

fn pipe() -> Result<&'static Pipe, String> {
    PIPE.get()
        .ok_or_else(|| "extensions are not enabled".to_string())
}

fn send(session: Option<&str>, method: &str, params: Value, timeout: Duration) -> Answer {
    let pipe = pipe()?;
    let id = pipe.next_id.fetch_add(1, Ordering::Relaxed);
    let answer = pipe.router.expect(id, session);
    if let Err(error) = write(pipe, id, session, method, params) {
        pipe.router.forget(id);
        return Err(error);
    }
    let answer = answer
        .recv_timeout(timeout)
        .map_err(|_| format!("{method} timed out"));
    if answer.is_err() {
        pipe.router.forget(id);
    }
    answer?
}

/// Sends a command without waiting to hear how it went.
fn send_and_forget(session: Option<&str>, method: &str, params: Value) {
    let Ok(pipe) = pipe() else {
        return;
    };
    let id = pipe.next_id.fetch_add(1, Ordering::Relaxed);
    if let Err(error) = write(pipe, id, session, method, params) {
        log::warn!("could not send {method} on the DevTools pipe: {error}");
    }
}

fn write(
    pipe: &Pipe,
    id: u64,
    session: Option<&str>,
    method: &str,
    params: Value,
) -> Result<(), String> {
    let mut command = json!({ "id": id, "method": method, "params": params });
    if let Some(session) = session {
        command["sessionId"] = session.into();
    }
    let mut message = command.to_string();
    message.push('\0');
    pipe.commands
        .lock()
        .map_err(|error| error.to_string())?
        .write_all(message.as_bytes())
        .map_err(|error| error.to_string())
}

/// A page this process is attached to over the pipe, for as long as this
/// value lives. Its commands and events are the page's alone. Every call
/// blocks, so like everything here it belongs off the main thread.
///
/// Dropping it detaches from the page without waiting for Chromium to agree.
pub struct Session {
    id: String,
}

impl Session {
    /// Attaches to the page with DevTools target `target`
    /// (`Webview::target_id`).
    pub fn attach(target: &str) -> Result<Self, String> {
        let attached = call(
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
        )?;
        attached
            .get("sessionId")
            .and_then(Value::as_str)
            .map(|id| Self { id: id.to_string() })
            .ok_or_else(|| "Chromium gave no session".to_string())
    }

    /// The session's id, as DevTools knows it.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Runs `method` in the page and waits up to `timeout` for its result.
    /// Fails at once if the page goes away meanwhile.
    pub fn call(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        send(Some(&self.id), method, params, timeout)
    }

    /// Everything the page reports from now on, for the domains enabled in
    /// it (`Page.enable` and the like). The stream ends with the session.
    pub fn events(&self) -> Result<mpsc::Receiver<Event>, String> {
        Ok(pipe()?.router.subscribe(&self.id))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        send_and_forget(
            None,
            "Target.detachFromTarget",
            json!({ "sessionId": self.id }),
        );
        if let Ok(pipe) = pipe() {
            pipe.router.end_session(&self.id);
        }
    }
}

/// Loads an unpacked extension into the running browser and says its id.
pub fn load(path: &Path) -> Result<String, String> {
    let answer = call("Extensions.loadUnpacked", json!({ "path": path }))?;
    answer
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "Chromium gave the extension no id".to_string())
}

/// Takes an extension out of the running browser.
pub fn unload(id: &str) -> Result<(), String> {
    match call("Extensions.uninstall", json!({ "id": id })) {
        // It uninstalls but may not say so.
        Err(error) if error.ends_with("timed out") => Ok(()),
        other => other.map(|_| ()),
    }
}

/// A picture of a page as it is now, by its DevTools target, as base64.
/// `format` is `png` or `jpeg`, and `quality` applies to the latter.
pub fn capture_page(target: &str, format: &str, quality: Option<u8>) -> Result<String, String> {
    let session = Session::attach(target)?;
    let mut options = json!({ "format": format });
    if let Some(quality) = quality {
        options["quality"] = quality.into();
    }
    session
        .call("Page.captureScreenshot", options, ANSWER_TIMEOUT)?
        .get("data")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "Chromium gave no picture".to_string())
}

/// The ids of what is loaded, and where each was loaded from.
pub fn loaded() -> Result<Vec<(String, PathBuf)>, String> {
    let answer = call("Extensions.getExtensions", json!({}))?;
    let list = answer
        .get("extensions")
        .and_then(Value::as_array)
        .ok_or_else(|| "Chromium gave no list of extensions".to_string())?;
    Ok(list
        .iter()
        .filter_map(|extension| {
            let id = extension.get("id")?.as_str()?.to_string();
            let path = extension.get("path")?.as_str()?;
            Some((id, PathBuf::from(path)))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::with_feature;

    #[test]
    fn a_feature_is_added_to_the_ones_that_are_off_already() {
        assert_eq!(with_feature("", "Ours"), "Ours");
        assert_eq!(
            with_feature("AperitifHelpers,GlicActorUi", "Ours"),
            "AperitifHelpers,GlicActorUi,Ours"
        );
        assert_eq!(with_feature("A, ,B,", "Ours"), "A,B,Ours");
    }

    #[test]
    fn a_feature_that_is_off_already_is_not_named_twice() {
        assert_eq!(with_feature("A,Ours", "Ours"), "A,Ours");
    }
}
