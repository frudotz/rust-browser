//! Private `--remote-debugging-pipe` (FD 3/4) Chromium CDP adapter (B1 #2 & B1 #5 hardened).
//!
//! Security guarantees:
//! - NEVER opens a TCP debugging port (`--remote-debugging-port` is absent).
//! - Refuses `ProfileKind::Human` and verifies exact directory inode identity before spawn.
//! - Uses `OwnedFd` + atomic `pipe2(O_CLOEXEC)` (Linux) or workspace-wide `acquire_spawn_fd_lock`
//!   (non-Linux Unix) so pipe descriptors NEVER leak across concurrent spawns.
//! - Dual-layer B1 #2 network lockdown:
//!   1. Mandatory local `rb-net-proxy` (`127.0.0.1:0`, CSPRNG Basic auth, pinned-IP DNS/SSRF/
//!      redirect/CONNECT/HTTP-port enforcement, `adblock-rust` filtering) + escape-proof Chromium
//!      flags (`--proxy-server`, `--proxy-bypass-list=<-loopback>`, `--host-resolver-rules`,
//!      `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
//!      `--disable-features=AsyncDns,DnsOverHttps`).
//!   2. Browser-side `Fetch.requestPaused` enforcement on EVERY decrypted HTTP/HTTPS/subresource/
//!      redirect request (including redirects inside HTTPS CONNECT tunnels): enforces URL policy,
//!      `allowed_loopback_ports`, `ExternalAuthPolicy`, redirect hop cap, HTTPS->HTTP downgrade
//!      prohibition, and full-URL `adblock-rust` filtering, failing blocked requests with
//!      `BlockedByClient`.
//! - Supplies proxy credentials over `Fetch.authRequired` STRICTLY when `source == "Proxy"`,
//!   `scheme == "basic"`, `realm == "rb-net-proxy"`, and `origin` canonically matches
//!   `127.0.0.1:<proxy_port>`; zeroizes temporary wire buffers immediately after write.
//! - Browser-owned B1 #5 cross-frame / OOPIF eviction instrumentation (zero main-world JS hooks!):
//!   - WebSockets observed via browser-owned CDP `Network.webSocketCreated` / `webSocketClosed`.
//!   - Web Audio observed via browser-owned CDP `WebAudio.contextCreated` / `contextChanged` /
//!     `contextWillBeDestroyed`.
//!   - Media, PiP, Notifications, and dirty forms (zero password `.value` reads) inspected inside
//!     pristine V8 isolated worlds (`Page.createIsolatedWorld` per `frameId`) across main frame,
//!     same-origin subframes, and every auto-attached OOPIF target, reconciled against `Target.getTargets`
//!     and explicit domain enablement acknowledgments, failing closed to `SignalState::Unknown`
//!     whenever any frame, target, or acknowledgment is missing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
#[cfg(not(unix))]
use std::io::BufRead;
use std::io::{BufReader, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
#[cfg(all(unix, test))]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rb_core::net_policy::{NetPolicyError, NetworkPolicy, canonical_host};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use rb_governor::{SignalState, TabLiveProbe};
#[cfg(unix)]
use rb_net_proxy::ProxyConfig;
use rb_net_proxy::filter::ContentFilter;
use rb_net_proxy::{LocalEnforcementProxy, ProxyError, ProxyStats};
#[cfg(all(unix, test))]
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Host;
use zeroize::Zeroize;

pub const MAX_CDP_MSG_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_CDP_EXCHANGE_FRAMES: usize = 128;
const MAX_CDP_EXCHANGE_BYTES: usize = 16 * 1024 * 1024;
const CDP_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum CdpError {
    #[error("refusing to launch agent CDP against a Human profile")]
    HumanProfileForbidden,
    #[error("profile identity verification failed: {0}")]
    Profile(#[from] ProfileError),
    #[error("local loopback port {0} is not in allowed_loopback_ports")]
    LoopbackPortDenied(u16),
    #[error("network policy rejected URL: {0}")]
    NetPolicy(#[from] NetPolicyError),
    #[error("external policy denied action: {0}")]
    PolicyDenied(String),
    #[error("failed to start local enforcement proxy: {0}")]
    Proxy(#[from] ProxyError),
    #[error("failed to launch Chromium: {0}")]
    Launch(String),
    #[error("CDP message exceeded {MAX_CDP_MSG_BYTES} bytes")]
    MessageTooLarge,
    #[error("CDP protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(unix)]
fn wait_for_cdp_fd(
    fd: libc::c_int,
    writable: bool,
    deadline: std::time::Instant,
) -> Result<(), CdpError> {
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CdpError::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: if writable {
                libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        };
        // SAFETY: `descriptor` points to one initialized pollfd for the duration of this call.
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if result > 0 {
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(CdpError::Io(std::io::Error::from(
                    std::io::ErrorKind::InvalidInput,
                )));
            }
            return Ok(());
        }
        if result == 0 {
            return Err(CdpError::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(CdpError::Io(error));
        }
    }
}

#[cfg(unix)]
fn write_pipe_frame(
    file: &mut File,
    mut bytes: &[u8],
    deadline: std::time::Instant,
) -> Result<(), CdpError> {
    while !bytes.is_empty() {
        wait_for_cdp_fd(file.as_raw_fd(), true, deadline)?;
        match file.write(bytes) {
            Ok(0) => {
                return Err(CdpError::Protocol("CDP pipe closed while writing".into()));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(CdpError::Io(error)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_nonblocking_fd(fd: libc::c_int) -> Result<(), std::io::Error> {
    // SAFETY: `fd` is an open descriptor owned by the current CDP client.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(all(unix, test))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpPipeFrame {
    pub id: u64,
    pub method: String,
    pub params: Value,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[cfg(all(unix, test))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpPipeResponse {
    pub id: u64,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub error: Option<Value>,
}

/// A strictly IPC/pipe-backed CDP transport. This type has no TCP constructor or endpoint.
#[cfg(all(unix, test))]
pub(crate) struct CdpPipeTransport {
    reader: BufReader<UnixStream>,
    next_id: u64,
}

#[cfg(all(unix, test))]
fn wait_for_cdp_io(
    stream: &UnixStream,
    writable: bool,
    deadline: std::time::Instant,
) -> Result<(), CdpError> {
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CdpError::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: if writable {
                libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        };
        // SAFETY: `descriptor` points to one initialized pollfd for the duration of this call.
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if result > 0 {
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(CdpError::Io(std::io::Error::from(
                    std::io::ErrorKind::InvalidInput,
                )));
            }
            return Ok(());
        }
        if result == 0 {
            return Err(CdpError::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(CdpError::Io(error));
        }
    }
}

#[cfg(all(unix, test))]
impl CdpPipeTransport {
    pub(crate) fn from_stream(stream: UnixStream) -> Result<Self, CdpError> {
        stream.set_nonblocking(true)?;
        Ok(Self {
            reader: BufReader::new(stream),
            next_id: 1,
        })
    }

    pub fn exchange(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, CdpError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let frame = CdpPipeFrame {
            id,
            method: method.to_string(),
            params,
            session_id: session_id.map(str::to_string),
        };
        let mut wire = serde_json::to_vec(&frame).map_err(|e| CdpError::Protocol(e.to_string()))?;
        if wire.len() > MAX_CDP_MSG_BYTES {
            return Err(CdpError::MessageTooLarge);
        }
        wire.push(0);
        let deadline = std::time::Instant::now() + CDP_EXCHANGE_TIMEOUT;
        let mut exchange_bytes = wire.len();
        let mut exchange_frames = 1;
        if exchange_bytes > MAX_CDP_EXCHANGE_BYTES {
            return Err(CdpError::MessageTooLarge);
        }
        let mut written = 0;
        while written < wire.len() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(CdpError::Io(std::io::Error::from(
                    std::io::ErrorKind::TimedOut,
                )));
            }
            wait_for_cdp_io(self.reader.get_ref(), true, deadline)?;
            let count = match self.reader.get_mut().write(&wire[written..]) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                result => result?,
            };
            if std::time::Instant::now() >= deadline {
                return Err(CdpError::Io(std::io::Error::from(
                    std::io::ErrorKind::TimedOut,
                )));
            }
            if count == 0 {
                return Err(CdpError::Protocol("CDP pipe closed while writing".into()));
            }
            written += count;
        }
        self.reader.get_mut().flush()?;
        loop {
            let mut buf = Vec::new();
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(CdpError::Io(std::io::Error::from(
                        std::io::ErrorKind::TimedOut,
                    )));
                }
                if self.reader.buffer().is_empty() {
                    wait_for_cdp_io(self.reader.get_ref(), false, deadline)?;
                }
                let mut byte = [0u8; 1];
                let count = match self.reader.read(&mut byte) {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    result => result?,
                };
                if std::time::Instant::now() >= deadline {
                    return Err(CdpError::Io(std::io::Error::from(
                        std::io::ErrorKind::TimedOut,
                    )));
                }
                if count == 0 {
                    return Err(CdpError::Protocol(
                        "CDP pipe closed before NUL frame terminator".into(),
                    ));
                }
                exchange_bytes = exchange_bytes.saturating_add(count);
                if exchange_bytes > MAX_CDP_EXCHANGE_BYTES {
                    return Err(CdpError::MessageTooLarge);
                }
                if byte[0] == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > MAX_CDP_MSG_BYTES {
                    return Err(CdpError::MessageTooLarge);
                }
            }
            exchange_frames += 1;
            if exchange_frames > MAX_CDP_EXCHANGE_FRAMES {
                return Err(CdpError::Protocol(
                    "CDP exchange frame budget exceeded".into(),
                ));
            }
            let val: Value =
                serde_json::from_slice(&buf).map_err(|e| CdpError::Protocol(e.to_string()))?;
            if val.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = val.get("error") {
                return Err(CdpError::Protocol(error.to_string()));
            }
            return Ok(val.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    pub fn inspect_and_navigate(
        &mut self,
        target_url: &str,
        net_policy: &NetworkPolicy,
    ) -> Result<Value, CdpError> {
        let target_url = net_policy
            .validate_url_syntax(target_url)
            .map_err(CdpError::NetPolicy)?;
        if target_url.scheme() != "https" {
            return Err(CdpError::Protocol("CDP target must use HTTPS".into()));
        }
        let targets = self.exchange("Target.getTargets", json!({}), None)?;
        let page_id = targets["targetInfos"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["type"] == "page")
                    .and_then(|item| item["targetId"].as_str())
            })
            .ok_or_else(|| CdpError::Protocol("no CDP page target".into()))?;
        let attached = self.exchange(
            "Target.attachToTarget",
            json!({ "targetId": page_id, "flatten": true }),
            None,
        )?;
        let session_id = attached["sessionId"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("missing CDP sessionId".into()))?;
        let initial_frame = self.exchange("Page.getFrameTree", json!({}), Some(session_id))?;
        let expected_frame_id = initial_frame["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("missing main CDP frameId".into()))?;
        let navigation = self.exchange(
            "Page.navigate",
            json!({ "url": target_url.as_str() }),
            Some(session_id),
        )?;
        let (navigation_frame_id, loader_id) = page_navigate_loader_id(&navigation)?;
        if navigation_frame_id != expected_frame_id {
            return Err(CdpError::Protocol(
                "Page.navigate committed a different frameId".into(),
            ));
        }
        let committed_frame = self.exchange("Page.getFrameTree", json!({}), Some(session_id))?;
        let committed_url = verify_committed_main_frame(
            &committed_frame["frameTree"]["frame"],
            expected_frame_id,
            &loader_id,
            net_policy,
        )?;
        let dom = self.exchange(
            "Runtime.evaluate",
            json!({
                "expression": "document.location.href",
                "returnByValue": true
            }),
            Some(session_id),
        )?;
        if dom.get("exceptionDetails").is_some() {
            return Err(CdpError::Protocol(
                "Runtime.evaluate returned exceptionDetails".into(),
            ));
        }
        let final_url = dom["result"]["value"].as_str().ok_or_else(|| {
            CdpError::Protocol("Runtime.evaluate response did not verify DOM location".into())
        })?;
        let final_url = net_policy
            .validate_url_syntax(final_url)
            .map_err(CdpError::NetPolicy)?;
        if final_url.scheme() != "https" || final_url != committed_url {
            return Err(CdpError::Protocol(
                "final CDP URL did not match the committed main frame".into(),
            ));
        }
        Ok(dom)
    }
}

pub struct CdpLaunchConfig {
    pub chrome_binary: PathBuf,
    pub headless: bool,
    pub net_policy: NetworkPolicy,
    pub auth_policy: ExternalAuthPolicy,
    /// Explicit local-only fixture port allowlist (enforced when `net_policy.allow_loopback_for_tests`
    /// is true; ignored when false so loopback stays strictly blocked in production).
    pub allowed_loopback_ports: Vec<u16>,
    /// EasyList / uBO content filter rules (`FunctionalClass::ClassKFilter`, `adblock-rust`).
    pub adblock_rules: Vec<String>,
}

impl Default for CdpLaunchConfig {
    fn default() -> Self {
        Self {
            chrome_binary: PathBuf::from(
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            headless: true,
            net_policy: NetworkPolicy::default(),
            auth_policy: ExternalAuthPolicy::default(),
            allowed_loopback_ports: Vec::new(),
            adblock_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum DomainAck {
    Fetch,
    Page,
    Network,
    WebAudio,
    Runtime,
    IsolatedPreload,
}

#[derive(Debug, Default)]
struct SessionState {
    target_id: String,
    is_oopif: bool,
    fetch_ack: bool,
    page_ack: bool,
    network_ack: bool,
    webaudio_ack: bool,
    runtime_ack: bool,
    isolated_preload_ack: bool,
    /// Persistent `"rb-evict-isolated"` execution context IDs per `frameId`.
    isolated_contexts: HashMap<String, i64>,
    /// Active WebSockets tracked strictly by browser-owned `Network.webSocketCreated`/`Closed`.
    open_websockets: HashSet<String>,
    /// Running AudioContexts tracked strictly by browser-owned `WebAudio.contextCreated`/`Changed`.
    running_audio_contexts: HashSet<String>,
}

impl SessionState {
    fn is_fully_instrumented(&self) -> bool {
        self.fetch_ack
            && self.page_ack
            && self.network_ack
            && self.webaudio_ack
            && self.runtime_ack
            && self.isolated_preload_ack
    }
}

struct RedirectTrack {
    hops: usize,
    scheme: String,
}

pub const MAX_REDIRECT_TRACK_ENTRIES: usize = 4096;

pub struct CdpPipeClient {
    child: Child,
    tx: File,
    rx: BufReader<File>,
    next_id: AtomicU64,
    profile: ProfileHandle,
    net_policy: NetworkPolicy,
    auth_policy: ExternalAuthPolicy,
    allowed_loopback_ports: Vec<u16>,
    content_filter: ContentFilter,
    proxy: LocalEnforcementProxy,
    /// Browser-owned per-session instrumentation state (main page + every OOPIF).
    sessions: HashMap<String, SessionState>,
    /// Tracks pending CDP command IDs for explicit child-session domain enablement ACKs.
    pending_acks: HashMap<u64, (String, DomainAck)>,
    /// Bounded FIFO redirect chain tracking for `Fetch.requestPaused`.
    redirect_tracks: HashMap<String, RedirectTrack>,
    redirect_order: VecDeque<String>,
    /// Count of browser-side requests blocked by `Fetch.requestPaused` policy/adblock/downgrade.
    cdp_blocked_requests: AtomicUsize,
    operation_deadline: Option<std::time::Instant>,
}

#[cfg(all(unix, not(target_os = "linux")))]
fn set_cloexec_checked(fd: libc::c_int) -> Result<(), std::io::Error> {
    // SAFETY: valid owned file descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn make_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), std::io::Error> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2(O_CLOEXEC)` atomically creates CLOEXEC descriptors on Linux.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((r, w))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn make_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), std::io::Error> {
    // Caller holds `rb_core::acquire_spawn_fd_lock()` so no concurrent workspace spawn can inherit FDs before CLOEXEC is set.
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array; immediately wrapped in `OwnedFd`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_cloexec_checked(r.as_raw_fd())?;
    set_cloexec_checked(w.as_raw_fd())?;
    Ok((r, w))
}

/// Strictly match canonical local proxy origin (`http://127.0.0.1:<port>` or `127.0.0.1:<port>`).
fn is_our_proxy_origin(origin: &str, proxy_port: u16) -> bool {
    origin == format!("http://127.0.0.1:{proxy_port}")
        || origin == format!("127.0.0.1:{proxy_port}")
}

fn page_navigate_loader_id(result: &Value) -> Result<(String, String), CdpError> {
    if let Some(error_text) = result.get("errorText") {
        match error_text.as_str() {
            Some("") => {}
            Some(_) => {
                return Err(CdpError::Protocol(
                    "Page.navigate returned a navigation error".into(),
                ));
            }
            None => {
                return Err(CdpError::Protocol(
                    "Page.navigate returned an invalid errorText".into(),
                ));
            }
        }
    }
    let frame_id = result
        .get("frameId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CdpError::Protocol("Page.navigate omitted frameId".into()))?;
    let loader_id = result
        .get("loaderId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CdpError::Protocol("Page.navigate omitted loaderId".into()))?;
    Ok((frame_id.to_string(), loader_id.to_string()))
}

fn verify_committed_main_frame(
    frame: &Value,
    expected_frame_id: &str,
    expected_loader_id: &str,
    net_policy: &NetworkPolicy,
) -> Result<url::Url, CdpError> {
    if frame.get("id").and_then(Value::as_str) != Some(expected_frame_id)
        || frame.get("loaderId").and_then(Value::as_str) != Some(expected_loader_id)
    {
        return Err(CdpError::Protocol(
            "committed CDP frameId or loaderId did not match Page.navigate".into(),
        ));
    }
    let url = frame
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| CdpError::Protocol("committed main frame omitted URL".into()))?;
    let mut url = net_policy.validate_url_syntax(url)?;
    if let Some(fragment) = frame.get("urlFragment") {
        match fragment.as_str() {
            Some("") => {}
            Some(value) if value.starts_with('#') && url.fragment().is_none() => {
                url.set_fragment(Some(&value[1..]));
            }
            _ => return Err(CdpError::Protocol("invalid committed URL fragment".into())),
        }
    }
    let url = net_policy.validate_url_syntax(url.as_str())?;
    if url.scheme() != "https" {
        return Err(CdpError::Protocol(
            "committed main frame URL must use HTTPS".into(),
        ));
    }
    Ok(url)
}

const ISOLATED_WORLD_NAME: &str = "rb-evict-isolated";

/// Preload script executed STRICTLY inside the pristine isolated world `rb-evict-isolated`
/// (ZERO main-world JS visibility). Persists dirty `contenteditable` and `input[type=password]`
/// edits across focus changes WITHOUT ever reading `password.value`.
const ISOLATED_PRELOAD_LISTENER_JS: &str = r#"(() => {
  globalThis.__rbEditableDirty = false;
  globalThis.__rbPasswordDirty = false;
  document.addEventListener('input', (ev) => {
    const t = ev.target;
    if (!t) return;
    if (t.isContentEditable) {
      globalThis.__rbEditableDirty = true;
    }
    if (t.tagName === 'INPUT' && t.type === 'password') {
      globalThis.__rbPasswordDirty = true;
    }
  }, true);
})();"#;

/// Isolated-world DOM probe (runs inside persistent `rb-evict-isolated` V8 world, immune to page
/// JS prototype tampering; NEVER reads `password.value`).
const ISOLATED_DOM_PROBE_JS: &str = r#"(() => {
  const playing = (m) => !m.paused && !m.ended && !m.muted && m.volume > 0;
  const media = [...document.querySelectorAll('audio, video')].some(playing)
    || Boolean(document.pictureInPictureElement);

  const dirtyInput = [...document.querySelectorAll('textarea, input')].some((f) => {
    if (f.type === 'hidden') return false;
    if (f.type === 'checkbox' || f.type === 'radio') return f.checked !== f.defaultChecked;
    // NEVER read password `.value`; check persistent isolated-world input flag / autofill / focus.
    if (f.type === 'password') {
      try {
        return Boolean(globalThis.__rbPasswordDirty)
          || f.matches(':autofill')
          || document.activeElement === f;
      } catch (_) {
        return Boolean(globalThis.__rbPasswordDirty);
      }
    }
    return f.value !== f.defaultValue;
  });
  const dirtySelect = [...document.querySelectorAll('select')].some((s) =>
    [...s.options].some((o) => o.selected !== o.defaultSelected)
  );
  const editableDirty = Boolean(globalThis.__rbEditableDirty)
    || Boolean(document.activeElement && document.activeElement.isContentEditable);
  const notifications = (typeof Notification !== 'undefined' && Notification.permission === 'granted');

  return {
    media: Boolean(media),
    formDirty: Boolean(dirtyInput || dirtySelect || editableDirty),
    notifications: Boolean(notifications),
  };
})()"#;

fn collect_frame_ids(node: &Value, out: &mut Vec<String>) {
    if let Some(id) = node
        .get("frame")
        .and_then(|f| f.get("id"))
        .and_then(Value::as_str)
    {
        out.push(id.to_string());
    }
    if let Some(children) = node.get("childFrames").and_then(Value::as_array) {
        for c in children {
            collect_frame_ids(c, out);
        }
    }
}

fn check_loopback_port_policy(
    parsed: &url::Url,
    allowed_loopback_ports: &[u16],
) -> Result<(), CdpError> {
    let host_raw = parsed.host_str().unwrap_or("");
    let host = canonical_host(host_raw);
    let port = parsed.port_or_known_default().unwrap_or(0);
    let is_loopback_target = match parsed.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(Host::Domain(_)) => host == "localhost" || host.ends_with(".localhost"),
        None => false,
    };
    if is_loopback_target
        && !allowed_loopback_ports.is_empty()
        && !allowed_loopback_ports.contains(&port)
    {
        return Err(CdpError::LoopbackPortDenied(port));
    }
    Ok(())
}

impl CdpPipeClient {
    /// Launch Chromium bound strictly to an isolated `Agent` or `Ephemeral` profile over private
    /// FD 3/4 `--remote-debugging-pipe` with mandatory `rb-net-proxy` network lockdown (B1 #2).
    #[cfg(unix)]
    pub fn launch(profile: ProfileHandle, cfg: CdpLaunchConfig) -> Result<Self, CdpError> {
        if profile.kind() == ProfileKind::Human {
            return Err(CdpError::HumanProfileForbidden);
        }
        profile.verify_directory_identity()?;
        if !cfg.chrome_binary.is_absolute() {
            return Err(CdpError::Launch(
                "Chrome binary path must be absolute".into(),
            ));
        }
        let chrome_binary = std::fs::canonicalize(&cfg.chrome_binary).map_err(|error| {
            CdpError::Launch(format!(
                "failed to canonicalize Chrome binary path {}: {error}",
                cfg.chrome_binary.display()
            ))
        })?;
        let metadata = std::fs::metadata(&chrome_binary).map_err(|error| {
            CdpError::Launch(format!(
                "failed to inspect Chrome binary {}: {error}",
                chrome_binary.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(CdpError::Launch(format!(
                "Chrome binary is not a file at {}",
                chrome_binary.display()
            )));
        }

        let proxy_cfg = ProxyConfig {
            net_policy: cfg.net_policy.clone(),
            allowed_loopback_ports: cfg.allowed_loopback_ports.clone(),
            ..Default::default()
        };
        let proxy_filter = ContentFilter::from_rules(&cfg.adblock_rules);
        let cdp_filter = ContentFilter::from_rules(&cfg.adblock_rules);
        let proxy = LocalEnforcementProxy::start(proxy_cfg, proxy_filter)?;

        let _spawn_guard = rb_core::acquire_spawn_fd_lock();
        let (p2c_r, p2c_w) = make_cloexec_pipe()?;
        let (c2p_r, c2p_w) = make_cloexec_pipe()?;

        let child_r = p2c_r.as_raw_fd();
        let child_w = c2p_w.as_raw_fd();

        let mut cmd = Command::new(&chrome_binary);
        cmd.arg("--remote-debugging-pipe")
            .arg(format!("--user-data-dir={}", profile.data_dir().display()))
            // Mandatory B1 #2 proxy + DNS + QUIC + WebRTC escape lockdown:
            .arg(format!("--proxy-server={}", proxy.proxy_server_arg()))
            .arg("--proxy-bypass-list=<-loopback>")
            .arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            .arg("--disable-quic")
            .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            .arg("--disable-features=AsyncDns,DnsOverHttps")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--mute-audio")
            .arg("--window-size=1280,800");
        if cfg.headless {
            cmd.arg("--headless=new");
        }
        cmd.arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: async-signal-safe dup/dup2/fcntl/close only.
        unsafe {
            cmd.pre_exec(move || {
                let mut src_r = child_r;
                let mut src_w = child_w;
                if src_r <= 4 {
                    src_r = libc::fcntl(src_r, libc::F_DUPFD_CLOEXEC, 5);
                    if src_r < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if src_w <= 4 {
                    src_w = libc::fcntl(src_w, libc::F_DUPFD_CLOEXEC, 5);
                    if src_w < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::dup2(src_r, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(src_w, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for fd in [3, 4] {
                    let fl = libc::fcntl(fd, libc::F_GETFD);
                    if fl < 0 || libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(|e| CdpError::Launch(e.to_string()))?;

        drop(p2c_r);
        drop(c2p_w);
        let tx = unsafe { File::from_raw_fd(p2c_w.into_raw_fd()) };
        let rx = BufReader::new(unsafe { File::from_raw_fd(c2p_r.into_raw_fd()) });
        set_nonblocking_fd(tx.as_raw_fd()).map_err(|error| CdpError::Launch(error.to_string()))?;
        set_nonblocking_fd(rx.get_ref().as_raw_fd())
            .map_err(|error| CdpError::Launch(error.to_string()))?;

        Ok(Self {
            child,
            tx,
            rx,
            next_id: AtomicU64::new(1),
            profile,
            net_policy: cfg.net_policy,
            auth_policy: cfg.auth_policy,
            allowed_loopback_ports: cfg.allowed_loopback_ports,
            content_filter: cdp_filter,
            proxy,
            sessions: HashMap::new(),
            pending_acks: HashMap::new(),
            redirect_tracks: HashMap::new(),
            redirect_order: VecDeque::new(),
            cdp_blocked_requests: AtomicUsize::new(0),
            operation_deadline: None,
        })
    }

    #[cfg(not(unix))]
    pub fn launch(profile: ProfileHandle, _cfg: CdpLaunchConfig) -> Result<Self, CdpError> {
        if profile.kind() == ProfileKind::Human {
            return Err(CdpError::HumanProfileForbidden);
        }
        profile.verify_directory_identity()?;
        Err(CdpError::Launch(
            "private FD 3/4 CDP pipe is not yet implemented on Windows (tracked in Stage D)".into(),
        ))
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }

    pub fn is_workflow_safe(&self) -> bool {
        self.profile.kind() == ProfileKind::Ephemeral
            && !self.net_policy.allow_http
            && !self.net_policy.allow_loopback_for_tests
            && self.allowed_loopback_ports.is_empty()
    }

    pub fn proxy_stats(&self) -> &Arc<ProxyStats> {
        self.proxy.stats()
    }

    pub fn cdp_blocked_requests(&self) -> usize {
        self.cdp_blocked_requests.load(Ordering::Relaxed)
    }

    pub fn attached_oopif_count(&self) -> usize {
        self.sessions.values().filter(|s| s.is_oopif).count()
    }

    /// Fire-and-forget CDP message with guaranteed wire-buffer zeroization after write.
    #[cfg(not(unix))]
    fn send_no_wait(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CdpError> {
        let now = std::time::Instant::now();
        self.send_no_wait_until(
            method,
            params,
            session_id,
            self.operation_deadline
                .map(|deadline| deadline.min(now + CDP_EXCHANGE_TIMEOUT))
                .unwrap_or(now + CDP_EXCHANGE_TIMEOUT),
        )
        .map(|(id, _)| id)
    }

    fn send_no_wait_until(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<(u64, usize), CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let mut wire = serde_json::to_vec(&msg).map_err(|e| CdpError::Protocol(e.to_string()))?;
        wire.push(0u8);
        if wire.len() > MAX_CDP_MSG_BYTES {
            wire.zeroize();
            return Err(CdpError::MessageTooLarge);
        }
        let wire_len = wire.len();
        #[cfg(unix)]
        let write_res = write_pipe_frame(&mut self.tx, &wire, deadline);
        #[cfg(not(unix))]
        let write_res = self.tx.write_all(&wire).map_err(CdpError::Io);
        wire.zeroize();
        write_res?;
        Ok((id, wire_len))
    }

    /// Evaluate browser-side B1 #2 policy for a `Fetch.requestPaused` request (covers subresources,
    /// redirects inside HTTPS CONNECT tunnels, HTTPS->HTTP downgrade, and full-URL adblock).
    fn check_paused_request_allowed(&mut self, params: &Value) -> bool {
        let Some(url_str) = params["request"].get("url").and_then(Value::as_str) else {
            return false;
        };
        let req_id = params
            .get("requestId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let redirected_from = params.get("redirectedRequestId").and_then(Value::as_str);
        let resource_type = params
            .get("resourceType")
            .and_then(Value::as_str)
            .unwrap_or("Other");
        let method = params["request"]
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET");
        let referer = params["request"]["headers"]
            .get("Referer")
            .or_else(|| params["request"]["headers"].get("referer"))
            .and_then(Value::as_str)
            .unwrap_or(url_str);

        // 1. Validate URL syntax + scheme + userinfo + blocked hosts/IPs + loopback ports.
        let Ok(parsed) = self.net_policy.validate_url_syntax(url_str) else {
            return false;
        };
        if check_loopback_port_policy(&parsed, &self.allowed_loopback_ports).is_err() {
            return false;
        }

        // 2. Track redirect hop count & forbid HTTPS -> HTTP downgrade even inside HTTPS tunnels!
        // Fail closed when `redirectedRequestId` predecessor is unknown (never reset hop history!).
        let new_hops = if let Some(prev_id) = redirected_from {
            let Some(prev) = self.redirect_tracks.get(prev_id) else {
                return false;
            };
            if prev.scheme == "https" && parsed.scheme() == "http" {
                return false;
            }
            let next_hops = prev.hops + 1;
            if next_hops > self.net_policy.max_redirects {
                return false;
            }
            next_hops
        } else {
            0
        };
        if !req_id.is_empty() {
            if !self.redirect_tracks.contains_key(req_id) {
                while self.redirect_order.len() >= MAX_REDIRECT_TRACK_ENTRIES {
                    if let Some(oldest) = self.redirect_order.pop_front() {
                        self.redirect_tracks.remove(&oldest);
                    }
                }
                self.redirect_order.push_back(req_id.to_string());
            }
            self.redirect_tracks.insert(
                req_id.to_string(),
                RedirectTrack {
                    hops: new_hops,
                    scheme: parsed.scheme().to_string(),
                },
            );
        }

        // 3. Enforce ExternalAuthPolicy on browser-originated requests!
        let host = canonical_host(parsed.host_str().unwrap_or(""));
        match self.auth_policy.evaluate(&AgentAction::NavigateAgentTab {
            host,
            profile_kind: self.profile.kind(),
        }) {
            PolicyVerdict::Allow => {}
            PolicyVerdict::Deny { .. } | PolicyVerdict::RequireExplicitHumanApproval { .. } => {
                return false;
            }
        }

        // 4. Full-URL adblock-rust check (filters subresource paths even inside HTTPS tunnels!).
        let adblock_type = match resource_type.to_ascii_lowercase().as_str() {
            "document" | "subdocument" => "document",
            "script" => "script",
            "image" => "image",
            "stylesheet" => "stylesheet",
            "font" => "font",
            "media" => "media",
            "xhr" | "fetch" => "xmlhttprequest",
            "websocket" => "websocket",
            _ => "other",
        };
        !self
            .content_filter
            .is_blocked(parsed.as_str(), referer, adblock_type, method)
    }

    fn process_response_ack(&mut self, msg: &Value) {
        let Some(id) = msg.get("id").and_then(Value::as_u64) else {
            return;
        };
        if let Some((sid, kind)) = self.pending_acks.remove(&id)
            && msg.get("error").is_none()
            && let Some(st) = self.sessions.get_mut(&sid)
        {
            match kind {
                DomainAck::Fetch => st.fetch_ack = true,
                DomainAck::Page => st.page_ack = true,
                DomainAck::Network => st.network_ack = true,
                DomainAck::WebAudio => st.webaudio_ack = true,
                DomainAck::Runtime => st.runtime_ack = true,
                DomainAck::IsolatedPreload => st.isolated_preload_ack = true,
            }
        }
    }

    /// Handle asynchronous CDP events (`Fetch.*`, `Network.webSocket*`, `WebAudio.*`, `Target.*`).
    fn send_event_command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<u64, CdpError> {
        self.send_no_wait_until(method, params, session_id, deadline)
            .map(|(id, _)| id)
    }

    fn handle_event(&mut self, msg: &Value, deadline: std::time::Instant) -> Result<(), CdpError> {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return Ok(());
        };
        let session_id = msg.get("sessionId").and_then(Value::as_str);
        let params = msg.get("params").unwrap_or(&Value::Null);

        match method {
            "Fetch.authRequired" => {
                if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                    let challenge = &params["authChallenge"];
                    let source = challenge
                        .get("source")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let origin = challenge
                        .get("origin")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let scheme = challenge
                        .get("scheme")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let realm = challenge.get("realm").and_then(Value::as_str).unwrap_or("");

                    // Supply credentials STRICTLY to our own local Basic proxy — NEVER to origins!
                    let auth_resp = if source == "Proxy"
                        && scheme.eq_ignore_ascii_case("basic")
                        && realm == "rb-net-proxy"
                        && is_our_proxy_origin(origin, self.proxy.addr().port())
                    {
                        json!({
                            "response": "ProvideCredentials",
                            "username": self.proxy.credentials().username(),
                            "password": self.proxy.credentials().password(),
                        })
                    } else {
                        json!({ "response": "CancelAuth" })
                    };
                    let _ = self.send_event_command(
                        "Fetch.continueWithAuth",
                        json!({ "requestId": req_id, "authChallengeResponse": auth_resp }),
                        session_id,
                        deadline,
                    );
                }
            }
            "Fetch.requestPaused" => {
                if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                    if self.check_paused_request_allowed(params) {
                        let _ = self.send_event_command(
                            "Fetch.continueRequest",
                            json!({ "requestId": req_id }),
                            session_id,
                            deadline,
                        );
                    } else {
                        self.cdp_blocked_requests.fetch_add(1, Ordering::Relaxed);
                        let _ = self.send_event_command(
                            "Fetch.failRequest",
                            json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                            session_id,
                            deadline,
                        );
                    }
                }
            }
            // Browser-owned WebSocket tracking (B1 #5 — immune to page JS tampering!):
            "Network.webSocketCreated" => {
                if let (Some(sid), Some(req_id)) =
                    (session_id, params.get("requestId").and_then(Value::as_str))
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.open_websockets.insert(req_id.to_string());
                }
            }
            "Network.webSocketClosed" => {
                if let (Some(sid), Some(req_id)) =
                    (session_id, params.get("requestId").and_then(Value::as_str))
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.open_websockets.remove(req_id);
                }
            }
            // Browser-owned Web Audio tracking (B1 #5 — immune to page JS tampering!):
            "WebAudio.contextCreated" | "WebAudio.contextChanged" => {
                if let Some(sid) = session_id
                    && let Some(ctx) = params.get("context")
                    && let Some(ctx_id) = ctx.get("contextId").and_then(Value::as_str)
                    && let Some(state) = ctx.get("contextState").and_then(Value::as_str)
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    if state == "running" {
                        st.running_audio_contexts.insert(ctx_id.to_string());
                    } else {
                        st.running_audio_contexts.remove(ctx_id);
                    }
                }
            }
            "WebAudio.contextWillBeDestroyed" => {
                if let (Some(sid), Some(ctx_id)) =
                    (session_id, params.get("contextId").and_then(Value::as_str))
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.running_audio_contexts.remove(ctx_id);
                }
            }
            // Track persistent isolated-world execution context IDs per frameId:
            "Runtime.executionContextCreated" => {
                if let Some(sid) = session_id
                    && let Some(ctx) = params.get("context")
                    && ctx.get("name").and_then(Value::as_str) == Some(ISOLATED_WORLD_NAME)
                    && let Some(ctx_id) = ctx.get("id").and_then(Value::as_i64)
                    && let Some(fid) = ctx
                        .get("auxData")
                        .and_then(|a| a.get("frameId"))
                        .and_then(Value::as_str)
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.isolated_contexts.insert(fid.to_string(), ctx_id);
                }
            }
            "Runtime.executionContextDestroyed" => {
                if let (Some(sid), Some(ctx_id)) = (
                    session_id,
                    params.get("executionContextId").and_then(Value::as_i64),
                ) && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.isolated_contexts.retain(|_, id| *id != ctx_id);
                }
            }
            "Runtime.executionContextsCleared" => {
                if let Some(sid) = session_id
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.isolated_contexts.clear();
                }
            }
            // Reset per-session live sockets/audio when main frame navigates to a new document:
            "Page.frameNavigated" => {
                if let Some(sid) = session_id
                    && params["frame"].get("parentId").is_none()
                    && let Some(st) = self.sessions.get_mut(sid)
                {
                    st.open_websockets.clear();
                    st.running_audio_contexts.clear();
                }
            }
            "Target.attachedToTarget" => {
                if let Some(child_sid) = params.get("sessionId").and_then(Value::as_str) {
                    let target_type = params["targetInfo"]
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let target_id = params["targetInfo"]
                        .get("targetId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let waiting = params
                        .get("waitingForDebugger")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);

                    let fetch_id = self.send_event_command(
                        "Fetch.enable",
                        json!({
                            "patterns": [{ "urlPattern": "*" }],
                            "handleAuthRequests": true
                        }),
                        Some(child_sid),
                        deadline,
                    )?;

                    if target_type == "iframe" {
                        self.sessions.insert(
                            child_sid.to_string(),
                            SessionState {
                                target_id,
                                is_oopif: true,
                                ..Default::default()
                            },
                        );
                        self.pending_acks
                            .insert(fetch_id, (child_sid.to_string(), DomainAck::Fetch));
                        let page_id = self.send_event_command(
                            "Page.enable",
                            json!({}),
                            Some(child_sid),
                            deadline,
                        )?;
                        self.pending_acks
                            .insert(page_id, (child_sid.to_string(), DomainAck::Page));
                        let net_id = self.send_event_command(
                            "Network.enable",
                            json!({}),
                            Some(child_sid),
                            deadline,
                        )?;
                        self.pending_acks
                            .insert(net_id, (child_sid.to_string(), DomainAck::Network));
                        let wa_id = self.send_event_command(
                            "WebAudio.enable",
                            json!({}),
                            Some(child_sid),
                            deadline,
                        )?;
                        self.pending_acks
                            .insert(wa_id, (child_sid.to_string(), DomainAck::WebAudio));
                        let rt_id = self.send_event_command(
                            "Runtime.enable",
                            json!({}),
                            Some(child_sid),
                            deadline,
                        )?;
                        self.pending_acks
                            .insert(rt_id, (child_sid.to_string(), DomainAck::Runtime));
                        let preload_id = self.send_event_command(
                            "Page.addScriptToEvaluateOnNewDocument",
                            json!({
                                "source": ISOLATED_PRELOAD_LISTENER_JS,
                                "worldName": ISOLATED_WORLD_NAME
                            }),
                            Some(child_sid),
                            deadline,
                        )?;
                        self.pending_acks.insert(
                            preload_id,
                            (child_sid.to_string(), DomainAck::IsolatedPreload),
                        );
                        let _ = self.send_event_command(
                            "Target.setAutoAttach",
                            json!({
                                "autoAttach": true,
                                "waitForDebuggerOnStart": true,
                                "flatten": true
                            }),
                            Some(child_sid),
                            deadline,
                        );
                    }
                    if waiting {
                        let _ = self.send_event_command(
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                            Some(child_sid),
                            deadline,
                        );
                    }
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(detached_sid) = params.get("sessionId").and_then(Value::as_str) {
                    self.sessions.remove(detached_sid);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Private raw CDP RPC — NOT public so callers cannot bypass SSRF/policy controls!
    fn call(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, CdpError> {
        let now = std::time::Instant::now();
        let deadline = self
            .operation_deadline
            .map(|deadline| deadline.min(now + CDP_EXCHANGE_TIMEOUT))
            .unwrap_or(now + CDP_EXCHANGE_TIMEOUT);
        #[cfg(unix)]
        let (id, mut exchange_bytes) =
            self.send_no_wait_until(method, params, session_id, deadline)?;
        #[cfg(not(unix))]
        let id = self.send_no_wait(method, params, session_id)?;
        #[cfg(not(unix))]
        let mut exchange_bytes = 0usize;
        let mut exchange_frames = 1usize;

        loop {
            let mut buf = Vec::new();
            #[cfg(unix)]
            loop {
                if std::time::Instant::now() >= deadline {
                    return Err(CdpError::Io(std::io::Error::from(
                        std::io::ErrorKind::TimedOut,
                    )));
                }
                if self.rx.buffer().is_empty() {
                    wait_for_cdp_fd(self.rx.get_ref().as_raw_fd(), false, deadline)?;
                }
                let mut byte = [0u8; 1];
                let count = match self.rx.read(&mut byte) {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    result => result?,
                };
                if std::time::Instant::now() >= deadline {
                    return Err(CdpError::Io(std::io::Error::from(
                        std::io::ErrorKind::TimedOut,
                    )));
                }
                if count == 0 {
                    return Err(CdpError::Protocol(
                        "CDP pipe closed before NUL frame terminator".into(),
                    ));
                }
                exchange_bytes = exchange_bytes.saturating_add(count);
                if exchange_bytes > MAX_CDP_EXCHANGE_BYTES {
                    return Err(CdpError::MessageTooLarge);
                }
                if byte[0] == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > MAX_CDP_MSG_BYTES {
                    return Err(CdpError::MessageTooLarge);
                }
            }
            #[cfg(not(unix))]
            {
                let n = self
                    .rx
                    .by_ref()
                    .take((MAX_CDP_MSG_BYTES + 1) as u64)
                    .read_until(0u8, &mut buf)?;
                if n == 0 {
                    return Err(CdpError::Protocol("CDP pipe closed unexpectedly".into()));
                }
                if buf.len() > MAX_CDP_MSG_BYTES || buf.last() != Some(&0u8) {
                    return Err(CdpError::MessageTooLarge);
                }
                exchange_bytes = exchange_bytes.saturating_add(buf.len());
                if exchange_bytes > MAX_CDP_EXCHANGE_BYTES {
                    return Err(CdpError::MessageTooLarge);
                }
                buf.pop();
            }
            exchange_frames += 1;
            if exchange_frames > MAX_CDP_EXCHANGE_FRAMES {
                return Err(CdpError::Protocol(
                    "CDP exchange frame budget exceeded".into(),
                ));
            }
            if buf.is_empty() {
                continue;
            }
            let val: Value =
                serde_json::from_slice(&buf).map_err(|e| CdpError::Protocol(e.to_string()))?;
            if val.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = val.get("error") {
                    return Err(CdpError::Protocol(err.to_string()));
                }
                return Ok(val.get("result").cloned().unwrap_or(Value::Null));
            }
            if val.get("id").is_some() {
                self.process_response_ack(&val);
            } else if val.get("method").is_some() {
                self.handle_event(&val, deadline)?;
            }
        }
    }

    /// Attach to the initial page target and arm acknowledged B1 #2 & B1 #5 browser-owned domains.
    pub fn attach_initial_page(&mut self) -> Result<String, CdpError> {
        let targets = self.call("Target.getTargets", json!({}), None)?;
        let page_id = targets["targetInfos"]
            .as_array()
            .and_then(|arr| arr.iter().find(|t| t["type"] == "page"))
            .and_then(|t| t["targetId"].as_str())
            .ok_or_else(|| CdpError::Protocol("no initial page target".into()))?
            .to_string();
        let attached = self.call(
            "Target.attachToTarget",
            json!({ "targetId": page_id, "flatten": true }),
            None,
        )?;
        let sid = attached["sessionId"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| CdpError::Protocol("missing sessionId".into()))?;

        // Synchronously acknowledge every browser-owned domain on the main session!
        self.call(
            "Fetch.enable",
            json!({
                "patterns": [{ "urlPattern": "*" }],
                "handleAuthRequests": true
            }),
            Some(&sid),
        )?;
        self.call("Page.enable", json!({}), Some(&sid))?;
        self.call("Network.enable", json!({}), Some(&sid))?;
        self.call("WebAudio.enable", json!({}), Some(&sid))?;
        self.call("Runtime.enable", json!({}), Some(&sid))?;
        self.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({
                "source": ISOLATED_PRELOAD_LISTENER_JS,
                "worldName": ISOLATED_WORLD_NAME
            }),
            Some(&sid),
        )?;
        self.call(
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true
            }),
            Some(&sid),
        )?;

        self.sessions.insert(
            sid.clone(),
            SessionState {
                target_id: page_id,
                is_oopif: false,
                fetch_ack: true,
                page_ack: true,
                network_ack: true,
                webaudio_ack: true,
                runtime_ack: true,
                isolated_preload_ack: true,
                isolated_contexts: HashMap::new(),
                open_websockets: HashSet::new(),
                running_audio_contexts: HashSet::new(),
            },
        );
        Ok(sid)
    }

    /// Policy-gated navigation routed mandatorily through `Fetch.requestPaused` + `rb-net-proxy`.
    pub fn safe_navigate(&mut self, session_id: &str, raw_url: &str) -> Result<Value, CdpError> {
        let parsed = self.net_policy.validate_url_syntax(raw_url)?;
        check_loopback_port_policy(&parsed, &self.allowed_loopback_ports)?;

        let host = canonical_host(parsed.host_str().unwrap_or(""));
        match self.auth_policy.evaluate(&AgentAction::NavigateAgentTab {
            host,
            profile_kind: self.profile.kind(),
        }) {
            PolicyVerdict::Allow => {}
            PolicyVerdict::Deny { reason }
            | PolicyVerdict::RequireExplicitHumanApproval { reason } => {
                return Err(CdpError::PolicyDenied(reason));
            }
        }

        let result = self.call(
            "Page.navigate",
            json!({ "url": parsed.as_str() }),
            Some(session_id),
        )?;
        page_navigate_loader_id(&result)?;
        Ok(result)
    }

    /// Navigate through the browser-owned policy hooks and verify the committed main frame URL.
    pub fn navigate_and_verify(&mut self, raw_url: &str) -> Result<String, CdpError> {
        if !self.is_workflow_safe() {
            return Err(CdpError::PolicyDenied(
                "CDP session is not bound to a hardened ephemeral profile".into(),
            ));
        }
        let session_id = self.attach_initial_page()?;
        let initial_tree = self.call("Page.getFrameTree", json!({}), Some(&session_id))?;
        let expected_frame_id = initial_tree["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("missing main CDP frameId".into()))?
            .to_string();
        let navigation = self.safe_navigate(&session_id, raw_url)?;
        let (navigation_frame_id, loader_id) = page_navigate_loader_id(&navigation)?;
        if navigation_frame_id != expected_frame_id {
            return Err(CdpError::Protocol(
                "Page.navigate committed a different frameId".into(),
            ));
        }
        if !self.wait_document_complete(&session_id, 100) {
            return Err(CdpError::Protocol(
                "CDP document did not reach the complete state".into(),
            ));
        }
        let committed_tree = self.call("Page.getFrameTree", json!({}), Some(&session_id))?;
        let committed_url = verify_committed_main_frame(
            &committed_tree["frameTree"]["frame"],
            &expected_frame_id,
            &loader_id,
            &self.net_policy,
        )?;
        let evaluated = self.call(
            "Runtime.evaluate",
            json!({
                "expression": "document.location.href",
                "returnByValue": true,
                "awaitPromise": true
            }),
            Some(&session_id),
        )?;
        if evaluated.get("exceptionDetails").is_some() {
            return Err(CdpError::Protocol(
                "Runtime.evaluate returned exceptionDetails".into(),
            ));
        }
        let final_url = evaluated["result"]["value"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("missing final document URL".into()))?;
        let final_url = self.net_policy.validate_url_syntax(final_url)?;
        if final_url.scheme() != "https" || final_url != committed_url {
            return Err(CdpError::Protocol(
                "final URL did not match the committed main frame".into(),
            ));
        }
        Ok(final_url.to_string())
    }

    pub fn navigate_and_verify_until(
        &mut self,
        raw_url: &str,
        deadline: std::time::Instant,
    ) -> Result<String, CdpError> {
        let previous_deadline = self.operation_deadline.replace(deadline);
        let result = self.navigate_and_verify(raw_url);
        self.operation_deadline = previous_deadline;
        result
    }

    /// Private helper — NEVER `pub` so arbitrary JS cannot be evaluated outside policy boundaries.
    fn wait_js_true_internal(&mut self, session_id: &str, expr: &str, max_checks: usize) -> bool {
        for _ in 0..max_checks {
            if let Ok(r) = self.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(session_id),
            ) && r["result"]["value"] == true
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    /// Wait until `document.readyState === "complete"` (processing proxy auth & OOPIF events).
    pub fn wait_document_complete(&mut self, session_id: &str, max_checks: usize) -> bool {
        self.wait_js_true_internal(session_id, "document.readyState==='complete'", max_checks)
    }

    /// Wait until the target URL has committed AND `document.readyState === "complete"`.
    pub fn wait_url_complete(
        &mut self,
        session_id: &str,
        expected_url: &str,
        max_checks: usize,
    ) -> bool {
        let Ok(expected_json) = serde_json::to_string(expected_url) else {
            return false;
        };
        let expr = format!("document.readyState==='complete' && location.href==={expected_json}");
        self.wait_js_true_internal(session_id, &expr, max_checks)
    }

    /// Pump pending CDP events (proxy auth, `Fetch.requestPaused`, `Network.webSocket*`,
    /// `WebAudio.*`, `Target.attachedToTarget`) for `rounds` round-trips.
    pub fn pump_events(&mut self, session_id: &str, rounds: usize) {
        for _ in 0..rounds {
            let _ = self.call("Page.getFrameTree", json!({}), Some(session_id));
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Probe a single frame inside its persistent pristine V8 isolated world (`rb-evict-isolated`),
    /// immune to page JS prototype/global tampering and preserving edited `contenteditable`/`password`
    /// flags across focus changes. Returns `None` on ANY missing context, error, or non-bool field.
    fn probe_frame_isolated(
        &mut self,
        session_id: &str,
        frame_id: &str,
    ) -> Option<(bool, bool, bool)> {
        let ctx_id = self
            .sessions
            .get(session_id)?
            .isolated_contexts
            .get(frame_id)
            .copied()?;
        let res = self
            .call(
                "Runtime.evaluate",
                json!({
                    "contextId": ctx_id,
                    "expression": ISOLATED_DOM_PROBE_JS,
                    "returnByValue": true
                }),
                Some(session_id),
            )
            .ok()?;
        let v = res.get("result")?.get("value")?;
        let media = v.get("media")?.as_bool()?;
        let form_dirty = v.get("formDirty")?.as_bool()?;
        let notifications = v.get("notifications")?.as_bool()?;
        Some((media, form_dirty, notifications))
    }

    /// B1 #5 browser-owned cross-frame / OOPIF live tab state probe:
    /// - Reconciles ALL browser `iframe` targets (`Target.getTargets`, failing closed if missing)
    ///   against attached sessions and verifies explicit CDP ACKs for all browser-owned domains.
    /// - Probes EVERY frame in EVERY session's `Page.getFrameTree` inside its persistent isolated
    ///   V8 world (`rb-evict-isolated`), requiring complete typed boolean responses.
    /// - Snapshots browser-owned WebSocket & Web Audio state AFTER all probe round-trips so newly
    ///   processed events are never missed.
    pub fn probe_live_tab_state(
        &mut self,
        session_id: &str,
        is_active: bool,
        is_pinned: bool,
    ) -> TabLiveProbe {
        let mut probe = TabLiveProbe::all_unknown();
        probe.is_active = if is_active {
            SignalState::Active
        } else {
            SignalState::Inactive
        };
        probe.is_pinned = if is_pinned {
            SignalState::Active
        } else {
            SignalState::Inactive
        };

        // 1. Discover ALL live `iframe` targets; fail closed if `targetInfos` is missing/malformed!
        let Ok(targets) = self.call("Target.getTargets", json!({}), None) else {
            return probe;
        };
        let Some(target_infos) = targets.get("targetInfos").and_then(Value::as_array) else {
            return probe;
        };
        let browser_iframe_target_ids: HashSet<String> = target_infos
            .iter()
            .filter(|t| t.get("type").and_then(Value::as_str) == Some("iframe"))
            .filter_map(|t| {
                t.get("targetId")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();

        // 2. Verify main session exists and has acknowledged browser-owned domain enablement.
        let Some(main_state) = self.sessions.get(session_id) else {
            return probe;
        };
        if !main_state.is_fully_instrumented() {
            return probe;
        }

        // 3. Reconcile EVERY browser `iframe` target against our attached, fully ACKed OOPIF sessions!
        let mut attached_oopif_tids = HashSet::new();
        let mut oopif_sids = Vec::new();
        let mut any_oopif_unverified = false;

        for (sid, st) in &self.sessions {
            if st.is_oopif {
                attached_oopif_tids.insert(st.target_id.clone());
                if !st.is_fully_instrumented() {
                    any_oopif_unverified = true;
                }
                oopif_sids.push(sid.clone());
            }
        }
        for tid in &browser_iframe_target_ids {
            if !attached_oopif_tids.contains(tid) {
                any_oopif_unverified = true;
            }
        }

        // 4. Probe EVERY frame in the main target's frame tree inside persistent isolated V8 worlds!
        let Ok(main_tree) = self.call("Page.getFrameTree", json!({}), Some(session_id)) else {
            return probe;
        };
        let mut main_frames = Vec::new();
        collect_frame_ids(&main_tree["frameTree"], &mut main_frames);
        if main_frames.is_empty() {
            return probe;
        }

        let mut media_active = false;
        let mut form_dirty = false;
        let mut notif_active = false;
        let mut child_active = false;
        let mut any_frame_failed = false;

        for (idx, fid) in main_frames.iter().enumerate() {
            match self.probe_frame_isolated(session_id, fid) {
                Some((m, d, n)) => {
                    if m {
                        media_active = true;
                    }
                    if d {
                        form_dirty = true;
                    }
                    if n {
                        notif_active = true;
                    }
                    if idx > 0 && (m || d || n) {
                        child_active = true;
                    }
                }
                None => {
                    any_frame_failed = true;
                }
            }
        }

        // 5. Probe EVERY frame in EVERY attached OOPIF target's frame tree inside isolated V8 worlds!
        for oopif_sid in &oopif_sids {
            let Ok(sub_tree) = self.call("Page.getFrameTree", json!({}), Some(oopif_sid)) else {
                any_oopif_unverified = true;
                continue;
            };
            let mut sub_frames = Vec::new();
            collect_frame_ids(&sub_tree["frameTree"], &mut sub_frames);
            if sub_frames.is_empty() {
                any_oopif_unverified = true;
                continue;
            }
            for fid in sub_frames {
                match self.probe_frame_isolated(oopif_sid, &fid) {
                    Some((m, d, n)) => {
                        if m {
                            media_active = true;
                            child_active = true;
                        }
                        if d {
                            form_dirty = true;
                            child_active = true;
                        }
                        if n {
                            notif_active = true;
                            child_active = true;
                        }
                    }
                    None => {
                        any_oopif_unverified = true;
                    }
                }
            }
        }

        // 6. Re-enumerate browser targets AFTER all frame probes complete so any newly created
        //    cross-origin iframe whose attach event hasn't completed yet cannot escape reconciliation!
        let Ok(post_targets) = self.call("Target.getTargets", json!({}), None) else {
            return probe;
        };
        let Some(post_target_infos) = post_targets.get("targetInfos").and_then(Value::as_array)
        else {
            return probe;
        };
        let probed_oopif_tids: HashSet<String> = oopif_sids
            .iter()
            .filter_map(|sid| self.sessions.get(sid).map(|st| st.target_id.clone()))
            .collect();
        for t in post_target_infos {
            if t.get("type").and_then(Value::as_str) == Some("iframe") {
                match t.get("targetId").and_then(Value::as_str) {
                    Some(tid) if probed_oopif_tids.contains(tid) => {}
                    _ => {
                        any_oopif_unverified = true;
                    }
                }
            }
        }

        // 7. Snapshot browser-owned WebSocket & Web Audio state AFTER final target reconciliation
        //    so events arriving during frame probing and target re-enumeration are never missed!
        let mut websocket_active = false;
        let mut webaudio_active = false;
        if let Some(st) = self.sessions.get(session_id) {
            if !st.open_websockets.is_empty() {
                websocket_active = true;
            }
            if !st.running_audio_contexts.is_empty() {
                webaudio_active = true;
            }
        } else {
            any_frame_failed = true;
        }
        for (sid, st) in &self.sessions {
            if st.is_oopif {
                if !st.open_websockets.is_empty() {
                    websocket_active = true;
                    child_active = true;
                }
                if !st.running_audio_contexts.is_empty() {
                    webaudio_active = true;
                    child_active = true;
                }
                if !oopif_sids.contains(sid) || !st.is_fully_instrumented() {
                    any_oopif_unverified = true;
                }
            }
        }

        let to_sig = |active: bool, uncertain: bool| {
            if active {
                SignalState::Active
            } else if uncertain {
                SignalState::Unknown
            } else {
                SignalState::Inactive
            }
        };

        let dom_uncertain = any_frame_failed || any_oopif_unverified;
        probe.media_playing = to_sig(media_active, dom_uncertain);
        probe.form_dirty = to_sig(form_dirty, dom_uncertain);
        probe.notifications_allowed = to_sig(notif_active, dom_uncertain);
        probe.websocket_open = to_sig(websocket_active, any_oopif_unverified);
        probe.web_audio_active = to_sig(webaudio_active, any_oopif_unverified);
        probe.cross_origin_frame_work = to_sig(child_active, dom_uncertain);

        probe
    }

    pub fn close(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for CdpPipeClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;
    #[cfg(unix)]
    use std::io::BufRead;

    #[cfg(unix)]
    fn pipe_response(stream: &mut UnixStream, value: Value) {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(0);
        stream.write_all(&bytes).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cdp_pipe_requires_a_nul_terminated_response() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut request = Vec::new();
            let mut reader = BufReader::new(server.try_clone().unwrap());
            reader.read_until(0, &mut request).unwrap();
            server.write_all(br#"{"id":1,"result":{}}"#).unwrap();
        });
        let mut transport = CdpPipeTransport::from_stream(client).unwrap();
        let response = transport.exchange("Runtime.enable", json!({}), None);
        assert!(
            matches!(response, Err(CdpError::Protocol(ref message)) if message.contains("NUL frame terminator")),
            "unexpected truncated-frame result: {response:?}"
        );
        responder.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cdp_pipe_rejects_protocol_errors_and_enforces_frame_budget() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut request = Vec::new();
            reader.read_until(0, &mut request).unwrap();
            pipe_response(&mut server, json!({"id":1,"error":{"message":"rejected"}}));
        });
        let mut transport = CdpPipeTransport::from_stream(client).unwrap();
        let response = transport.exchange("Runtime.enable", json!({}), None);
        assert!(
            matches!(response, Err(CdpError::Protocol(ref message)) if message.contains("rejected")),
            "unexpected protocol-error result: {response:?}"
        );
        responder.join().unwrap();

        let (client, mut server) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut request = Vec::new();
            reader.read_until(0, &mut request).unwrap();
            for _ in 0..MAX_CDP_EXCHANGE_FRAMES {
                pipe_response(&mut server, json!({"id":999,"result":{}}));
            }
        });
        let mut transport = CdpPipeTransport::from_stream(client).unwrap();
        let response = transport.exchange("Runtime.enable", json!({}), None);
        assert!(
            matches!(response, Err(CdpError::Protocol(ref message)) if message.contains("frame budget")),
            "unexpected frame-budget result: {response:?}"
        );
        responder.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cdp_pipe_rejects_policy_disallowed_final_evaluated_url() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut frame_tree_calls = 0;
            loop {
                let mut request = Vec::new();
                if reader.read_until(0, &mut request).unwrap() == 0 {
                    break;
                }
                let parsed: Value = serde_json::from_slice(&request[..request.len() - 1]).unwrap();
                let id = parsed["id"].as_u64().unwrap();
                let result = match parsed["method"].as_str().unwrap() {
                    "Target.getTargets" => json!({
                        "targetInfos": [{ "type": "page", "targetId": "page" }]
                    }),
                    "Target.attachToTarget" => json!({"sessionId":"session"}),
                    "Page.getFrameTree" => {
                        frame_tree_calls += 1;
                        if frame_tree_calls == 1 {
                            json!({"frameTree":{"frame":{"id":"main-frame"}}})
                        } else {
                            json!({"frameTree":{"frame":{
                                "id":"main-frame",
                                "loaderId":"new-loader",
                                "url":"https://example.com/"
                            }}})
                        }
                    }
                    "Page.navigate" => json!({
                        "frameId":"main-frame",
                        "loaderId":"new-loader"
                    }),
                    "Runtime.evaluate" => json!({
                        "result":{"type":"string","value":"file:///etc/passwd"}
                    }),
                    method => panic!("unexpected CDP method {method}"),
                };
                pipe_response(&mut server, json!({"id":id,"result":result}));
            }
        });
        let mut transport = CdpPipeTransport::from_stream(client).unwrap();
        assert!(matches!(
            transport.inspect_and_navigate("https://example.com/", &NetworkPolicy::default()),
            Err(CdpError::NetPolicy(_))
        ));
        drop(transport);
        responder.join().unwrap();
    }

    #[test]
    fn page_navigate_error_text_is_rejected() {
        let result = page_navigate_loader_id(&json!({
            "frameId":"main-frame",
            "loaderId":"new-loader",
            "errorText":"net::ERR_CONNECTION_REFUSED"
        }));
        assert!(
            matches!(result, Err(CdpError::Protocol(message)) if message.contains("navigation error"))
        );
    }

    #[test]
    fn stale_main_frame_with_different_loader_id_is_rejected() {
        let result = verify_committed_main_frame(
            &json!({
                "id":"main-frame",
                "loaderId":"previous-loader",
                "url":"https://previous.example/"
            }),
            "main-frame",
            "new-loader",
            &NetworkPolicy::default(),
        );
        assert!(matches!(result, Err(CdpError::Protocol(message)) if message.contains("loaderId")));
    }

    #[test]
    fn committed_main_frame_preserves_url_fragment() {
        let committed = verify_committed_main_frame(
            &json!({
                "id":"main-frame",
                "loaderId":"new-loader",
                "url":"https://example.com/page",
                "urlFragment":"#section"
            }),
            "main-frame",
            "new-loader",
            &NetworkPolicy::default(),
        )
        .unwrap();
        assert_eq!(committed.as_str(), "https://example.com/page#section");
    }

    #[cfg(unix)]
    #[test]
    fn cdp_pipe_stall_observes_absolute_deadline() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut request = Vec::new();
            reader.read_until(0, &mut request).unwrap();
            std::thread::sleep(CDP_EXCHANGE_TIMEOUT + std::time::Duration::from_secs(1));
            pipe_response(&mut server, json!({"id":1,"result":{}}));
        });
        let mut transport = CdpPipeTransport::from_stream(client).unwrap();
        let started = std::time::Instant::now();
        let response = transport.exchange("Runtime.enable", json!({}), None);
        assert!(
            matches!(response, Err(CdpError::Io(ref error)) if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)),
            "unexpected stall result: {response:?}"
        );
        assert!(started.elapsed() < CDP_EXCHANGE_TIMEOUT + std::time::Duration::from_secs(2));
        responder.join().unwrap();
    }

    #[test]
    fn refuses_human_profile_before_spawning_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "personal").unwrap();
        let res = CdpPipeClient::launch(human, CdpLaunchConfig::default());
        assert!(matches!(res, Err(CdpError::HumanProfileForbidden)));
    }

    #[test]
    fn validates_strict_proxy_origin_matching() {
        assert!(is_our_proxy_origin("http://127.0.0.1:41234", 41234));
        assert!(is_our_proxy_origin("127.0.0.1:41234", 41234));
        assert!(!is_our_proxy_origin("https://127.0.0.1:41234", 41234));
        assert!(!is_our_proxy_origin("http://127.0.0.1:41234/path", 41234));
        assert!(!is_our_proxy_origin("http://127.0.0.1:41235", 41234));
        assert!(!is_our_proxy_origin("http://evil.example:41234", 41234));
        assert!(!is_our_proxy_origin(
            "https://127.0.0.1.evil.test:41234",
            41234
        ));
    }
}
