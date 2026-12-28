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
use std::io::Read;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::path::Path;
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
use serde_json::{Value, json};
use thiserror::Error;
use url::Host;
use zeroize::Zeroize;

pub const MAX_CDP_MSG_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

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
    #[error("timed out after {0:?} waiting for Chromium CDP response (child killed)")]
    Timeout(std::time::Duration),
    #[error("CDP connection is dead after an earlier timeout/I/O failure (child killed)")]
    Dead,
}

/// Default overall deadline for a single blocking CDP call (all pipe reads included).
pub const DEFAULT_CDP_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Write all of `buf` to `tx` without ever blocking past `deadline` (non-blocking fd + `POLLOUT`
/// partial-write loop). Errors with `CdpError::Timeout` when the deadline elapses.
#[cfg(unix)]
fn write_all_deadline(
    tx: &mut File,
    mut buf: &[u8],
    deadline: std::time::Instant,
    total: std::time::Duration,
) -> Result<(), CdpError> {
    let fd = tx.as_raw_fd();
    // SAFETY: `fd` is a valid descriptor owned by `tx`.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 {
            return Err(CdpError::Io(std::io::Error::last_os_error()));
        }
        if fl & libc::O_NONBLOCK == 0 && libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(CdpError::Io(std::io::Error::last_os_error()));
        }
    }
    while !buf.is_empty() {
        // Monotonic deadline check on EVERY iteration (short writes / EINTR cannot extend it).
        if std::time::Instant::now() >= deadline {
            return Err(CdpError::Timeout(total));
        }
        match tx.write(buf) {
            Ok(0) => {
                return Err(CdpError::Io(std::io::ErrorKind::WriteZero.into()));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(CdpError::Timeout(total));
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                // SAFETY: `pfd` is a valid pollfd for one descriptor owned by `tx`.
                let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if rc < 0 {
                    let e = std::io::Error::last_os_error();
                    if e.kind() != std::io::ErrorKind::Interrupted {
                        return Err(CdpError::Io(e));
                    }
                } else if rc == 0 {
                    return Err(CdpError::Timeout(total));
                }
            }
            Err(e) => return Err(CdpError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_all_deadline(
    tx: &mut File,
    buf: &[u8],
    _deadline: std::time::Instant,
    _total: std::time::Duration,
) -> Result<(), CdpError> {
    tx.write_all(buf)?;
    Ok(())
}

/// Deadline-bound write; on any failure kills and reaps `child` so the caller can run cleanup.
fn send_bounded(
    tx: &mut File,
    child: &mut Child,
    buf: &[u8],
    deadline: std::time::Instant,
    total: std::time::Duration,
) -> Result<(), CdpError> {
    let r =
        write_all_deadline(tx, buf, deadline, total).and_then(|_| tx.flush().map_err(Into::into));
    if r.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    r
}

/// Read one NUL-terminated CDP message from `rx`, never blocking past `deadline`.
/// Returns `Ok(None)` on EOF. Errors with `CdpError::Timeout` when the deadline elapses.
#[cfg(unix)]
fn read_cdp_message(
    rx: &mut BufReader<File>,
    deadline: std::time::Instant,
    total: std::time::Duration,
) -> Result<Option<Vec<u8>>, CdpError> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        // Monotonic deadline check on EVERY iteration, including when data is already buffered.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CdpError::Timeout(total));
        }
        if rx.buffer().is_empty() {
            let mut pfd = libc::pollfd {
                fd: rx.get_ref().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: `pfd` is a valid pollfd for one descriptor owned by `rx`.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(CdpError::Io(e));
            }
            if rc == 0 {
                return Err(CdpError::Timeout(total));
            }
        }
        let chunk = rx.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        }
        let (take, found) = match chunk.iter().position(|b| *b == 0) {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        buf.extend_from_slice(&chunk[..take]);
        rx.consume(take);
        if buf.len() > MAX_CDP_MSG_BYTES + 1 {
            return Err(CdpError::MessageTooLarge);
        }
        if found {
            return Ok(Some(buf));
        }
    }
}

#[cfg(not(unix))]
fn read_cdp_message(
    rx: &mut BufReader<File>,
    _deadline: std::time::Instant,
    _total: std::time::Duration,
) -> Result<Option<Vec<u8>>, CdpError> {
    let mut buf = Vec::new();
    let n = rx
        .by_ref()
        .take((MAX_CDP_MSG_BYTES + 1) as u64)
        .read_until(0u8, &mut buf)?;
    Ok(if n == 0 { None } else { Some(buf) })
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
    /// Overall deadline applied to each blocking CDP call.
    call_timeout: std::time::Duration,
    /// Deadline of the in-flight `call()`, shared by its writes, reads and event-handler writes.
    op_deadline: Option<std::time::Instant>,
    /// Set after any timeout / I/O / framing failure: the child is killed and every later call
    /// fails immediately with [`CdpError::Dead`] instead of reading buffered pipe data.
    dead: bool,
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
        if !Path::new(&cfg.chrome_binary).exists() {
            return Err(CdpError::Launch(format!(
                "Chrome binary not found at {}",
                cfg.chrome_binary.display()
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

        let mut cmd = Command::new(&cfg.chrome_binary);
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
            call_timeout: DEFAULT_CDP_CALL_TIMEOUT,
            op_deadline: None,
            dead: false,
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

    pub fn proxy_stats(&self) -> &Arc<ProxyStats> {
        self.proxy.stats()
    }

    /// `true` once any CDP call timed out, hit an I/O/framing failure or otherwise poisoned the
    /// client (the child is already killed and reaped). Helpers that deliberately swallow
    /// per-call errors (`wait_document_complete`, `pump_events`, `probe_live_tab_state`) never
    /// surface that, so callers that must not report success after a failure check this.
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn cdp_blocked_requests(&self) -> usize {
        self.cdp_blocked_requests.load(Ordering::Relaxed)
    }

    pub fn attached_oopif_count(&self) -> usize {
        self.sessions.values().filter(|s| s.is_oopif).count()
    }

    /// Fire-and-forget CDP message with guaranteed wire-buffer zeroization after write.
    fn send_no_wait(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CdpError> {
        if self.dead {
            return Err(CdpError::Dead);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let mut wire = serde_json::to_vec(&msg).map_err(|e| CdpError::Protocol(e.to_string()))?;
        wire.push(0u8);
        let total = self.call_timeout;
        let deadline = self
            .op_deadline
            .unwrap_or_else(|| std::time::Instant::now() + total);
        let write_res = send_bounded(&mut self.tx, &mut self.child, &wire, deadline, total);
        wire.zeroize();
        write_res?;
        Ok(id)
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
    fn handle_event(&mut self, msg: &Value) -> Result<(), CdpError> {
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
                    self.send_no_wait(
                        "Fetch.continueWithAuth",
                        json!({ "requestId": req_id, "authChallengeResponse": auth_resp }),
                        session_id,
                    )?;
                }
            }
            "Fetch.requestPaused" => {
                if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                    if self.check_paused_request_allowed(params) {
                        self.send_no_wait(
                            "Fetch.continueRequest",
                            json!({ "requestId": req_id }),
                            session_id,
                        )?;
                    } else {
                        self.cdp_blocked_requests.fetch_add(1, Ordering::Relaxed);
                        self.send_no_wait(
                            "Fetch.failRequest",
                            json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                            session_id,
                        )?;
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

                    let fetch_id = self.send_no_wait(
                        "Fetch.enable",
                        json!({
                            "patterns": [{ "urlPattern": "*" }],
                            "handleAuthRequests": true
                        }),
                        Some(child_sid),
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
                        let page_id =
                            self.send_no_wait("Page.enable", json!({}), Some(child_sid))?;
                        self.pending_acks
                            .insert(page_id, (child_sid.to_string(), DomainAck::Page));
                        let net_id =
                            self.send_no_wait("Network.enable", json!({}), Some(child_sid))?;
                        self.pending_acks
                            .insert(net_id, (child_sid.to_string(), DomainAck::Network));
                        let wa_id =
                            self.send_no_wait("WebAudio.enable", json!({}), Some(child_sid))?;
                        self.pending_acks
                            .insert(wa_id, (child_sid.to_string(), DomainAck::WebAudio));
                        let rt_id =
                            self.send_no_wait("Runtime.enable", json!({}), Some(child_sid))?;
                        self.pending_acks
                            .insert(rt_id, (child_sid.to_string(), DomainAck::Runtime));
                        let preload_id = self.send_no_wait(
                            "Page.addScriptToEvaluateOnNewDocument",
                            json!({
                                "source": ISOLATED_PRELOAD_LISTENER_JS,
                                "worldName": ISOLATED_WORLD_NAME
                            }),
                            Some(child_sid),
                        )?;
                        self.pending_acks.insert(
                            preload_id,
                            (child_sid.to_string(), DomainAck::IsolatedPreload),
                        );
                        self.send_no_wait(
                            "Target.setAutoAttach",
                            json!({
                                "autoAttach": true,
                                "waitForDebuggerOnStart": true,
                                "flatten": true
                            }),
                            Some(child_sid),
                        )?;
                    }
                    if waiting {
                        self.send_no_wait(
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                            Some(child_sid),
                        )?;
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
        if self.dead {
            return Err(CdpError::Dead);
        }
        let total = self.call_timeout;
        let deadline = std::time::Instant::now() + total;
        let prev = self.op_deadline.replace(deadline);
        let r = self.call_inner(method, params, session_id, deadline, total);
        self.op_deadline = prev;
        if matches!(
            r,
            Err(CdpError::Timeout(_)
                | CdpError::Io(_)
                | CdpError::MessageTooLarge
                | CdpError::Dead)
        ) {
            self.mark_dead();
        }
        r
    }

    /// Kill + reap the child and poison this client: no later call may read buffered data.
    fn mark_dead(&mut self) {
        self.dead = true;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn call_inner(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        deadline: std::time::Instant,
        total: std::time::Duration,
    ) -> Result<Value, CdpError> {
        let id = self.send_no_wait(method, params, session_id)?;
        loop {
            // Deadline checked on every event-loop iteration (buffered events cannot extend it).
            if std::time::Instant::now() >= deadline {
                return Err(CdpError::Timeout(total));
            }
            let mut buf = match read_cdp_message(&mut self.rx, deadline, total) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return Err(CdpError::Protocol("CDP pipe closed unexpectedly".into()));
                }
                Err(e) => return Err(e),
            };
            if buf.len() > MAX_CDP_MSG_BYTES {
                return Err(CdpError::MessageTooLarge);
            }
            if buf.last() == Some(&0u8) {
                buf.pop();
            }
            if buf.is_empty() {
                continue;
            }
            // Parse time is bounded by the `MAX_CDP_MSG_BYTES` cap above; the deadline is still
            // re-checked after parsing so a slow parse can never yield a late success.
            let mut val: Value =
                serde_json::from_slice(&buf).map_err(|e| CdpError::Protocol(e.to_string()))?;
            if std::time::Instant::now() >= deadline {
                return Err(CdpError::Timeout(total));
            }
            if val.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = val.get("error") {
                    return Err(CdpError::Protocol(err.to_string()));
                }
                // Move (not clone) the result out; then re-check the deadline.
                let result = val
                    .get_mut("result")
                    .map(Value::take)
                    .unwrap_or(Value::Null);
                if std::time::Instant::now() >= deadline {
                    return Err(CdpError::Timeout(total));
                }
                return Ok(result);
            }
            if val.get("id").is_some() {
                self.process_response_ack(&val);
            } else if val.get("method").is_some() {
                self.handle_event(&val)?;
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

        self.call(
            "Page.navigate",
            json!({ "url": parsed.as_str() }),
            Some(session_id),
        )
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

    /// Override the overall per-call CDP deadline (default [`DEFAULT_CDP_CALL_TIMEOUT`]).
    pub fn set_call_timeout(&mut self, t: std::time::Duration) {
        self.call_timeout = t;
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

    #[test]
    fn refuses_human_profile_before_spawning_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "personal").unwrap();
        let res = CdpPipeClient::launch(human, CdpLaunchConfig::default());
        assert!(matches!(res, Err(CdpError::HumanProfileForbidden)));
    }

    #[cfg(unix)]
    #[test]
    fn stalled_pipe_read_times_out_instead_of_blocking() {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // Writer end held open (stalled child) but never written to.
        let _w_keep = unsafe { File::from_raw_fd(fds[1]) };
        let mut rx = BufReader::new(unsafe { File::from_raw_fd(fds[0]) });
        let total = std::time::Duration::from_millis(150);
        let start = std::time::Instant::now();
        let res = read_cdp_message(&mut rx, start + total, total);
        assert!(matches!(res, Err(CdpError::Timeout(_))), "{res:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn stalled_pipe_write_times_out_and_kills_child() {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // Read side held open but never drained (stalled child).
        let _r_keep = unsafe { File::from_raw_fd(fds[0]) };
        let mut tx = unsafe { File::from_raw_fd(fds[1]) };
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let total = std::time::Duration::from_millis(200);
        let start = std::time::Instant::now();
        // Far larger than any pipe buffer: must fill it and then time out.
        let big = vec![b'x'; 8 * 1024 * 1024];
        let res = send_bounded(&mut tx, &mut child, &big, start + total, total);
        assert!(matches!(res, Err(CdpError::Timeout(_))), "{res:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // Child was killed and reaped: try_wait reports an already-collected status or error.
        assert!(child.try_wait().map(|s| s.is_some()).unwrap_or(true));
    }

    #[cfg(unix)]
    #[test]
    fn pipe_read_returns_message_then_eof_and_partial_message_times_out() {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut w = unsafe { File::from_raw_fd(fds[1]) };
        let mut rx = BufReader::new(unsafe { File::from_raw_fd(fds[0]) });
        let total = std::time::Duration::from_millis(150);
        w.write_all(b"{\"id\":1}\0{\"id\"").unwrap();
        let dl = std::time::Instant::now() + total;
        assert_eq!(
            read_cdp_message(&mut rx, dl, total).unwrap().unwrap(),
            b"{\"id\":1}\0"
        );
        // Truncated second message with writer still open -> timeout, not a hang.
        let dl = std::time::Instant::now() + total;
        assert!(matches!(
            read_cdp_message(&mut rx, dl, total),
            Err(CdpError::Timeout(_))
        ));
        drop(w);
    }

    #[cfg(unix)]
    struct Fake {
        client: CdpPipeClient,
        /// Chromium -> client pipe (test writes events here).
        c2p_w: File,
        /// Dup of the client -> Chromium write end (test can saturate it).
        p2c_w_dup: File,
        /// Chromium-side read end of client -> Chromium pipe.
        p2c_r: File,
        pid: u32,
        _tmp: tempfile::TempDir,
    }

    #[cfg(unix)]
    fn fake_client(call_timeout: std::time::Duration) -> Fake {
        use std::os::fd::FromRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let profile = mgr.open_or_create(ProfileKind::Agent, "fake").unwrap();
        let mut p2c = [0 as libc::c_int; 2];
        let mut c2p = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(p2c.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(c2p.as_mut_ptr()) }, 0);
        let dup = unsafe { libc::dup(p2c[1]) };
        assert!(dup >= 0);
        let child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id();
        let proxy = LocalEnforcementProxy::start(
            ProxyConfig::default(),
            ContentFilter::from_rules(Vec::<String>::new()),
        )
        .unwrap();
        let client = CdpPipeClient {
            child,
            tx: unsafe { File::from_raw_fd(p2c[1]) },
            rx: BufReader::new(unsafe { File::from_raw_fd(c2p[0]) }),
            next_id: AtomicU64::new(1),
            profile,
            net_policy: NetworkPolicy::default(),
            auth_policy: ExternalAuthPolicy::default(),
            allowed_loopback_ports: Vec::new(),
            content_filter: ContentFilter::from_rules(Vec::<String>::new()),
            proxy,
            sessions: HashMap::new(),
            pending_acks: HashMap::new(),
            redirect_tracks: HashMap::new(),
            redirect_order: VecDeque::new(),
            cdp_blocked_requests: AtomicUsize::new(0),
            call_timeout,
            op_deadline: None,
            dead: false,
        };
        Fake {
            client,
            c2p_w: unsafe { File::from_raw_fd(c2p[1]) },
            p2c_w_dup: unsafe { File::from_raw_fd(dup) },
            p2c_r: unsafe { File::from_raw_fd(p2c[0]) },
            pid,
            _tmp: tmp,
        }
    }

    #[cfg(unix)]
    fn process_gone(pid: u32) -> bool {
        // Reaped by `Child::wait` => signal 0 reports ESRCH.
        unsafe { libc::kill(pid as libc::pid_t, 0) != 0 }
    }

    #[cfg(unix)]
    #[test]
    fn event_handler_write_timeout_propagates_and_poisons_client() {
        let Fake {
            mut client,
            mut c2p_w,
            p2c_w_dup,
            mut p2c_r,
            pid,
            _tmp,
        } = fake_client(std::time::Duration::from_millis(400));
        // Fake Chromium: read the request, saturate the client's write pipe, then emit an event
        // whose handler must write (and therefore stall).
        let t = std::thread::spawn(move || {
            use std::io::Read;
            let mut one = [0u8; 1];
            loop {
                p2c_r.read_exact(&mut one).unwrap();
                if one[0] == 0 {
                    break;
                }
            }
            let mut dup = p2c_w_dup;
            let fd = dup.as_raw_fd();
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
            let junk = [b'x'; 4096];
            while dup.write(&junk).is_ok() {}
            c2p_w
                .write_all(
                    b"{\"method\":\"Fetch.authRequired\",\"params\":{\"requestId\":\"r1\",\"authChallenge\":{\"source\":\"Server\"}}}\0",
                )
                .unwrap();
            (c2p_w, dup, p2c_r)
        });
        let start = std::time::Instant::now();
        let r = client.call("Browser.getVersion", json!({}), None);
        assert!(matches!(r, Err(CdpError::Timeout(_))), "{r:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let keep = t.join().unwrap();
        assert!(client.dead);
        assert!(process_gone(pid), "child must be killed and reaped");
        // Later calls fail immediately with a typed error, even if a response is now buffered.
        let (mut c2p_w, _dup, _r) = keep;
        c2p_w.write_all(b"{\"id\":2,\"result\":{}}\0").unwrap();
        let t0 = std::time::Instant::now();
        let r2 = client.call("Browser.getVersion", json!({}), None);
        assert!(matches!(r2, Err(CdpError::Dead)), "{r2:?}");
        assert!(t0.elapsed() < std::time::Duration::from_millis(100));
        let r3 = client.send_no_wait("X.y", json!({}), None);
        assert!(matches!(r3, Err(CdpError::Dead)), "{r3:?}");
    }

    #[cfg(unix)]
    #[test]
    fn swallowing_helpers_still_expose_a_dead_client() {
        let Fake {
            mut client,
            c2p_w: _c2p_w,
            p2c_w_dup: _dup,
            p2c_r: _r,
            pid,
            _tmp,
        } = fake_client(std::time::Duration::from_millis(150));
        assert!(!client.is_dead());
        // No response ever arrives: the call times out, kills the child, and the swallowing
        // helpers return normally (`false` / unit) while the client is poisoned.
        assert!(!client.wait_document_complete("s", 1));
        assert!(client.is_dead());
        assert!(process_gone(pid), "child must be killed and reaped");
        client.pump_events("s", 2);
        assert!(client.is_dead());
    }

    #[cfg(unix)]
    #[test]
    fn continuous_buffered_events_cannot_exceed_call_deadline() {
        let Fake {
            mut client,
            c2p_w,
            p2c_w_dup: _d,
            p2c_r: _r,
            pid: _,
            _tmp,
        } = fake_client(std::time::Duration::from_millis(100));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let t = std::thread::spawn(move || {
            let mut w = c2p_w;
            let ev = b"{\"method\":\"Noop.event\",\"params\":{}}\0".repeat(64);
            while !stop2.load(Ordering::Relaxed) {
                if w.write_all(&ev).is_err() {
                    break;
                }
            }
        });
        let start = std::time::Instant::now();
        let r = client.call("Browser.getVersion", json!({}), None);
        stop.store(true, Ordering::Relaxed);
        drop(client);
        let _ = t.join();
        assert!(matches!(r, Err(CdpError::Timeout(_))), "{r:?}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_deadline_checked_on_every_iteration() {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let _r = unsafe { File::from_raw_fd(fds[0]) };
        let mut tx = unsafe { File::from_raw_fd(fds[1]) };
        let total = std::time::Duration::ZERO;
        // Already-elapsed deadline: refused even though the pipe is empty and writable.
        let res = write_all_deadline(&mut tx, b"{}", std::time::Instant::now(), total);
        assert!(matches!(res, Err(CdpError::Timeout(_))), "{res:?}");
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
