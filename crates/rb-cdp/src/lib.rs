//! Private `--remote-debugging-pipe` (FD 3/4) Chromium CDP adapter (B1 #2 & B1 #5 hardened).
//!
//! Security guarantees:
//! - NEVER opens a TCP debugging port (`--remote-debugging-port` is absent).
//! - Refuses `ProfileKind::Human` and verifies exact directory inode identity before spawn.
//! - Uses `OwnedFd` + atomic `pipe2(O_CLOEXEC)` (Linux) or workspace-wide `acquire_spawn_fd_lock`
//!   (non-Linux Unix) so pipe descriptors NEVER leak across concurrent spawns.
//! - Spawns a mandatory local `rb-net-proxy` (`127.0.0.1:0`) with per-launch CSPRNG Basic auth,
//!   pinned-IP DNS enforcement, redirect validation, and Class K-Filter `adblock-rust` filtering,
//!   and launches Chromium with `--proxy-server`, `--proxy-bypass-list=<-loopback>`,
//!   `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`, `--disable-quic`,
//!   `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and disabled AsyncDns/DoH (B1 #2).
//! - Supplies proxy credentials over CDP `Fetch.authRequired` ONLY when `source == "Proxy"`,
//!   `realm == "rb-net-proxy"`, and `origin` strictly matches `127.0.0.1:<proxy_port>`.
//! - Closes B1 #5 with browser-owned `Target.setAutoAttach` (`waitForDebuggerOnStart: true`) and a
//!   per-session CSPRNG-keyed non-configurable preload probe across main frame, same-origin
//!   subframes, and cross-origin OOPIFs (observing media, Web Audio, WebSocket, WebRTC,
//!   notifications, and dirty forms), failing closed to `SignalState::Unknown` whenever any frame
//!   or OOPIF cannot be verified.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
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
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use rb_core::crypto::SecretToken;
use rb_core::net_policy::{NetPolicyError, NetworkPolicy, canonical_host};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use rb_governor::{SignalState, TabLiveProbe};
#[cfg(unix)]
use rb_net_proxy::ProxyConfig;
#[cfg(unix)]
use rb_net_proxy::filter::ContentFilter;
use rb_net_proxy::{LocalEnforcementProxy, ProxyError, ProxyStats};
use serde_json::{Value, json};
use thiserror::Error;
use url::{Host, Url};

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

pub struct CdpPipeClient {
    child: Child,
    tx: File,
    rx: BufReader<File>,
    next_id: AtomicU64,
    profile: ProfileHandle,
    net_policy: NetworkPolicy,
    auth_policy: ExternalAuthPolicy,
    allowed_loopback_ports: Vec<u16>,
    proxy: LocalEnforcementProxy,
    probe_key: String,
    preload_script: String,
    /// Attached child OOPIF (`iframe`) target sessions: `session_id -> target_id`.
    child_iframe_sessions: HashMap<String, String>,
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

#[cfg(unix)]
/// Build the per-launch non-writable, non-configurable browser-owned eviction probe preload script.
/// Installed via `Page.addScriptToEvaluateOnNewDocument` on the main page AND every auto-attached
/// OOPIF target BEFORE any page script runs.
fn build_eviction_preload_script(probe_key: &str) -> String {
    format!(
        r#"(() => {{
const KEY = "{probe_key}";
if (Object.prototype.hasOwnProperty.call(globalThis, KEY)) return;

const liveSockets = new Set();
const liveAudioContexts = new Set();
const livePeerConns = new Set();
let editableDirty = false;

try {{
  const NativeWS = globalThis.WebSocket;
  if (typeof NativeWS === 'function') {{
    const WrappedWS = function WebSocket(url, protocols) {{
      const ws = protocols !== undefined ? new NativeWS(url, protocols) : new NativeWS(url);
      liveSockets.add(ws);
      const cleanup = () => liveSockets.delete(ws);
      ws.addEventListener('close', cleanup);
      ws.addEventListener('error', cleanup);
      return ws;
    }};
    WrappedWS.prototype = NativeWS.prototype;
    Object.defineProperties(WrappedWS, {{
      CONNECTING: {{ value: NativeWS.CONNECTING }},
      OPEN: {{ value: NativeWS.OPEN }},
      CLOSING: {{ value: NativeWS.CLOSING }},
      CLOSED: {{ value: NativeWS.CLOSED }},
    }});
    Object.defineProperty(globalThis, 'WebSocket', {{
      value: WrappedWS,
      writable: true,
      configurable: true,
    }});
  }}
}} catch (_) {{}}

for (const name of ['AudioContext', 'webkitAudioContext']) {{
  try {{
    const NativeAC = globalThis[name];
    if (typeof NativeAC === 'function') {{
      const WrappedAC = function(...args) {{
        const ctx = new NativeAC(...args);
        liveAudioContexts.add(ctx);
        return ctx;
      }};
      WrappedAC.prototype = NativeAC.prototype;
      Object.defineProperty(globalThis, name, {{
        value: WrappedAC,
        writable: true,
        configurable: true,
      }});
    }}
  }} catch (_) {{}}
}}

for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection']) {{
  try {{
    const NativePC = globalThis[name];
    if (typeof NativePC === 'function') {{
      const WrappedPC = function(...args) {{
        const pc = new NativePC(...args);
        livePeerConns.add(pc);
        return pc;
      }};
      WrappedPC.prototype = NativePC.prototype;
      Object.defineProperty(globalThis, name, {{
        value: WrappedPC,
        writable: true,
        configurable: true,
      }});
    }}
  }} catch (_) {{}}
}}

try {{
  document.addEventListener('input', (ev) => {{
    const t = ev.target;
    if (t && t.isContentEditable) {{
      editableDirty = true;
    }}
  }}, true);
}} catch (_) {{}}

const probeSelf = () => {{
 try {{
  const playing = (m) => !m.paused && !m.ended && !m.muted && m.volume > 0;
  const media = [...document.querySelectorAll('audio, video')].some(playing)
    || Boolean(document.pictureInPictureElement);

  let webAudio = false;
  for (const ctx of liveAudioContexts) {{
    if (ctx && ctx.state === 'running') {{
      webAudio = true;
    }} else if (ctx && ctx.state === 'closed') {{
      liveAudioContexts.delete(ctx);
    }}
  }}

  let websocket = false;
  for (const ws of liveSockets) {{
    if (ws && (ws.readyState === 0 || ws.readyState === 1)) {{
      websocket = true;
    }} else {{
      liveSockets.delete(ws);
    }}
  }}

  let webrtc = false;
  for (const pc of livePeerConns) {{
    const cs = pc && pc.connectionState;
    const is = pc && pc.iceConnectionState;
    if (cs === 'connected' || cs === 'connecting' || is === 'connected' || is === 'checking') {{
      webrtc = true;
    }} else if (cs === 'closed') {{
      livePeerConns.delete(pc);
    }}
  }}

  const notifications = (typeof Notification !== 'undefined' && Notification.permission === 'granted');

  // Boolean-only dirty form inspection: NEVER reads or returns input/password values!
  const dirtyInput = [...document.querySelectorAll('textarea, input')].some((f) => {{
    if (f.type === 'hidden') return false;
    if (f.type === 'checkbox' || f.type === 'radio') return f.checked !== f.defaultChecked;
    if (f.type === 'password') return f.value.length > 0 && f.value !== f.defaultValue;
    return f.value !== f.defaultValue;
  }});
  const dirtySelect = [...document.querySelectorAll('select')].some((s) =>
    [...s.options].some((o) => o.selected !== o.defaultSelected)
  );
  const formDirty = dirtyInput || dirtySelect || editableDirty;

  let sameOriginChildWork = false;
  let unverifiedSameOriginChild = false;
  let crossOriginChildCount = 0;

  for (let i = 0; i < window.frames.length; i++) {{
    const child = window.frames[i];
    try {{
      const fn = child[KEY];
      if (typeof fn === 'function') {{
        const sub = fn();
        if (!sub || !sub.verified) {{
          unverifiedSameOriginChild = true;
        }} else {{
          if (sub.media || sub.webAudio || sub.websocket || sub.webrtc || sub.notifications || sub.formDirty || sub.sameOriginChildWork) {{
            sameOriginChildWork = true;
          }}
          if (sub.unverifiedSameOriginChild) unverifiedSameOriginChild = true;
          crossOriginChildCount += (sub.crossOriginChildCount || 0);
        }}
      }} else {{
        unverifiedSameOriginChild = true;
      }}
    }} catch (_) {{
      crossOriginChildCount += 1;
    }}
  }}

  return {{
    verified: true,
    media,
    webAudio,
    websocket,
    webrtc,
    notifications,
    formDirty,
    sameOriginChildWork,
    unverifiedSameOriginChild,
    crossOriginChildCount,
  }};
 }} catch (_) {{
  return null;
 }}
}};

Object.defineProperty(globalThis, KEY, {{
  value: Object.freeze(probeSelf),
  writable: false,
  configurable: false,
  enumerable: false,
}});
}})();"#
    )
}

fn is_our_proxy_origin(origin: &str, proxy_port: u16) -> bool {
    if origin == format!("127.0.0.1:{proxy_port}") {
        return true;
    }
    if let Ok(u) = Url::parse(origin) {
        return u.host_str() == Some("127.0.0.1") && u.port_or_known_default() == Some(proxy_port);
    }
    false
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

        // Start mandatory local pinned-IP enforcement proxy before launching Chromium.
        let proxy_cfg = ProxyConfig {
            net_policy: cfg.net_policy.clone(),
            allowed_loopback_ports: cfg.allowed_loopback_ports.clone(),
            ..Default::default()
        };
        let filter = ContentFilter::from_rules(&cfg.adblock_rules);
        let proxy = LocalEnforcementProxy::start(proxy_cfg, filter)?;

        let probe_tok = SecretToken::generate().map_err(|e| CdpError::Launch(e.to_string()))?;
        let probe_key = format!("__rb_evict_probe_{}", &probe_tok.as_str()[..24]);
        let preload_script = build_eviction_preload_script(&probe_key);

        // Serialize pipe creation + CLOEXEC + spawn across ALL workspace crates on Unix
        // (including `rb-parser-worker`) to eliminate descriptor inheritance races.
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
            proxy,
            probe_key,
            preload_script,
            child_iframe_sessions: HashMap::new(),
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

    pub fn attached_oopif_count(&self) -> usize {
        self.child_iframe_sessions.len()
    }

    /// Fire-and-forget CDP message (used inside event handlers to avoid re-entrant blocking).
    fn send_no_wait(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<u64, CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let mut wire = serde_json::to_vec(&msg).map_err(|e| CdpError::Protocol(e.to_string()))?;
        wire.push(0u8);
        self.tx.write_all(&wire)?;
        self.tx.flush()?;
        Ok(id)
    }

    /// Handle asynchronous CDP events (`Fetch.authRequired`, `Target.attachedToTarget`, etc.).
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
                    let realm = challenge.get("realm").and_then(Value::as_str).unwrap_or("");

                    // Supply proxy credentials STRICTLY to our own local proxy — NEVER to an origin server!
                    let auth_resp = if source == "Proxy"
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
                    let _ = self.send_no_wait(
                        "Fetch.continueWithAuth",
                        json!({ "requestId": req_id, "authChallengeResponse": auth_resp }),
                        session_id,
                    );
                }
            }
            "Fetch.requestPaused" => {
                if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                    let _ = self.send_no_wait(
                        "Fetch.continueRequest",
                        json!({ "requestId": req_id }),
                        session_id,
                    );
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

                    let _ = self.send_no_wait(
                        "Fetch.enable",
                        json!({
                            "patterns": [{ "urlPattern": "*" }],
                            "handleAuthRequests": true
                        }),
                        Some(child_sid),
                    );
                    if target_type == "iframe" {
                        self.child_iframe_sessions
                            .insert(child_sid.to_string(), target_id);
                        let _ = self.send_no_wait("Page.enable", json!({}), Some(child_sid));
                        let script = self.preload_script.clone();
                        let _ = self.send_no_wait(
                            "Page.addScriptToEvaluateOnNewDocument",
                            json!({ "source": script }),
                            Some(child_sid),
                        );
                        let _ = self.send_no_wait(
                            "Target.setAutoAttach",
                            json!({
                                "autoAttach": true,
                                "waitForDebuggerOnStart": true,
                                "flatten": true
                            }),
                            Some(child_sid),
                        );
                    }
                    if waiting {
                        let _ = self.send_no_wait(
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                            Some(child_sid),
                        );
                    }
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(detached_sid) = params.get("sessionId").and_then(Value::as_str) {
                    self.child_iframe_sessions.remove(detached_sid);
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
        let id = self.send_no_wait(method, params, session_id)?;

        loop {
            let mut buf = Vec::new();
            let n = self
                .rx
                .by_ref()
                .take((MAX_CDP_MSG_BYTES + 1) as u64)
                .read_until(0u8, &mut buf)?;
            if n == 0 {
                return Err(CdpError::Protocol("CDP pipe closed unexpectedly".into()));
            }
            if buf.len() > MAX_CDP_MSG_BYTES {
                return Err(CdpError::MessageTooLarge);
            }
            if buf.last() == Some(&0u8) {
                buf.pop();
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
            if val.get("method").is_some() {
                self.handle_event(&val)?;
            }
        }
    }

    /// Attach to the initial page target and arm B1 #2 proxy auth + B1 #5 OOPIF eviction hooks.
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

        // Arm Fetch proxy auth interception + Page preload instrumentation + OOPIF auto-attach!
        self.call(
            "Fetch.enable",
            json!({
                "patterns": [{ "urlPattern": "*" }],
                "handleAuthRequests": true
            }),
            Some(&sid),
        )?;
        self.call("Page.enable", json!({}), Some(&sid))?;
        let script = self.preload_script.clone();
        self.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script }),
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
        Ok(sid)
    }

    /// Policy-gated navigation routed mandatorily through `rb-net-proxy` (B1 #2).
    /// Enforces syntax, scheme, userinfo, loopback port restriction, and `ExternalAuthPolicy`
    /// BEFORE any DNS resolution or browser navigation.
    pub fn safe_navigate(&mut self, session_id: &str, raw_url: &str) -> Result<Value, CdpError> {
        let parsed = self.net_policy.validate_url_syntax(raw_url)?;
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
            && !self.allowed_loopback_ports.is_empty()
            && !self.allowed_loopback_ports.contains(&port)
        {
            return Err(CdpError::LoopbackPortDenied(port));
        }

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

        // Actual DNS pinning, redirect validation, subresource filtering, and adblock run inside
        // the mandatory `rb-net-proxy` (Chromium cannot resolve DNS directly or bypass proxy).
        self.call(
            "Page.navigate",
            json!({ "url": parsed.as_str() }),
            Some(session_id),
        )
    }

    /// Wait until a JavaScript expression evaluates to boolean `true` while continuously pumping
    /// CDP events (`Fetch.requestPaused`, `Fetch.authRequired`, `Target.attachedToTarget`).
    pub fn wait_js_true(&mut self, session_id: &str, expr: &str, max_checks: usize) -> bool {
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
        self.wait_js_true(session_id, "document.readyState==='complete'", max_checks)
    }

    /// Wait until the target URL has committed AND `document.readyState === "complete"`
    /// (avoids reading `readyState === 'complete'` from the previous document).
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
        self.wait_js_true(session_id, &expr, max_checks)
    }

    /// Evaluate our frozen per-session eviction probe in a single target session.
    fn eval_session_probe(&mut self, session_id: &str) -> Option<Value> {
        let expr = format!(
            "(() => {{ const fn = globalThis[\"{}\"]; return typeof fn === 'function' ? fn() : null; }})()",
            self.probe_key
        );
        let res = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(session_id),
            )
            .ok()?;
        let val = res.get("result")?.get("value")?;
        if val.is_object() && val.get("verified").and_then(Value::as_bool) == Some(true) {
            Some(val.clone())
        } else {
            None
        }
    }

    /// B1 #5 browser-owned cross-frame / OOPIF live tab state probe:
    /// Probes main frame, all same-origin subframes, AND every auto-attached cross-origin OOPIF
    /// target for media, Web Audio, WebSocket, WebRTC, notifications, and dirty forms.
    /// Fails closed to `SignalState::Unknown` whenever any frame or OOPIF is unverified or
    /// unattached so `ResourceGovernor` NEVER silently evicts an active tab!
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

        // Round-trip `Page.getFrameTree` to flush pending `Target.attachedToTarget` / `Target.detachedFromTarget` events.
        if self
            .call("Page.getFrameTree", json!({}), Some(session_id))
            .is_err()
        {
            return probe;
        }

        let Some(main_val) = self.eval_session_probe(session_id) else {
            // Main frame lacked verified preload hook -> stay fail-closed (`Unknown`).
            return probe;
        };

        let mut media = main_val["media"].as_bool().unwrap_or(false)
            || main_val["webrtc"].as_bool().unwrap_or(false);
        let mut web_audio = main_val["webAudio"].as_bool().unwrap_or(false);
        let mut websocket = main_val["websocket"].as_bool().unwrap_or(false);
        let mut notifications = main_val["notifications"].as_bool().unwrap_or(false);
        let mut form_dirty = main_val["formDirty"].as_bool().unwrap_or(false);
        let mut child_work = main_val["sameOriginChildWork"].as_bool().unwrap_or(false);
        let mut unverified_child = main_val["unverifiedSameOriginChild"]
            .as_bool()
            .unwrap_or(false);
        let mut expected_oopifs = main_val["crossOriginChildCount"].as_u64().unwrap_or(0) as usize;

        // Probe every auto-attached cross-origin OOPIF target!
        let oopif_sids: Vec<String> = self.child_iframe_sessions.keys().cloned().collect();
        let mut verified_oopifs = 0usize;
        for oopif_sid in oopif_sids {
            match self.eval_session_probe(&oopif_sid) {
                Some(sub) => {
                    verified_oopifs += 1;
                    let sub_media = sub["media"].as_bool().unwrap_or(false)
                        || sub["webrtc"].as_bool().unwrap_or(false);
                    let sub_wa = sub["webAudio"].as_bool().unwrap_or(false);
                    let sub_ws = sub["websocket"].as_bool().unwrap_or(false);
                    let sub_notif = sub["notifications"].as_bool().unwrap_or(false);
                    let sub_dirty = sub["formDirty"].as_bool().unwrap_or(false);
                    let sub_child_work = sub["sameOriginChildWork"].as_bool().unwrap_or(false);

                    if sub_media {
                        media = true;
                    }
                    if sub_wa {
                        web_audio = true;
                    }
                    if sub_ws {
                        websocket = true;
                    }
                    if sub_notif {
                        notifications = true;
                    }
                    if sub_dirty {
                        form_dirty = true;
                    }
                    if sub_media || sub_wa || sub_ws || sub_notif || sub_dirty || sub_child_work {
                        child_work = true;
                    }
                    if sub["unverifiedSameOriginChild"].as_bool().unwrap_or(false) {
                        unverified_child = true;
                    }
                    expected_oopifs += sub["crossOriginChildCount"].as_u64().unwrap_or(0) as usize;
                }
                None => {
                    unverified_child = true;
                }
            }
        }

        let to_sig = |b: bool| {
            if b {
                SignalState::Active
            } else {
                SignalState::Inactive
            }
        };

        probe.media_playing = to_sig(media);
        probe.web_audio_active = to_sig(web_audio);
        probe.websocket_open = to_sig(websocket);
        probe.notifications_allowed = to_sig(notifications);
        probe.form_dirty = to_sig(form_dirty);

        // Fail-closed: if ANY cross-origin iframe is unattached/unverified or any same-origin
        // child lacked our preload probe, mark `cross_origin_frame_work = SignalState::Unknown`!
        probe.cross_origin_frame_work = if child_work {
            SignalState::Active
        } else if unverified_child || verified_oopifs < expected_oopifs {
            SignalState::Unknown
        } else {
            SignalState::Inactive
        };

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
        assert!(!is_our_proxy_origin("http://127.0.0.1:41235", 41234));
        assert!(!is_our_proxy_origin("http://evil.example:41234", 41234));
        assert!(!is_our_proxy_origin(
            "https://127.0.0.1.evil.test:41234",
            41234
        ));
    }
}
