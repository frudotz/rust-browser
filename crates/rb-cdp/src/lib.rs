//! Private `--remote-debugging-pipe` (FD 3/4) Chromium CDP adapter (B1 hardened per Codex #2, #3, #5, #7, #8).
//!
//! Security guarantees:
//! - NEVER opens a TCP debugging port (`--remote-debugging-port` is absent).
//! - Refuses `ProfileKind::Human` and verifies exact directory inode identity before spawn.
//! - Uses `OwnedFd` + atomic `FD_CLOEXEC` with checked errors so pipe descriptors NEVER leak.
//! - Raw `call()` is PRIVATE; untrusted internet navigation is explicitly DISABLED fail-closed
//!   until a mandatory Chromium proxy/network-enforcement layer controls DNS, redirects,
//!   subresources, and alternate transports (QUIC/WebRTC/WebSocket).
//! - Bounded response line size (`MAX_CDP_MSG_BYTES = 4 MiB`).
//! - Live tab probing returns `SignalState::Unknown` for every unmeasured signal (Web Audio,
//!   WebSocket, notifications, cross-origin frames) so automatic eviction fails closed!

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
use std::sync::atomic::{AtomicU64, Ordering};

use rb_core::net_policy::{NetPolicyError, NetworkPolicy};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use rb_governor::{SignalState, TabLiveProbe};
use serde_json::{Value, json};
use thiserror::Error;

pub const MAX_CDP_MSG_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

#[derive(Debug, Error)]
pub enum CdpError {
    #[error("refusing to launch agent CDP against a Human profile")]
    HumanProfileForbidden,
    #[error("profile identity verification failed: {0}")]
    Profile(#[from] ProfileError),
    #[error(
        "untrusted external Chromium navigation is disabled until mandatory network/proxy enforcement is wired (B1 #2)"
    )]
    UntrustedNavigationDisabled,
    #[error("network policy rejected URL: {0}")]
    NetPolicy(#[from] NetPolicyError),
    #[error("external policy denied action: {0}")]
    PolicyDenied(String),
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
    /// Explicit local-only fixture port allowlist (when set, ONLY `http://127.0.0.1:<port>/...`
    /// is navigable; all external & other local URLs remain strictly blocked!).
    pub allowed_local_fixture_port: Option<u16>,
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
            allowed_local_fixture_port: None,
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
    allowed_local_fixture_port: Option<u16>,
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

#[cfg(unix)]
static SPAWN_FD_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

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
    // Caller holds `SPAWN_FD_LOCK` so no concurrent spawn can inherit FDs before CLOEXEC is set.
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

impl CdpPipeClient {
    /// Launch Chromium bound strictly to an verified isolated `Agent` or `Ephemeral` profile
    /// over private FD 3/4 `--remote-debugging-pipe` (zero TCP port, zero leaked FDs).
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

        // Serialize pipe creation + CLOEXEC + spawn on non-Linux Unix (macOS) to eliminate
        // descriptor inheritance races across concurrent launches (Codex PR #1 #1).
        let _spawn_guard = SPAWN_FD_LOCK.lock();
        let (p2c_r, p2c_w) = make_cloexec_pipe()?;
        let (c2p_r, c2p_w) = make_cloexec_pipe()?;

        let child_r = p2c_r.as_raw_fd();
        let child_w = c2p_w.as_raw_fd();

        let mut cmd = Command::new(&cfg.chrome_binary);
        cmd.arg("--remote-debugging-pipe")
            .arg(format!("--user-data-dir={}", profile.data_dir().display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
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
                // Move both source FDs safely above FD 4 so dup2 onto 3 and 4 can never collide.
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
                // Clear CLOEXEC strictly on FD 3 and FD 4 (all other FDs stay CLOEXEC).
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

        // Drop child-side OwnedFds immediately in parent; convert parent ends to Files.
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
            allowed_local_fixture_port: cfg.allowed_local_fixture_port,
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

    /// Private raw CDP RPC — NOT public so callers cannot bypass SSRF/policy controls!
    fn call(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_string());
        }
        let mut wire = serde_json::to_vec(&msg).map_err(|e| CdpError::Protocol(e.to_string()))?;
        wire.push(0u8);
        self.tx.write_all(&wire)?;
        self.tx.flush()?;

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
        }
    }

    /// Attach to the initial page target and return its session ID.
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
        attached["sessionId"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| CdpError::Protocol("missing sessionId".into()))
    }

    /// Policy-gated navigation: untrusted external navigation fails closed (`UntrustedNavigationDisabled`)
    /// until mandatory Chromium proxy/network-layer enforcement ships. Only an explicitly configured
    /// `allowed_local_fixture_port` (`127.0.0.1:<port>`) is permitted in local B1 tests.
    pub fn safe_navigate(&mut self, session_id: &str, raw_url: &str) -> Result<Value, CdpError> {
        // Validate syntax and enforce fixture-only gate BEFORE any DNS resolution (Codex PR #1 #4).
        let parsed = self.net_policy.validate_url_syntax(raw_url)?;
        let host = rb_core::net_policy::canonical_host(parsed.host_str().unwrap_or(""));
        let port = parsed.port_or_known_default().unwrap_or(0);
        let Some(allowed_port) = self.allowed_local_fixture_port else {
            return Err(CdpError::UntrustedNavigationDisabled);
        };
        if host != "127.0.0.1" || port != allowed_port {
            return Err(CdpError::UntrustedNavigationDisabled);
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
        let target = self.net_policy.resolve_and_validate(raw_url)?;
        self.call(
            "Page.navigate",
            json!({ "url": target.url.as_str() }),
            Some(session_id),
        )
    }

    /// Wait until `document.readyState === "complete"` (bounded iterations).
    pub fn wait_document_complete(&mut self, session_id: &str, max_checks: usize) -> bool {
        for _ in 0..max_checks {
            if let Ok(r) = self.call(
                "Runtime.evaluate",
                json!({"expression": "document.readyState==='complete'", "returnByValue": true}),
                Some(session_id),
            ) && r["result"]["value"] == true
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        false
    }

    /// B1 fail-closed live tab state probe:
    /// Measures `<audio>/<video>`, PiP, `<textarea>`, `<input>`, `<select>`, and `[contenteditable]`
    /// in the main frame, AND explicitly marks unmeasured browser signals (`web_audio_active`,
    /// `websocket_open`, `notifications_allowed`, `cross_origin_frame_work`) as `SignalState::Unknown`
    /// so `ResourceGovernor` NEVER silently evicts a tab with unmeasured state!
    pub fn probe_live_tab_state(
        &mut self,
        session_id: &str,
        is_active: bool,
        is_pinned: bool,
    ) -> TabLiveProbe {
        let expr = r#"(() => {
            const playing = m => !m.paused && !m.ended && !m.muted && m.volume > 0;
            const media = [...document.querySelectorAll('audio, video')].some(playing) || Boolean(document.pictureInPictureElement);
            const dirtyInput = [...document.querySelectorAll('textarea, input')].some(f => {
                if (f.type === 'hidden' || f.type === 'password') return false;
                if (f.type === 'checkbox' || f.type === 'radio') return f.checked !== f.defaultChecked;
                return f.value !== f.defaultValue;
            });
            const dirtySelect = [...document.querySelectorAll('select')].some(s =>
                [...s.options].some(o => o.selected !== o.defaultSelected)
            );
            const hasEditable = Boolean(document.querySelector('[contenteditable=""], [contenteditable="true"]'));
            const hasIframes = document.querySelectorAll('iframe').length > 0;
            return { media, dirty: dirtyInput || dirtySelect || hasEditable, hasIframes };
        })()"#;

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

        if let Ok(res) = self.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(session_id),
        ) {
            let v = &res["result"]["value"];
            if v.is_object() {
                probe.form_dirty = match v["dirty"].as_bool() {
                    Some(true) => SignalState::Active,
                    Some(false) => SignalState::Inactive,
                    None => SignalState::Unknown,
                };
                probe.media_playing = match v["media"].as_bool() {
                    Some(true) => SignalState::Active,
                    Some(false) => SignalState::Inactive,
                    None => SignalState::Unknown,
                };
                probe.cross_origin_frame_work = match v["hasIframes"].as_bool() {
                    Some(false) => SignalState::Inactive,
                    _ => SignalState::Unknown,
                };
                // web_audio_active, websocket_open, notifications_allowed deliberately stay
                // `SignalState::Unknown` until browser-owned instrumentation observes them!
            }
        }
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
}
