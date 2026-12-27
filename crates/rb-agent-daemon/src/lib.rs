//! Authenticated, capability-scoped Agent Daemon (`rb-agent-daemon`, B1 hardened per Codex #1, #4, #5, #9–#11, #13).
//!
//! Guarantees:
//! - Mandatory OS-sandboxed `rb-parser-worker` (zero in-process fallback!)
//! - Dedicated `0700` dir + exclusive flock + `0600` Unix socket + `getpeereid` UID check
//! - Bounded connection concurrency (`MAX_CONCURRENT_CONNECTIONS = 16`) & 5s socket timeouts
//! - Allowlisted `AuditMethod` + fixed `AuditReason` bounded ring buffer (`MAX_AUDIT_ENTRIES = 1024`)
//! - Opaque CSPRNG session IDs (`sess-<hex>`) + automatic ephemeral profile cleanup on close & Drop
//! - Admission backpressure (`queue_new_work`) enforced in `session.create`
//! - `DaemonClient` zeroizes token memory on Drop and verifies response `request_id`

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
#[cfg(any(unix, windows))]
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use parking_lot::Mutex;
use rb_core::SecurityInvariants;
use rb_core::crypto::SecretToken;
#[cfg(any(unix, windows))]
use rb_core::crypto::zeroize_bytes;
use rb_core::ipc::{AuthContext, Capability, IpcEnvelope, IpcResponse};
#[cfg(unix)]
use rb_core::ipc::{BoundPrivateSocket, bind_private_unix_socket, verify_peer_uid};
#[cfg(any(unix, windows))]
use rb_core::ipc::{IpcError, read_frame, write_frame};
#[cfg(windows)]
use rb_core::ipc::{read_frame_body, read_frame_len};
use rb_core::net_policy::NetworkPolicy;
use rb_core::policy::ExternalAuthPolicy;
use rb_core::profile::{ProfileHandle, ProfileKind, ProfileManager};
#[cfg(windows)]
use rb_core::win_ipc::{BoundPrivateNamedPipe, WindowsNamedPipeStream, bind_private_named_pipe};
use rb_governor::{GovernorConfig, MemoryPressure, ResourceGovernor, TrackedTab};
use rb_parser_worker::ParseRequest;
use rb_parser_worker::reader::ReaderSanitizeRequest;
use rb_parser_worker::sandbox::{
    active_os_sandbox_name, run_sandboxed_parse, run_sandboxed_reader_sanitize,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod workflow;

use workflow::{
    AgentWorkflowOrchestrator, InspectRequest, WorkflowAuditLog, WorkflowReason,
    sweep_failed_cleanups,
};

pub const MAX_AUDIT_ENTRIES: usize = 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 16;
pub const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditMethod {
    DaemonInvariants,
    GovernorEvaluate,
    GovernorApplyBackpressure,
    ParseSemantic,
    ReaderSanitize,
    WorkflowInspectPage,
    WorkflowStatus,
    SessionCreate,
    SessionClose,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditReason {
    Ok,
    AuthFailed,
    CapabilityMismatch,
    BackpressureQueued,
    HumanProfileForbidden,
    SandboxUnavailable,
    PolicyRejected,
    InvalidRequest,
    ExecutionError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum AuditPeerIdentity {
    UnixUid(u32),
    WindowsSameUserPid(u32),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub peer: AuditPeerIdentity,
    pub method: AuditMethod,
    pub capability: Capability,
    pub allowed: bool,
    pub reason: AuditReason,
}

pub struct DaemonState {
    pub auth: AuthContext,
    pub profiles: ProfileManager,
    pub governor: ResourceGovernor,
    pub net_policy: NetworkPolicy,
    pub auth_policy: ExternalAuthPolicy,
    pub worker_bin: Option<PathBuf>,
    pub admission_backpressure: AtomicBool,
    pub active_sessions: Mutex<BTreeMap<String, ProfileHandle>>,
    pub audit_log: Mutex<VecDeque<AuditEntry>>,
    /// Enum-only bounded audit of every Stage L2 workflow step.
    pub workflow_audit: WorkflowAuditLog,
    audit_seq: std::sync::atomic::AtomicU64,
}

impl Drop for DaemonState {
    fn drop(&mut self) {
        let sessions = std::mem::take(&mut *self.active_sessions.lock());
        for (_, handle) in sessions {
            if handle.kind() == ProfileKind::Ephemeral {
                let _ = self.profiles.destroy_ephemeral(&handle);
            }
        }
    }
}

impl DaemonState {
    pub fn new(
        auth: AuthContext,
        profile_root: impl AsRef<Path>,
        worker_bin: Option<PathBuf>,
    ) -> Result<Self, rb_core::profile::ProfileError> {
        let state = Self {
            auth,
            profiles: ProfileManager::new(profile_root)?,
            governor: ResourceGovernor::new(GovernorConfig::default()),
            net_policy: NetworkPolicy::default(),
            auth_policy: ExternalAuthPolicy::default(),
            worker_bin,
            admission_backpressure: AtomicBool::new(false),
            active_sessions: Mutex::new(BTreeMap::new()),
            audit_log: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES)),
            workflow_audit: WorkflowAuditLog::new(),
            audit_seq: std::sync::atomic::AtomicU64::new(0),
        };
        // Daemon start: retry any failed ephemeral cleanups carried in this process.
        state.sweep_cleanups();
        Ok(state)
    }

    /// Retry failed ephemeral cleanups (daemon start, session create/close, periodic tick).
    pub fn sweep_cleanups(&self) -> usize {
        sweep_failed_cleanups(&self.profiles, &self.workflow_audit)
    }

    fn classify_method(method: &str) -> (AuditMethod, Option<Capability>) {
        match method {
            "daemon.invariants" => (
                AuditMethod::DaemonInvariants,
                Some(Capability::GovernorRead),
            ),
            "governor.evaluate" => (
                AuditMethod::GovernorEvaluate,
                Some(Capability::GovernorRead),
            ),
            "governor.apply_backpressure" => (
                AuditMethod::GovernorApplyBackpressure,
                Some(Capability::GovernorEvict),
            ),
            "parse.semantic" => (AuditMethod::ParseSemantic, Some(Capability::ParseSemantic)),
            "reader.sanitize" => (AuditMethod::ReaderSanitize, Some(Capability::ParseSemantic)),
            "workflow.inspect_page" => (
                AuditMethod::WorkflowInspectPage,
                Some(Capability::ParseSemantic),
            ),
            "workflow.status" => (AuditMethod::WorkflowStatus, Some(Capability::GovernorRead)),
            "session.create" => (AuditMethod::SessionCreate, Some(Capability::SessionManage)),
            "session.close" => (AuditMethod::SessionClose, Some(Capability::SessionManage)),
            _ => (AuditMethod::Unknown, None),
        }
    }

    fn record_audit(
        &self,
        peer: AuditPeerIdentity,
        method: AuditMethod,
        capability: Capability,
        allowed: bool,
        reason: AuditReason,
    ) {
        let mut log = self.audit_log.lock();
        if log.len() >= MAX_AUDIT_ENTRIES {
            log.pop_front();
        }
        let seq = self.audit_seq.fetch_add(1, Ordering::Relaxed) + 1;
        log.push_back(AuditEntry {
            seq,
            peer,
            method,
            capability,
            allowed,
            reason,
        });
    }

    pub fn handle_envelope(&self, peer: AuditPeerIdentity, env: &IpcEnvelope) -> IpcResponse {
        self.handle_envelope_with_reason(peer, env).0
    }

    pub fn handle_envelope_with_reason(
        &self,
        peer: AuditPeerIdentity,
        env: &IpcEnvelope,
    ) -> (IpcResponse, AuditReason) {
        let (audit_method, expected_cap) = Self::classify_method(&env.method);

        if let Err(e) = self.auth.verify(env) {
            self.record_audit(
                peer,
                audit_method,
                env.required_capability,
                false,
                AuditReason::AuthFailed,
            );
            return (
                IpcResponse {
                    request_id: env.request_id,
                    ok: false,
                    result: None,
                    error: Some(e.to_string()),
                },
                AuditReason::AuthFailed,
            );
        }

        if expected_cap != Some(env.required_capability) {
            self.record_audit(
                peer,
                audit_method,
                env.required_capability,
                false,
                AuditReason::CapabilityMismatch,
            );
            return (
                IpcResponse {
                    request_id: env.request_id,
                    ok: false,
                    result: None,
                    error: Some("method does not match declared capability".into()),
                },
                AuditReason::CapabilityMismatch,
            );
        }

        let res: Result<Value, (AuditReason, String)> = (|| {
            match audit_method {
                AuditMethod::DaemonInvariants => Ok(json!({
                    "invariants": SecurityInvariants::default(),
                    "footprint_mib": rb_governor::rusage::current_process_footprint_mib(),
                    "admission_backpressure": self.admission_backpressure.load(Ordering::Relaxed)
                })),
                AuditMethod::GovernorEvaluate => {
                    // Strictly read-only: NEVER mutates global admission_backpressure (Codex PR #1 #3).
                    let pressure = match env.params.get("pressure").and_then(Value::as_str) {
                        Some("Warn") => MemoryPressure::Warn,
                        Some("Critical") => MemoryPressure::Critical,
                        _ => MemoryPressure::Normal,
                    };
                    let tabs: Vec<TrackedTab> = env
                        .params
                        .get("tabs")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .ok_or_else(|| {
                            (AuditReason::InvalidRequest, "invalid `tabs` payload".into())
                        })?;
                    let plan = self.governor.evaluate(&tabs, pressure);
                    Ok(serde_json::to_value(plan).unwrap())
                }
                AuditMethod::GovernorApplyBackpressure => {
                    let active = env
                        .params
                        .get("queue_new_work")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| {
                            (
                                AuditReason::InvalidRequest,
                                "missing boolean `queue_new_work`".into(),
                            )
                        })?;
                    self.admission_backpressure.store(active, Ordering::Relaxed);
                    Ok(json!({ "admission_backpressure": active }))
                }
                AuditMethod::ParseSemantic => {
                    // B1 #1: NEVER fall back to unsandboxed in-process parsing!
                    let Some(ref bin) = self.worker_bin else {
                        return Err((
                            AuditReason::SandboxUnavailable,
                            "sandboxed parser worker unavailable (fail-closed)".into(),
                        ));
                    };
                    let url_s = env
                        .params
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| (AuditReason::InvalidRequest, "missing `url`".into()))?;
                    let html = env
                        .params
                        .get("html")
                        .and_then(Value::as_str)
                        .ok_or_else(|| (AuditReason::InvalidRequest, "missing `html`".into()))?;
                    self.net_policy
                        .validate_url_syntax(url_s)
                        .map_err(|e| (AuditReason::PolicyRejected, e.to_string()))?;
                    let req = ParseRequest {
                        url: self.net_policy.sanitize_url_for_log(url_s),
                        html: html.to_string(),
                        previous_hash: env
                            .params
                            .get("previous_hash")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    };
                    let doc = run_sandboxed_parse(bin, &req)
                        .map_err(|e| (AuditReason::ExecutionError, e.to_string()))?;
                    Ok(serde_json::to_value(doc).unwrap())
                }
                AuditMethod::ReaderSanitize => {
                    // B4 fail-closed: NEVER fall back to unsandboxed in-process sanitization!
                    let Some(ref bin) = self.worker_bin else {
                        return Err((
                            AuditReason::SandboxUnavailable,
                            "sandboxed reader worker unavailable (fail-closed)".into(),
                        ));
                    };
                    let url_s = env
                        .params
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| (AuditReason::InvalidRequest, "missing `url`".into()))?;
                    let html = env
                        .params
                        .get("html")
                        .and_then(Value::as_str)
                        .ok_or_else(|| (AuditReason::InvalidRequest, "missing `html`".into()))?;
                    self.net_policy
                        .validate_url_syntax(url_s)
                        .map_err(|e| (AuditReason::PolicyRejected, e.to_string()))?;
                    let req = ReaderSanitizeRequest {
                        url: self.net_policy.sanitize_url_for_log(url_s),
                        html: html.to_string(),
                    };
                    let doc = run_sandboxed_reader_sanitize(bin, &req)
                        .map_err(|e| (AuditReason::ExecutionError, e.to_string()))?;
                    bounded_ipc_value(serde_json::to_value(doc).unwrap())
                }
                AuditMethod::WorkflowInspectPage => self.handle_workflow_inspect(env),
                AuditMethod::WorkflowStatus => Ok(json!({
                    "workflow": "agent.ephemeral.inspect_page",
                    "steps": [
                        "ProfileGate", "UrlPolicy", "ActionPolicy", "SandboxGate", "SessionCreate",
                        "ProxyStart", "ProxySelfCheck", "ParseSemantic", "ReaderSanitize", "SessionClose"
                    ],
                    "worker_available": self.worker_bin.is_some(),
                    "os_sandbox": active_os_sandbox_name(),
                    "human_profile_allowed": false,
                    "active_sessions": self.active_sessions.lock().len(),
                    "workflow_runs": self.workflow_audit.total_runs(),
                    "recent_steps": self.workflow_audit.recent(32),
                })),
                AuditMethod::SessionCreate => {
                    self.sweep_cleanups();
                    if self.admission_backpressure.load(Ordering::Relaxed) {
                        return Err((
                            AuditReason::BackpressureQueued,
                            "new session queued: protected tabs currently exceed memory budget"
                                .into(),
                        ));
                    }
                    let kind = match env.params.get("kind").and_then(Value::as_str) {
                        Some("Human") => {
                            return Err((
                                AuditReason::HumanProfileForbidden,
                                "agent daemon cannot open Human profiles".into(),
                            ));
                        }
                        Some("Ephemeral") => ProfileKind::Ephemeral,
                        _ => ProfileKind::Agent,
                    };
                    let tok = SecretToken::generate()
                        .map_err(|e| (AuditReason::ExecutionError, e.to_string()))?;
                    let opaque_session_id = format!("sess-{}", &tok.as_str()[..24]);
                    let profile_id = match kind {
                        ProfileKind::Ephemeral => opaque_session_id.clone(),
                        ProfileKind::Agent => env
                            .params
                            .get("id")
                            .and_then(Value::as_str)
                            .ok_or_else(|| (AuditReason::InvalidRequest, "missing `id`".into()))?
                            .to_string(),
                        ProfileKind::Human => unreachable!(),
                    };
                    let handle = self
                        .profiles
                        .open_or_create(kind, &profile_id)
                        .map_err(|e| (AuditReason::PolicyRejected, e.to_string()))?;
                    self.active_sessions
                        .lock()
                        .insert(opaque_session_id.clone(), handle.clone());
                    Ok(json!({
                        "session_id": opaque_session_id,
                        "kind": handle.kind(),
                        "profile_id": handle.id()
                    }))
                }
                AuditMethod::SessionClose => {
                    let sid = env
                        .params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            (AuditReason::InvalidRequest, "missing `session_id`".into())
                        })?;
                    self.sweep_cleanups();
                    let removed = self.active_sessions.lock().remove(sid);
                    let mut destroyed_ephemeral = false;
                    if let Some(handle) = removed {
                        let mut closed = true;
                        if handle.kind() == ProfileKind::Ephemeral {
                            destroyed_ephemeral = self.profiles.destroy_ephemeral(&handle).is_ok()
                                && ProfileManager::is_verifiably_gone(&handle);
                            if !destroyed_ephemeral {
                                // Fail closed: keep tracking so cleanup can be retried.
                                closed = false;
                                self.active_sessions
                                    .lock()
                                    .insert(sid.to_string(), handle.clone());
                            }
                        }
                        self.sweep_cleanups();
                        Ok(json!({ "closed": closed, "ephemeral_destroyed": destroyed_ephemeral }))
                    } else {
                        Ok(json!({ "closed": false, "ephemeral_destroyed": false }))
                    }
                }
                AuditMethod::Unknown => Err((AuditReason::InvalidRequest, "unknown method".into())),
            }
        })();

        match res {
            Ok(val) => {
                self.record_audit(
                    peer,
                    audit_method,
                    env.required_capability,
                    true,
                    AuditReason::Ok,
                );
                (
                    IpcResponse {
                        request_id: env.request_id,
                        ok: true,
                        result: Some(val),
                        error: None,
                    },
                    AuditReason::Ok,
                )
            }
            Err((reason, err)) => {
                self.record_audit(peer, audit_method, env.required_capability, false, reason);
                (
                    IpcResponse {
                        request_id: env.request_id,
                        ok: false,
                        result: None,
                        error: Some(err),
                    },
                    reason,
                )
            }
        }
    }
}

/// Reject any response that would exceed the IPC frame bound instead of tearing the connection down.
fn bounded_ipc_value(v: Value) -> Result<Value, (AuditReason, String)> {
    let len = serde_json::to_vec(&v)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if len > rb_core::ipc::MAX_FRAME_BYTES - 4096 {
        return Err((
            AuditReason::ExecutionError,
            "response exceeds IPC frame bound".into(),
        ));
    }
    Ok(v)
}

fn workflow_reason_to_audit(r: WorkflowReason) -> AuditReason {
    match r {
        WorkflowReason::Ok => AuditReason::Ok,
        WorkflowReason::HumanProfileForbidden => AuditReason::HumanProfileForbidden,
        WorkflowReason::PolicyRejected => AuditReason::PolicyRejected,
        WorkflowReason::SandboxUnavailable => AuditReason::SandboxUnavailable,
        WorkflowReason::InvalidRequest => AuditReason::InvalidRequest,
        WorkflowReason::ExecutionError => AuditReason::ExecutionError,
        WorkflowReason::BackpressureQueued => AuditReason::BackpressureQueued,
        WorkflowReason::CleanupFailed | WorkflowReason::CleanupDropped => {
            AuditReason::ExecutionError
        }
    }
}

impl DaemonState {
    /// `workflow.inspect_page`: composite Ephemeral workflow (needs `ParseSemantic` + `SessionManage`).
    fn handle_workflow_inspect(&self, env: &IpcEnvelope) -> Result<Value, (AuditReason, String)> {
        if !self.auth.has_capability(Capability::SessionManage) {
            return Err((
                AuditReason::CapabilityMismatch,
                "workflow.inspect_page also requires SessionManage".into(),
            ));
        }
        let p = &env.params;
        let get_str = |k: &str| p.get(k).and_then(Value::as_str);
        let url =
            get_str("url").ok_or_else(|| (AuditReason::InvalidRequest, "missing `url`".into()))?;
        let html = get_str("html")
            .ok_or_else(|| (AuditReason::InvalidRequest, "missing `html`".into()))?;
        let kind = match get_str("kind") {
            None | Some("Ephemeral") => ProfileKind::Ephemeral,
            Some("Human") => ProfileKind::Human,
            Some("Agent") => ProfileKind::Agent,
            Some(_) => {
                return Err((AuditReason::InvalidRequest, "unknown profile kind".into()));
            }
        };
        let mut req = InspectRequest::new(url, html);
        req.kind = kind;
        req.previous_hash = get_str("previous_hash").map(str::to_string);
        if let Some(a) = get_str("action") {
            req.action = a.to_string();
        }
        if let Some(sid) = get_str("session_id") {
            let handle = self
                .active_sessions
                .lock()
                .get(sid)
                .cloned()
                .ok_or_else(|| (AuditReason::InvalidRequest, "unknown `session_id`".into()))?;
            req.adopt = Some((sid.to_string(), handle));
        }
        let orch = AgentWorkflowOrchestrator::new(
            &self.profiles,
            &self.net_policy,
            &self.auth_policy,
            &self.governor,
            self.worker_bin.as_deref(),
            &self.workflow_audit,
        )
        .with_admission(&self.admission_backpressure);
        let report = orch
            .inspect_page(&req)
            .map_err(|e| (workflow_reason_to_audit(e.reason), e.message))?;
        bounded_ipc_value(serde_json::to_value(report).unwrap())
    }
}

/// Serve a single authenticated connection with bounded socket read/write timeouts.
#[cfg(unix)]
pub fn handle_unix_connection(
    state: Arc<DaemonState>,
    mut stream: std::os::unix::net::UnixStream,
) -> Result<(), IpcError> {
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
    let peer_uid = verify_peer_uid(&stream)?;
    loop {
        let env: IpcEnvelope = match read_frame(&mut stream) {
            Ok(e) => e,
            Err(IpcError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let (resp, reason) =
            state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(peer_uid), &env);
        write_frame(&mut stream, &resp)?;
        if reason == AuditReason::AuthFailed {
            // Close immediately after failed bearer auth so unauthenticated clients cannot hold slots.
            return Ok(());
        }
    }
}

#[cfg(any(unix, windows))]
struct ActiveConnGuard(Arc<AtomicUsize>);

#[cfg(any(unix, windows))]
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(any(unix, windows))]
fn try_acquire_conn_slot(active: &Arc<AtomicUsize>) -> Option<ActiveConnGuard> {
    let mut cur = active.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONCURRENT_CONNECTIONS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(ActiveConnGuard(Arc::clone(active))),
            Err(next) => cur = next,
        }
    }
}

/// Interval of the daemon's periodic failed-cleanup sweep.
pub const CLEANUP_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Stops the periodic cleanup sweeper thread when dropped.
pub struct CleanupSweeper {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl CleanupSweeper {
    /// Signal shutdown and wait for the thread; no sweep starts after this returns.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take()
            && j.thread().id() != std::thread::current().id()
        {
            let _ = j.join();
        }
    }
}

impl Drop for CleanupSweeper {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn the periodic sweep tick (holds only a `Weak` reference; exits when stopped/dropped).
pub fn spawn_cleanup_sweeper(state: &Arc<DaemonState>, interval: Duration) -> CleanupSweeper {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    let weak = Arc::downgrade(state);
    let join = std::thread::spawn(move || {
        let step = Duration::from_millis(50).min(interval);
        let mut waited = Duration::ZERO;
        while !stop2.load(Ordering::SeqCst) {
            std::thread::sleep(step);
            waited += step;
            if waited < interval {
                continue;
            }
            waited = Duration::ZERO;
            // Re-check immediately before sweeping so shutdown never races a fresh sweep.
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            match weak.upgrade() {
                Some(st) => {
                    st.sweep_cleanups();
                }
                None => break,
            }
        }
    });
    CleanupSweeper {
        stop,
        join: Some(join),
    }
}

/// Bind a private socket and serve bounded concurrent connections without leaking JoinHandles (Codex PR #1 #2).
#[cfg(unix)]
pub fn bind_and_serve_unix_socket(
    bound: BoundPrivateSocket,
    state: Arc<DaemonState>,
    max_connections: Option<usize>,
) -> Result<(), IpcError> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut handled = 0usize;
    let mut test_joins = Vec::new();
    let _sweeper = spawn_cleanup_sweeper(&state, CLEANUP_SWEEP_INTERVAL);

    for conn in bound.listener.incoming() {
        let stream = conn?;
        let Some(guard) = try_acquire_conn_slot(&active) else {
            drop(stream);
            continue;
        };
        let st = Arc::clone(&state);
        let j = std::thread::spawn(move || {
            let _guard = guard;
            let _ = handle_unix_connection(st, stream);
        });
        if max_connections.is_some() {
            test_joins.push(j);
        }
        handled += 1;
        if let Some(limit) = max_connections
            && handled >= limit
        {
            break;
        }
    }
    for j in test_joins {
        let _ = j.join();
    }
    Ok(())
}

/// Convenience helper for tests and callers binding a fresh socket path.
#[cfg(unix)]
pub fn serve_unix_socket(
    socket_path: &Path,
    state: Arc<DaemonState>,
    max_connections: Option<usize>,
) -> Result<(), IpcError> {
    let bound = bind_private_unix_socket(socket_path)?;
    bind_and_serve_unix_socket(bound, state, max_connections)
}

/// Serve a single authenticated Windows Named Pipe connection with bounded overlapped I/O timeouts,
/// handle-bound `TokenUser` SID verification, and live primary-token AppContainer verification.
#[cfg(windows)]
pub fn handle_windows_pipe_connection(
    state: Arc<DaemonState>,
    mut stream: WindowsNamedPipeStream,
) -> Result<(), IpcError> {
    use std::io::Read as _;
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut verified_peer_pid: Option<u32> = None;

    loop {
        let frame_deadline = Instant::now() + SOCKET_IO_TIMEOUT;
        stream.set_read_deadline(Some(frame_deadline));
        // Read ONLY the 4-byte length prefix first (zero heap allocation / zero JSON parsing) so
        // `ImpersonateNamedPipeClient` + primary-token AppContainer verification execute BEFORE
        // allocating or parsing any untrusted payload bytes!
        let frame_len = match read_frame_len(&mut stream) {
            Ok(n) => n,
            Err(IpcError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let pid = stream.verify_connected_client_identity()?;
        match verified_peer_pid {
            Some(first_pid) if first_pid != pid => {
                return Err(IpcError::PeerUidMismatch {
                    peer: pid,
                    expected: first_pid,
                });
            }
            None => verified_peer_pid = Some(pid),
            Some(_) => {}
        }
        let env: IpcEnvelope = match read_frame_body(&mut stream, frame_len) {
            Ok(e) => e,
            Err(IpcError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        stream.set_read_deadline(None);
        let (resp, reason) =
            state.handle_envelope_with_reason(AuditPeerIdentity::WindowsSameUserPid(pid), &env);
        stream.set_write_deadline(Some(Instant::now() + SOCKET_IO_TIMEOUT));
        write_frame(&mut stream, &resp)?;
        stream.set_write_deadline(None);
        if reason == AuditReason::AuthFailed {
            // Give a normal client a brief bounded window (<= 250ms) to read the rejection frame
            // before `DisconnectNamedPipe` discards unread pipe buffer bytes, while ensuring a
            // stalled unauthenticated client cannot retain worker capacity!
            let mut drain = [0u8; 1];
            stream.set_read_deadline(Some(Instant::now() + Duration::from_millis(250)));
            let _ = stream.read(&mut drain);
            return Ok(());
        }
    }
}

/// Serve bounded concurrent connections on an already-bound private Windows Named Pipe.
#[cfg(windows)]
pub fn bind_and_serve_windows_pipe(
    mut bound: BoundPrivateNamedPipe,
    state: Arc<DaemonState>,
    max_connections: Option<usize>,
) -> Result<(), IpcError> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut handled = 0usize;
    let mut test_joins = Vec::new();
    let _sweeper = spawn_cleanup_sweeper(&state, CLEANUP_SWEEP_INTERVAL);

    loop {
        let stream = match bound.accept() {
            Ok(s) => s,
            Err(IpcError::Io(ref e)) if e.raw_os_error() == Some(231) => {
                // Transient ERROR_PIPE_BUSY while all worker slots are saturated; listener still
                // retains its pending handle continuously.
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(guard) = try_acquire_conn_slot(&active) else {
            drop(stream);
            continue;
        };
        let st = Arc::clone(&state);
        let j = std::thread::spawn(move || {
            let _guard = guard;
            let _ = handle_windows_pipe_connection(st, stream);
        });
        if max_connections.is_some() {
            test_joins.push(j);
        }
        handled += 1;
        if let Some(limit) = max_connections
            && handled >= limit
        {
            break;
        }
    }
    for j in test_joins {
        let _ = j.join();
    }
    Ok(())
}

/// Convenience helper for tests and callers binding a fresh private Windows Named Pipe.
#[cfg(windows)]
pub fn serve_windows_pipe(
    pipe_name: &str,
    state: Arc<DaemonState>,
    max_connections: Option<usize>,
) -> Result<(), IpcError> {
    let bound = bind_private_named_pipe(pipe_name)?;
    bind_and_serve_windows_pipe(bound, state, max_connections)
}

/// Rust SDK client for `rb-agent-daemon` (zeroizes token on Drop; verifies response `request_id`).
#[cfg(any(unix, windows))]
pub struct DaemonClient {
    #[cfg(unix)]
    stream: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    stream: WindowsNamedPipeStream,
    token_bytes: Vec<u8>,
    next_id: u64,
}

#[cfg(any(unix, windows))]
impl Drop for DaemonClient {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.token_bytes);
    }
}

#[cfg(any(unix, windows))]
impl DaemonClient {
    #[cfg(unix)]
    pub fn connect(socket_path: &Path, token: impl Into<String>) -> Result<Self, IpcError> {
        let stream = std::os::unix::net::UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
        let _ = verify_peer_uid(&stream)?;
        Ok(Self {
            stream,
            token_bytes: token.into().into_bytes(),
            next_id: 1,
        })
    }

    #[cfg(windows)]
    pub fn connect_named_pipe(pipe_name: &str, token: impl Into<String>) -> Result<Self, IpcError> {
        let mut stream = WindowsNamedPipeStream::connect(pipe_name, SOCKET_IO_TIMEOUT)?;
        stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
        stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        Ok(Self {
            stream,
            token_bytes: token.into().into_bytes(),
            next_id: 1,
        })
    }

    pub fn call(
        &mut self,
        capability: Capability,
        method: &str,
        params: Value,
    ) -> Result<IpcResponse, IpcError> {
        let expected_id = self.next_id;
        self.next_id += 1;
        let token = String::from_utf8_lossy(&self.token_bytes).into_owned();
        let env = IpcEnvelope {
            token,
            required_capability: capability,
            request_id: expected_id,
            method: method.to_string(),
            params,
        };
        #[cfg(windows)]
        self.stream
            .set_write_deadline(Some(Instant::now() + SOCKET_IO_TIMEOUT));
        write_frame(&mut self.stream, &env)?;
        #[cfg(windows)]
        {
            self.stream.set_write_deadline(None);
            self.stream
                .set_read_deadline(Some(Instant::now() + SOCKET_IO_TIMEOUT));
        }
        let resp: IpcResponse = read_frame(&mut self.stream)?;
        #[cfg(windows)]
        self.stream.set_read_deadline(None);
        if resp.request_id != expected_id {
            return Err(IpcError::ResponseIdMismatch {
                expected: expected_id,
                got: resp.request_id,
            });
        }
        Ok(resp)
    }
}
