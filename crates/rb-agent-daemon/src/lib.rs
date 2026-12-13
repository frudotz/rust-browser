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
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rb_core::SecurityInvariants;
use rb_core::crypto::SecretToken;
#[cfg(any(unix, windows))]
use rb_core::crypto::zeroize_bytes;
use rb_core::ipc::{AuthContext, Capability, IpcEnvelope, IpcResponse, MAX_FRAME_BYTES};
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
use rb_parser_worker::sandbox::{run_sandboxed_parse, run_sandboxed_reader_sanitize};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod workflow;

pub const MAX_AUDIT_ENTRIES: usize = 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 16;
pub const MAX_CONCURRENT_WORKERS: usize = 8;
pub const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const WORKFLOW_RESPONSE_TIMEOUT: Duration = Duration::from_secs(65);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditMethod {
    DaemonInvariants,
    GovernorEvaluate,
    GovernorApplyBackpressure,
    ParseSemantic,
    ReaderSanitize,
    WorkflowRun,
    SessionCreate,
    SessionClose,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditReason {
    Ok,
    AuthFailed,
    CapabilityMismatch,
    CapabilityDenied,
    BackpressureQueued,
    HumanProfileForbidden,
    SandboxUnavailable,
    PolicyRejected,
    ResponseTooLarge,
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
    pub workflow: workflow::AgentWorkflowOrchestrator,
    pub admission_backpressure: AtomicBool,
    pub active_workers: AtomicUsize,
    pub active_sessions: Mutex<BTreeMap<String, ProfileHandle>>,
    pub audit_log: Mutex<VecDeque<AuditEntry>>,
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
        Self::new_inner(auth, profile_root, worker_bin, None)
    }

    pub fn new_with_cdp_launcher(
        auth: AuthContext,
        profile_root: impl AsRef<Path>,
        worker_bin: Option<PathBuf>,
        cdp_browser_binary: PathBuf,
    ) -> Result<Self, rb_core::profile::ProfileError> {
        Self::new_inner(auth, profile_root, worker_bin, Some(cdp_browser_binary))
    }

    fn new_inner(
        auth: AuthContext,
        profile_root: impl AsRef<Path>,
        worker_bin: Option<PathBuf>,
        cdp_browser_binary: Option<PathBuf>,
    ) -> Result<Self, rb_core::profile::ProfileError> {
        let profile_root = profile_root.as_ref();
        let workflow_root = profile_root.parent().unwrap_or(profile_root);
        let workflow = match cdp_browser_binary {
            Some(binary) => workflow::AgentWorkflowOrchestrator::new_with_cdp_launcher(
                workflow_root,
                worker_bin.clone(),
                binary,
            )?,
            None => workflow::AgentWorkflowOrchestrator::new(workflow_root, worker_bin.clone())?,
        };
        Ok(Self {
            auth,
            profiles: ProfileManager::new(profile_root)?,
            workflow,
            governor: ResourceGovernor::new(GovernorConfig::default()),
            net_policy: NetworkPolicy::default(),
            auth_policy: ExternalAuthPolicy::default(),
            worker_bin,
            admission_backpressure: AtomicBool::new(false),
            active_workers: AtomicUsize::new(0),
            active_sessions: Mutex::new(BTreeMap::new()),
            audit_log: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES)),
            audit_seq: std::sync::atomic::AtomicU64::new(0),
        })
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
            "reader.sanitize" => (
                AuditMethod::ReaderSanitize,
                Some(Capability::ReaderSanitize),
            ),
            "workflow.run" => (AuditMethod::WorkflowRun, Some(Capability::WorkflowRun)),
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

    fn try_acquire_worker(&self) -> Option<ActiveWorkerGuard<'_>> {
        if self.admission_backpressure.load(Ordering::Acquire) {
            return None;
        }
        let mut active = self.active_workers.load(Ordering::Acquire);
        loop {
            if active >= MAX_CONCURRENT_WORKERS {
                return None;
            }
            match self.active_workers.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ActiveWorkerGuard(&self.active_workers)),
                Err(observed) => active = observed,
            }
        }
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
                    let _worker_guard = self.try_acquire_worker().ok_or_else(|| {
                        (
                            AuditReason::BackpressureQueued,
                            "new work queued: daemon worker capacity is unavailable".into(),
                        )
                    })?;
                    let Some(ref bin) = self.worker_bin else {
                        return Err((
                            AuditReason::SandboxUnavailable,
                            "sandboxed reader worker unavailable".into(),
                        ));
                    };
                    let req: ReaderSanitizeRequest = serde_json::from_value(env.params.clone())
                        .map_err(|_| {
                            (AuditReason::InvalidRequest, "invalid reader request".into())
                        })?;
                    if req.html.len() > rb_parser_worker::MAX_INPUT_BYTES {
                        return Err((
                            AuditReason::InvalidRequest,
                            "reader input exceeds allowed size".into(),
                        ));
                    }
                    self.net_policy
                        .validate_url_syntax(&req.url)
                        .map_err(|_| (AuditReason::PolicyRejected, "reader URL rejected".into()))?;
                    let doc = run_sandboxed_reader_sanitize(bin, &req).map_err(|_| {
                        (
                            AuditReason::ExecutionError,
                            "sandboxed reader execution failed".into(),
                        )
                    })?;
                    if doc.policy_proof.os_sandbox.is_none() {
                        return Err((
                            AuditReason::ExecutionError,
                            "reader worker sandbox proof missing".into(),
                        ));
                    }
                    Ok(serde_json::to_value(doc).unwrap())
                }
                AuditMethod::WorkflowRun => {
                    let _worker_guard = self.try_acquire_worker().ok_or_else(|| {
                        (
                            AuditReason::BackpressureQueued,
                            "new work queued: daemon worker capacity is unavailable".into(),
                        )
                    })?;
                    let req: workflow::AgentWorkflowRequest =
                        serde_json::from_value(env.params.clone()).map_err(|_| {
                            (
                                AuditReason::InvalidRequest,
                                "invalid workflow request".into(),
                            )
                        })?;
                    if (req.cdp_session_id.is_some()
                        || req.cdp_mode == Some(workflow::CdpMode::Pipe))
                        && !self.auth.has_capability(Capability::CdpNavigate)
                    {
                        return Err((AuditReason::CapabilityDenied, "capability_denied".into()));
                    }
                    let result = self.workflow.run(req).map_err(|e| {
                        let reason = match e {
                            workflow::AgentWorkflowError::InvalidRequest => {
                                AuditReason::InvalidRequest
                            }
                            workflow::AgentWorkflowError::PolicyRejected => {
                                AuditReason::PolicyRejected
                            }
                            workflow::AgentWorkflowError::SandboxUnavailable => {
                                AuditReason::SandboxUnavailable
                            }
                            _ => AuditReason::ExecutionError,
                        };
                        (reason, e.category().to_string())
                    })?;
                    Ok(serde_json::to_value(result).unwrap())
                }
                AuditMethod::SessionCreate => {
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
                    let removed = self.active_sessions.lock().remove(sid);
                    let mut destroyed_ephemeral = false;
                    if let Some(handle) = removed {
                        if handle.kind() == ProfileKind::Ephemeral {
                            destroyed_ephemeral = self.profiles.destroy_ephemeral(&handle).is_ok();
                        }
                        Ok(json!({ "closed": true, "ephemeral_destroyed": destroyed_ephemeral }))
                    } else {
                        Ok(json!({ "closed": false, "ephemeral_destroyed": false }))
                    }
                }
                AuditMethod::Unknown => Err((AuditReason::InvalidRequest, "unknown method".into())),
            }
        })();

        match res {
            Ok(val) => {
                let response = IpcResponse {
                    request_id: env.request_id,
                    ok: true,
                    result: Some(val),
                    error: None,
                };
                let serialized_len = serde_json::to_vec(&response)
                    .map(|payload| payload.len())
                    .unwrap_or(usize::MAX);
                if serialized_len > MAX_FRAME_BYTES {
                    self.record_audit(
                        peer,
                        audit_method,
                        env.required_capability,
                        false,
                        AuditReason::ResponseTooLarge,
                    );
                    return (
                        IpcResponse {
                            request_id: env.request_id,
                            ok: false,
                            result: None,
                            error: Some("response_too_large".into()),
                        },
                        AuditReason::ResponseTooLarge,
                    );
                }
                self.record_audit(
                    peer,
                    audit_method,
                    env.required_capability,
                    true,
                    AuditReason::Ok,
                );
                (response, AuditReason::Ok)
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

#[cfg(unix)]
struct AbsoluteDeadlineReader<'a> {
    stream: &'a mut std::os::unix::net::UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl std::io::Read for AbsoluteDeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;

        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPC frame deadline exceeded",
                ));
            }
            let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
            if ready == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPC frame deadline exceeded",
                ));
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
            if descriptor.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                break;
            }
        }
        let read = self.stream.read(buf)?;
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC frame deadline exceeded",
            ));
        }
        Ok(read)
    }
}

#[cfg(all(test, unix))]
mod absolute_deadline_tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn slow_drip_cannot_extend_unix_ipc_frame_deadline() {
        let (mut reader_stream, mut writer) = UnixStream::pair().unwrap();
        let writer_thread = std::thread::spawn(move || {
            for byte in [1u8, 2, 3, 4] {
                std::thread::sleep(Duration::from_millis(20));
                if std::io::Write::write_all(&mut writer, &[byte]).is_err() {
                    break;
                }
            }
        });
        let mut reader = AbsoluteDeadlineReader {
            stream: &mut reader_stream,
            deadline: Instant::now() + Duration::from_millis(30),
        };
        let mut bytes = [0u8; 4];
        let error = reader.read_exact(&mut bytes).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        writer_thread.join().unwrap();
    }
}

struct ActiveWorkerGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveWorkerGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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
        let env: IpcEnvelope = match read_frame(&mut AbsoluteDeadlineReader {
            stream: &mut stream,
            deadline: Instant::now() + SOCKET_IO_TIMEOUT,
        }) {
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

#[cfg(unix)]
fn connect_unix_socket_until(
    socket_path: &Path,
    deadline: Instant,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    let status_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if fd_flags < 0
        || status_flags < 0
        || unsafe { libc::fcntl(raw_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0
        || unsafe { libc::fcntl(raw_fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path_bytes = socket_path.as_os_str().as_bytes();
    let path_capacity = address.sun_path.len();
    if path_bytes.is_empty() || path_bytes.len() >= path_capacity {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unix socket path is empty or too long",
        ));
    }
    for (destination, source) in address.sun_path.iter_mut().zip(path_bytes) {
        *destination = *source as libc::c_char;
    }
    address.sun_path[path_bytes.len()] = 0;
    let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    'connect: loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Unix socket connect deadline exceeded",
            ));
        }
        let result = unsafe {
            libc::connect(
                raw_fd,
                (&address as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                address_len,
            )
        };
        if result == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EAGAIN) => {
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Some(libc::EINPROGRESS) | Some(libc::EALREADY) => loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Unix socket connect deadline exceeded",
                    ));
                }
                let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
                let mut descriptor = libc::pollfd {
                    fd: raw_fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
                if ready == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Unix socket connect deadline exceeded",
                    ));
                }
                if ready < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if descriptor.revents & libc::POLLNVAL != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                }
                let mut socket_error: libc::c_int = 0;
                let mut socket_error_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let status = unsafe {
                    libc::getsockopt(
                        raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut socket_error as *mut libc::c_int).cast(),
                        &mut socket_error_len,
                    )
                };
                if status != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                match socket_error {
                    0 => break 'connect,
                    libc::EAGAIN => break,
                    error => return Err(std::io::Error::from_raw_os_error(error)),
                }
            },
            Some(libc::EISCONN) => break,
            _ => return Err(error),
        }
    }
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(std::os::unix::net::UnixStream::from(fd))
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
        let stream = connect_unix_socket_until(socket_path, Instant::now() + SOCKET_IO_TIMEOUT)?;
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
        #[cfg(windows)]
        if method == "workflow.run" {
            self.stream
                .set_read_deadline(Some(Instant::now() + WORKFLOW_RESPONSE_TIMEOUT));
        }
        #[cfg(unix)]
        let resp: IpcResponse = read_frame(&mut AbsoluteDeadlineReader {
            stream: &mut self.stream,
            deadline: Instant::now()
                + if method == "workflow.run" {
                    WORKFLOW_RESPONSE_TIMEOUT
                } else {
                    SOCKET_IO_TIMEOUT
                },
        })?;
        #[cfg(windows)]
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

#[cfg(all(test, unix))]
mod daemon_connect_tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixListener;

    #[test]
    fn unix_client_connect_fails_promptly_for_missing_socket() {
        let runtime = tempfile::tempdir().unwrap();
        let socket = runtime.path().join("missing.sock");
        let started = Instant::now();
        let result = DaemonClient::connect(&socket, "test-token");
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_client_retries_a_full_listener_backlog_until_timeout() {
        let runtime = tempfile::tempdir().unwrap();
        let socket = runtime.path().join("backlog.sock");
        let path_bytes = socket.as_os_str().as_bytes();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(path_bytes.len() < address.sun_path.len());
        for (destination, source) in address.sun_path.iter_mut().zip(path_bytes) {
            *destination = *source as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
            as libc::socklen_t;
        let listener_fd =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(listener_fd >= 0);
        let listener_fd = unsafe { OwnedFd::from_raw_fd(listener_fd) };
        assert_eq!(
            unsafe {
                libc::bind(
                    listener_fd.as_raw_fd(),
                    (&address as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    address_len,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(listener_fd.as_raw_fd(), 1) }, 0);
        let _listener = unsafe { UnixListener::from_raw_fd(listener_fd.into_raw_fd()) };

        let mut queued_connections = Vec::new();
        let mut backlog_saturated = false;
        for _ in 0..16 {
            let client_fd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(client_fd >= 0);
            let client_fd = unsafe { OwnedFd::from_raw_fd(client_fd) };
            let result = unsafe {
                libc::connect(
                    client_fd.as_raw_fd(),
                    (&address as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    address_len,
                )
            };
            if result == 0 {
                queued_connections.push(client_fd);
            } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                backlog_saturated = true;
                break;
            } else {
                panic!("unexpected backlog saturation setup error: {result}");
            }
        }
        assert!(
            backlog_saturated,
            "failed to saturate the Unix listener backlog"
        );

        let deadline = Instant::now() + Duration::from_millis(100);
        let error = connect_unix_socket_until(&socket, deadline).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline);
    }
}
