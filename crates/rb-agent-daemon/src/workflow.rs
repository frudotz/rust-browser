//! Stage L2 — end-to-end Ephemeral Agent Workflow orchestrator.
//!
//! Coordinates, for a single isolated agent browsing session:
//!
//! 1. `ProfileKind::Ephemeral` session creation (strictly refusing `Human`/`Agent`) with an RAII
//!    guard that destroys the profile directory on explicit close, on error, and on drop.
//! 2. An authenticated loopback `rb-net-proxy` with per-session CSPRNG credentials, strict
//!    SSRF/private-IP/IMDS policy and an adblock filter, live self-checked (credentials are never
//!    returned, logged, or placed in any error string).
//! 3. `NetworkPolicy` URL + `ExternalAuthPolicy` action validation (fail closed).
//! 4. Mandatory OS-sandboxed `rb-parser-worker` dual extraction (Tier 0 semantic parse + B4 offline
//!    reader sanitize) — NEVER an in-process fallback — returning bounded output, canonical
//!    SHA-256 digests and the live-verified `policy_proof.os_sandbox`.
//! 5. A thin `rb-cdp` coordinator ([`AgentWorkflowOrchestrator::live_browse`]) for real Chromium
//!    Ephemeral browsing over the private FD 3/4 pipe (zero TCP debugging port) that finishes with
//!    the dual-layer `TabLiveProbe` eviction-safety probe.
//! 6. An enum-only, bounded [`WorkflowAuditLog`] of every workflow step.

use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rb_cdp::{CdpError, CdpLaunchConfig, CdpPipeClient};
use rb_core::crypto::{SecretToken, sha256_hex, zeroize_bytes};
use rb_core::net_policy::{NetPolicyError, NetworkPolicy, canonical_host};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_core::profile::{ProfileHandle, ProfileKind, ProfileManager};
use rb_governor::{ResourceGovernor, TabLiveProbe};
use rb_net_proxy::filter::ContentFilter;
use rb_net_proxy::{LocalEnforcementProxy, ProxyConfig, ProxyStats};
use rb_parser_worker::reader::{ReaderPolicyProof, ReaderSanitizeRequest};
use rb_parser_worker::sandbox::{run_sandboxed_parse, run_sandboxed_reader_sanitize};
use rb_parser_worker::{InteractiveRef, ParseRequest, ParseStats};
use serde::{Deserialize, Serialize};

pub const MAX_WORKFLOW_AUDIT_ENTRIES: usize = 1024;
pub const MAX_WORKFLOW_MARKDOWN_BYTES: usize = 64 * 1024;
pub const MAX_WORKFLOW_SANITIZED_HTML_BYTES: usize = 256 * 1024;
pub const MAX_WORKFLOW_REFS: usize = 128;
pub const MAX_WORKFLOW_LINKS: usize = 64;
pub const MAX_WORKFLOW_FIELD_BYTES: usize = 512;
const PROXY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Built-in strict adblock / tracker rules applied to every agent session proxy.
pub const DEFAULT_AGENT_ADBLOCK_RULES: &[&str] = &[
    "||doubleclick.net^",
    "||googlesyndication.com^",
    "||google-analytics.com^",
    "||googletagmanager.com^",
    "||adservice.google.com^",
    "||connect.facebook.net^",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkflowStep {
    ProfileGate,
    UrlPolicy,
    ActionPolicy,
    SandboxGate,
    SessionCreate,
    ProxyStart,
    ProxySelfCheck,
    ParseSemantic,
    ReaderSanitize,
    LiveBrowse,
    SessionClose,
    /// Sweep retrying previously failed Ephemeral profile cleanups.
    CleanupSweep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkflowReason {
    Ok,
    HumanProfileForbidden,
    PolicyRejected,
    SandboxUnavailable,
    InvalidRequest,
    ExecutionError,
    /// Admission control (memory backpressure) refused new session creation.
    BackpressureQueued,
    /// Ephemeral profile directory could not be verifiably destroyed.
    CleanupFailed,
    /// The failed-cleanup registry overflowed and the oldest retained entry was dropped.
    CleanupDropped,
}

/// Enum-only audit entry: never carries URLs, tokens, credentials, or error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowAuditEntry {
    pub run: u64,
    pub seq: u64,
    pub step: WorkflowStep,
    pub ok: bool,
    pub reason: WorkflowReason,
}

/// Bounded ring buffer of [`WorkflowAuditEntry`] (`MAX_WORKFLOW_AUDIT_ENTRIES`).
#[derive(Default)]
pub struct WorkflowAuditLog {
    entries: Mutex<VecDeque<WorkflowAuditEntry>>,
    seq: AtomicU64,
    runs: AtomicU64,
}

impl WorkflowAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_run(&self) -> u64 {
        self.runs.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn total_runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }

    pub fn record(
        &self,
        run: u64,
        step: WorkflowStep,
        ok: bool,
        reason: WorkflowReason,
    ) -> WorkflowAuditEntry {
        let mut log = self.entries.lock();
        if log.len() >= MAX_WORKFLOW_AUDIT_ENTRIES {
            log.pop_front();
        }
        let entry = WorkflowAuditEntry {
            run,
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            step,
            ok,
            reason,
        };
        log.push_back(entry);
        entry
    }

    pub fn snapshot(&self) -> Vec<WorkflowAuditEntry> {
        self.entries.lock().iter().copied().collect()
    }

    pub fn recent(&self, n: usize) -> Vec<WorkflowAuditEntry> {
        let log = self.entries.lock();
        let skip = log.len().saturating_sub(n);
        log.iter().skip(skip).copied().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowError {
    pub reason: WorkflowReason,
    pub message: String,
}

impl WorkflowError {
    fn new(reason: WorkflowReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkflowError {}

impl From<NetPolicyError> for WorkflowError {
    fn from(e: NetPolicyError) -> Self {
        Self::new(WorkflowReason::PolicyRejected, e.to_string())
    }
}

impl From<CdpError> for WorkflowError {
    fn from(e: CdpError) -> Self {
        let reason = match e {
            CdpError::HumanProfileForbidden => WorkflowReason::HumanProfileForbidden,
            CdpError::LoopbackPortDenied(_)
            | CdpError::NetPolicy(_)
            | CdpError::PolicyDenied(_) => WorkflowReason::PolicyRejected,
            _ => WorkflowReason::ExecutionError,
        };
        Self::new(reason, e.to_string())
    }
}

/// Per-run step recorder (global bounded log + local copy returned in the report).
struct Trace<'l> {
    run: u64,
    log: &'l WorkflowAuditLog,
    steps: Vec<WorkflowAuditEntry>,
}

impl Trace<'_> {
    fn step<T>(
        &mut self,
        step: WorkflowStep,
        f: impl FnOnce() -> Result<T, WorkflowError>,
    ) -> Result<T, WorkflowError> {
        match f() {
            Ok(v) => {
                self.steps
                    .push(self.log.record(self.run, step, true, WorkflowReason::Ok));
                Ok(v)
            }
            Err(e) => {
                self.steps
                    .push(self.log.record(self.run, step, false, e.reason));
                Err(e)
            }
        }
    }
}

/// Upper bound on retained failed-cleanup handles (oldest are dropped, loudly, beyond this).
pub const MAX_FAILED_CLEANUPS: usize = 256;

/// Process-wide registry of owned Ephemeral directories whose deletion failed.
static FAILED_CLEANUPS: Mutex<Vec<ProfileHandle>> = Mutex::new(Vec::new());

/// Entries dropped by registry overflow that have not yet been written to a [`WorkflowAuditLog`]
/// (flushed by the next [`sweep_failed_cleanups`], which runs on every create/close and tick).
static UNAUDITED_EVICTIONS: AtomicU64 = AtomicU64::new(0);

/// Non-panicking stderr logging: `eprintln!` panics when stderr is closed or broken, which must
/// never abort cleanup bookkeeping (registry restore, in-flight accounting).
macro_rules! log_err {
    ($($arg:tt)*) => {
        write_stderr_nopanic(format_args!($($arg)*))
    };
}

fn write_stderr_nopanic(args: std::fmt::Arguments<'_>) {
    #[cfg(all(test, unix))]
    if tests::should_panic_on_log() {
        panic!("simulated logging panic");
    }
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{args}");
}

fn record_failed_cleanup(handle: &ProfileHandle) {
    let mut reg = FAILED_CLEANUPS.lock();
    if reg.iter().any(|h| h.data_dir() == handle.data_dir()) {
        return;
    }
    log_err!(
        "ERROR rb-agent-daemon: ephemeral profile cleanup failed ({:?}); retained for retry",
        WorkflowReason::CleanupFailed
    );
    while reg.len() >= MAX_FAILED_CLEANUPS {
        log_err!(
            "ERROR rb-agent-daemon: failed-cleanup registry full ({MAX_FAILED_CLEANUPS}); \
             dropping oldest entry ({:?})",
            WorkflowReason::CleanupDropped
        );
        reg.remove(0);
        UNAUDITED_EVICTIONS.fetch_add(1, Ordering::Relaxed);
    }
    reg.push(handle.clone());
}

/// Directories of owned Ephemeral sessions whose cleanup failed and is still pending retry.
pub fn pending_failed_cleanups() -> Vec<PathBuf> {
    FAILED_CLEANUPS
        .lock()
        .iter()
        .map(|h| h.data_dir().to_path_buf())
        .collect()
}

/// Retry every recorded failed cleanup owned by `profiles`; returns how many remain pending.
pub fn retry_failed_cleanups(profiles: &ProfileManager) -> usize {
    retry_failed_cleanups_with(&|h| profiles.owns(h), &|h| profiles.destroy_and_verify(h))
}

/// Core of the retry pass. The registry lock is held only to drain the entries this pass owns and
/// to put failures back; all filesystem I/O (`delete`) runs with the lock released, so
/// registration, create and close are never blocked behind recursive deletion. Entries are taken
/// exclusively, so concurrent passes never delete the same directory twice.
fn retry_failed_cleanups_with(
    owned: &dyn Fn(&ProfileHandle) -> bool,
    delete: &dyn Fn(&ProfileHandle) -> bool,
) -> usize {
    let mut guard = {
        let mut reg = FAILED_CLEANUPS.lock();
        let all = std::mem::take(&mut *reg);
        let (mine, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|h| owned(h));
        *reg = rest;
        // Incremented under the registry lock so `pending_total` never sees them in neither place.
        IN_FLIGHT.fetch_add(mine.len(), Ordering::SeqCst);
        DrainGuard {
            in_flight: mine.len(),
            items: mine.into_iter().map(Some).collect(),
        }
    };
    for i in 0..guard.items.len() {
        let ok = match guard.items[i].as_ref() {
            Some(h) => delete(h),
            None => true,
        };
        if ok {
            // Verified gone: only now is the entry released.
            guard.items[i] = None;
        } else {
            log_err!("ERROR rb-agent-daemon: retry of failed ephemeral cleanup still failing");
        }
    }
    drop(guard);
    pending_total()
}

/// Number of failed cleanups registered plus those a sweep is retrying right now.
fn pending_total() -> usize {
    let reg = FAILED_CLEANUPS.lock();
    reg.len() + IN_FLIGHT.load(Ordering::SeqCst)
}

/// Cleanups currently being retried by some sweep (taken out of the registry).
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Holds the drained handles; on drop (normal exit or panic unwind) every handle not yet verified
/// gone returns to the registry (older first, cap respected) and the in-flight count is released.
struct DrainGuard {
    items: Vec<Option<ProfileHandle>>,
    in_flight: usize,
}

/// Releases the in-flight count on drop, so it runs even if anything after it panics.
struct InFlightRelease(usize);

impl Drop for InFlightRelease {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(self.0, Ordering::SeqCst);
    }
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        // Declared after `reg`, so it is released first and still under the registry lock: a
        // concurrent `pending_total` can never observe the restored items and the in-flight count
        // together, nor a leaked count if logging below panics.
        let mut reg = FAILED_CLEANUPS.lock();
        let _release = InFlightRelease(self.in_flight);
        // Entries registered meanwhile are newer: keep them, put the older failures first.
        for h in std::mem::take(&mut self.items).into_iter().flatten().rev() {
            if reg.iter().any(|x| x.data_dir() == h.data_dir()) {
                continue;
            }
            reg.insert(0, h);
        }
        while reg.len() > MAX_FAILED_CLEANUPS {
            reg.remove(0);
            UNAUDITED_EVICTIONS.fetch_add(1, Ordering::Relaxed);
            log_err!(
                "ERROR rb-agent-daemon: failed-cleanup registry full ({MAX_FAILED_CLEANUPS}); \
                 dropping oldest entry ({:?})",
                WorkflowReason::CleanupDropped
            );
        }
    }
}

/// Production sweep: retry all failed cleanups and audit the outcome (enum-only). Writes one
/// `CleanupSweep` entry per overflow-dropped handle (`CleanupDropped`, at most
/// [`MAX_FAILED_CLEANUPS`] per sweep; the remainder is carried to the next sweep and announced by
/// one summary entry) and, when anything was pending, one entry for the retry result (`Ok` if all
/// gone, else `CleanupFailed`). Returns how many cleanups remain pending.
pub fn sweep_failed_cleanups(profiles: &ProfileManager, audit: &WorkflowAuditLog) -> usize {
    sweep_with(audit, &|h| profiles.owns(h), &|h| {
        profiles.destroy_and_verify(h)
    })
}

fn sweep_with(
    audit: &WorkflowAuditLog,
    owned: &dyn Fn(&ProfileHandle) -> bool,
    delete: &dyn Fn(&ProfileHandle) -> bool,
) -> usize {
    let before = FAILED_CLEANUPS.lock().len();
    let remaining = if before == 0 {
        // Nothing to retry here, but another sweep may be mid-retry: report it as pending.
        pending_total()
    } else {
        retry_failed_cleanups_with(owned, delete)
    };
    // Read after the retry: the retry itself can evict on overflow.
    let dropped = UNAUDITED_EVICTIONS.swap(0, Ordering::Relaxed);
    let audited = dropped.min(MAX_FAILED_CLEANUPS as u64);
    let carry = dropped - audited;
    if carry > 0 {
        UNAUDITED_EVICTIONS.fetch_add(carry, Ordering::Relaxed);
    }
    let run = if dropped > 0 || before > 0 {
        audit.next_run()
    } else {
        return remaining;
    };
    for _ in 0..audited {
        audit.record(
            run,
            WorkflowStep::CleanupSweep,
            false,
            WorkflowReason::CleanupDropped,
        );
    }
    if carry > 0 {
        log_err!("ERROR rb-agent-daemon: {carry} cleanup-drop audit events deferred to next sweep");
        // One summary entry; the deferred remainder is audited by following sweeps.
        audit.record(
            run,
            WorkflowStep::CleanupSweep,
            false,
            WorkflowReason::CleanupDropped,
        );
    }
    if before > 0 {
        audit.record(
            run,
            WorkflowStep::CleanupSweep,
            remaining == 0,
            if remaining == 0 {
                WorkflowReason::Ok
            } else {
                WorkflowReason::CleanupFailed
            },
        );
    }
    remaining
}

/// RAII Ephemeral session: destroys the profile directory and shuts the proxy down on
/// [`WorkflowSession::close`], on error paths, and on `Drop`.
///
/// `owned == false` (adopted daemon-managed session) never destroys the directory — its creator
/// remains responsible (`session.close` / `DaemonState::drop`).
pub struct WorkflowSession<'a> {
    profiles: &'a ProfileManager,
    handle: ProfileHandle,
    session_id: String,
    owned: bool,
    destroyed: bool,
    /// A failed deletion was handed to the failed-cleanup registry: ownership of the retry has
    /// transferred to it, so this session must never retry (and race a concurrent sweep).
    registered: bool,
    proxy: Option<LocalEnforcementProxy>,
}

impl<'a> WorkflowSession<'a> {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn handle(&self) -> &ProfileHandle {
        &self.handle
    }

    pub fn is_owned(&self) -> bool {
        self.owned
    }

    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    fn destroy_inner(&mut self) -> bool {
        self.proxy.take();
        if !self.owned {
            return false;
        }
        if self.destroyed {
            return true;
        }
        if self.registered {
            // Already handed to the registry by a failed explicit close: a sweep may be retrying
            // it right now, so `Drop` must not delete the same directory concurrently.
            return false;
        }
        // Never discard deletion errors: success requires the directory to be verifiably gone.
        self.destroyed = self.profiles.destroy_and_verify(&self.handle);
        if !self.destroyed {
            // Keep the handle reachable so a later sweep can retry instead of leaking silently.
            // Mark first: ownership transfers even if bookkeeping below panics.
            self.registered = true;
            record_failed_cleanup(&self.handle);
        }
        self.destroyed
    }

    /// Explicitly close the session; returns `true` only if an owned directory is verifiably gone.
    pub fn close(mut self) -> bool {
        self.destroy_inner()
    }
}

impl Drop for WorkflowSession<'_> {
    fn drop(&mut self) {
        let _ = self.destroy_inner();
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyStatsSnapshot {
    pub allowed_http: usize,
    pub allowed_connect: usize,
    pub blocked_auth: usize,
    pub blocked_policy: usize,
    pub blocked_redirect: usize,
    pub blocked_adblock: usize,
    pub blocked_malformed: usize,
    pub rejected_capacity: usize,
}

impl ProxyStatsSnapshot {
    pub fn from_stats(s: &ProxyStats) -> Self {
        let l = |a: &std::sync::atomic::AtomicUsize| a.load(Ordering::Relaxed);
        Self {
            allowed_http: l(&s.allowed_http),
            allowed_connect: l(&s.allowed_connect),
            blocked_auth: l(&s.blocked_auth),
            blocked_policy: l(&s.blocked_policy),
            blocked_redirect: l(&s.blocked_redirect),
            blocked_adblock: l(&s.blocked_adblock),
            blocked_malformed: l(&s.blocked_malformed),
            rejected_capacity: l(&s.rejected_capacity),
        }
    }
}

/// Maps a `Page.navigate` result to success/failure. A present `errorText` (for example
/// `net::ERR_NAME_NOT_RESOLVED`) means the navigation did not happen; the text is truncated and
/// restricted to printable ASCII before it enters an error message. A missing/`null` result (or
/// one without a non-empty string `frameId`) is NOT success: an absent `errorText` only implies
/// success when Chromium actually acknowledged a navigation by returning the navigated frame.
fn navigation_result(nav: &serde_json::Value) -> Result<(), WorkflowError> {
    match nav.get("errorText") {
        None | Some(serde_json::Value::Null) => {}
        Some(v) => {
            let text: String = v
                .as_str()
                .unwrap_or("<non-string errorText>")
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(120)
                .collect();
            return Err(WorkflowError::new(
                WorkflowReason::ExecutionError,
                format!("navigation failed: {text}"),
            ));
        }
    }
    match nav.get("frameId").and_then(serde_json::Value::as_str) {
        Some(id) if !id.is_empty() => Ok(()),
        _ => Err(WorkflowError::new(
            WorkflowReason::ExecutionError,
            "navigation failed: Page.navigate result carried no frameId",
        )),
    }
}

/// A CDP client poisoned by a timeout/I/O failure has had its child killed; the readiness and
/// event-pump helpers swallow per-call errors, so the failure must be surfaced explicitly.
fn ensure_cdp_alive(dead: bool) -> Result<(), WorkflowError> {
    if dead {
        Err(WorkflowError::new(
            WorkflowReason::ExecutionError,
            "CDP connection died after navigation (timeout or I/O failure; Chromium killed)",
        ))
    } else {
        Ok(())
    }
}

/// Live proof the per-session proxy enforces auth + SSRF policy. Contains NO credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyProof {
    pub loopback_only: bool,
    pub auth_required: bool,
    pub unauthenticated_rejected: bool,
    pub ssrf_targets_blocked: bool,
    pub adblock_rule_count: usize,
    pub stats: ProxyStatsSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticSummary {
    pub title: String,
    pub content_sha256: String,
    pub unchanged: bool,
    pub markdown: String,
    pub markdown_truncated: bool,
    pub refs: Vec<InteractiveRef>,
    pub refs_total: usize,
    pub stats: ParseStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReaderSummary {
    pub source_url: String,
    pub title: String,
    pub content_sha256: String,
    pub sanitized_html: Option<String>,
    pub sanitized_html_omitted: bool,
    pub plain_text_preview: String,
    pub links: Vec<String>,
    pub links_total: usize,
    pub policy_proof: ReaderPolicyProof,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub workflow: &'static str,
    pub session_id: String,
    pub session_kind: ProfileKind,
    pub session_owned: bool,
    pub session_destroyed: bool,
    pub url_sanitized: String,
    pub host: String,
    pub action: String,
    pub proxy: ProxyProof,
    pub semantic: SemanticSummary,
    pub reader: ReaderSummary,
    pub os_sandbox: String,
    pub workflow_sha256: String,
    pub steps: Vec<WorkflowAuditEntry>,
}

#[derive(Debug, Clone)]
pub struct InspectRequest {
    pub url: String,
    pub html: String,
    pub previous_hash: Option<String>,
    /// `ReadSemanticPage` (default), `NavigateAgentTab`, `SubmitForm`, `DownloadFile`, ...
    pub action: String,
    /// Requested profile kind; anything but `Ephemeral` is refused.
    pub kind: ProfileKind,
    /// Optional daemon-managed Ephemeral session to run inside (not destroyed by the workflow).
    pub adopt: Option<(String, ProfileHandle)>,
}

impl InspectRequest {
    pub fn new(url: impl Into<String>, html: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            html: html.into(),
            previous_hash: None,
            action: "ReadSemanticPage".into(),
            kind: ProfileKind::Ephemeral,
            adopt: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LiveBrowseRequest {
    pub chrome_binary: PathBuf,
    pub url: String,
    pub headless: bool,
    /// Honored only if the orchestrator's `NetworkPolicy.allow_loopback_for_tests` is set.
    pub allowed_loopback_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveBrowseReport {
    pub session_id: String,
    pub session_kind: ProfileKind,
    pub url_sanitized: String,
    pub private_pipe_cdp: bool,
    pub tcp_debugging_port: bool,
    pub navigated: bool,
    pub document_complete: bool,
    pub cdp_blocked_requests: usize,
    pub attached_oopif_count: usize,
    pub probe: TabLiveProbe,
    pub eviction_safe: bool,
    pub protection_reason: Option<&'static str>,
    pub proxy_stats: ProxyStatsSnapshot,
    pub steps: Vec<WorkflowAuditEntry>,
}

pub struct AgentWorkflowOrchestrator<'a> {
    profiles: &'a ProfileManager,
    net_policy: &'a NetworkPolicy,
    auth_policy: &'a ExternalAuthPolicy,
    governor: &'a ResourceGovernor,
    worker_bin: Option<&'a Path>,
    audit: &'a WorkflowAuditLog,
    adblock_rules: Vec<String>,
    /// Daemon admission-control flag; when set, creating a new session is refused (fail closed).
    admission_denied: Option<&'a AtomicBool>,
}

fn truncate_utf8(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn cap_field(s: &str) -> String {
    truncate_utf8(s, MAX_WORKFLOW_FIELD_BYTES).0
}

fn raw_status(addr: SocketAddr, request: &[u8]) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, PROXY_PROBE_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(PROXY_PROBE_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(PROXY_PROBE_TIMEOUT)).ok()?;
    stream.write_all(request).ok()?;
    let mut buf = [0u8; 64];
    let mut got = 0usize;
    while got < 12 {
        let n = stream.read(&mut buf[got..]).ok()?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let head = std::str::from_utf8(&buf[..got]).ok()?;
    let rest = head.strip_prefix("HTTP/1.1 ")?;
    rest.get(..3)?.parse().ok()
}

impl<'a> AgentWorkflowOrchestrator<'a> {
    pub fn new(
        profiles: &'a ProfileManager,
        net_policy: &'a NetworkPolicy,
        auth_policy: &'a ExternalAuthPolicy,
        governor: &'a ResourceGovernor,
        worker_bin: Option<&'a Path>,
        audit: &'a WorkflowAuditLog,
    ) -> Self {
        Self {
            profiles,
            net_policy,
            auth_policy,
            governor,
            worker_bin,
            audit,
            adblock_rules: DEFAULT_AGENT_ADBLOCK_RULES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            admission_denied: None,
        }
    }

    /// Route session creation through the daemon's admission/backpressure flag.
    pub fn with_admission(mut self, denied: &'a AtomicBool) -> Self {
        self.admission_denied = Some(denied);
        self
    }

    pub fn with_adblock_rules(mut self, rules: Vec<String>) -> Self {
        self.adblock_rules = rules;
        self
    }

    fn trace(&self) -> Trace<'a> {
        Trace {
            run: self.audit.next_run(),
            log: self.audit,
            steps: Vec::new(),
        }
    }

    fn require_ephemeral(kind: ProfileKind) -> Result<(), WorkflowError> {
        match kind {
            ProfileKind::Ephemeral => Ok(()),
            ProfileKind::Human => Err(WorkflowError::new(
                WorkflowReason::HumanProfileForbidden,
                "agent workflow cannot open Human profiles",
            )),
            ProfileKind::Agent => Err(WorkflowError::new(
                WorkflowReason::PolicyRejected,
                "agent workflow requires an Ephemeral profile",
            )),
        }
    }

    /// Create a fresh owned Ephemeral session (opaque CSPRNG id, RAII cleanup).
    pub fn begin_session(&self, kind: ProfileKind) -> Result<WorkflowSession<'a>, WorkflowError> {
        Self::require_ephemeral(kind)?;
        // Retry earlier failed cleanups on every session create (never silently leak).
        sweep_failed_cleanups(self.profiles, self.audit);
        if self
            .admission_denied
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            return Err(WorkflowError::new(
                WorkflowReason::BackpressureQueued,
                "new session queued: protected tabs currently exceed memory budget",
            ));
        }
        let tok = SecretToken::generate()
            .map_err(|e| WorkflowError::new(WorkflowReason::ExecutionError, e.to_string()))?;
        let session_id = format!("sess-{}", &tok.as_str()[..24]);
        let handle = self
            .profiles
            .open_or_create(ProfileKind::Ephemeral, &session_id)
            .map_err(|e| WorkflowError::new(WorkflowReason::PolicyRejected, e.to_string()))?;
        Ok(WorkflowSession {
            profiles: self.profiles,
            handle,
            session_id,
            owned: true,
            destroyed: false,
            registered: false,
            proxy: None,
        })
    }

    /// Run inside an existing daemon-managed Ephemeral session (never destroyed by the workflow).
    pub fn adopt_session(
        &self,
        session_id: String,
        handle: ProfileHandle,
    ) -> Result<WorkflowSession<'a>, WorkflowError> {
        Self::require_ephemeral(handle.kind())?;
        handle
            .verify_directory_identity()
            .map_err(|e| WorkflowError::new(WorkflowReason::PolicyRejected, e.to_string()))?;
        Ok(WorkflowSession {
            profiles: self.profiles,
            handle,
            session_id,
            owned: false,
            destroyed: false,
            registered: false,
            proxy: None,
        })
    }

    fn parse_action(name: &str, host: &str) -> Result<AgentAction, WorkflowError> {
        Ok(match name {
            "" | "ReadSemanticPage" => AgentAction::ReadSemanticPage { host: host.into() },
            "NavigateAgentTab" => AgentAction::NavigateAgentTab {
                host: host.into(),
                profile_kind: ProfileKind::Ephemeral,
            },
            "SubmitForm" => AgentAction::SubmitForm { host: host.into() },
            "DownloadFile" => AgentAction::DownloadFile { host: host.into() },
            "ClipboardWrite" => AgentAction::ClipboardWrite,
            "AccessHumanProfile" => AgentAction::AccessHumanProfile,
            _ => {
                return Err(WorkflowError::new(
                    WorkflowReason::InvalidRequest,
                    "unknown workflow action",
                ));
            }
        })
    }

    /// URL syntax/SSRF validation + external action policy. Returns `(sanitized_url, host)`.
    fn gate(
        &self,
        trace: &mut Trace<'_>,
        url: &str,
        action: &str,
    ) -> Result<(String, String), WorkflowError> {
        let host = trace.step(WorkflowStep::UrlPolicy, || {
            let parsed = self.net_policy.validate_url_syntax(url)?;
            Ok(canonical_host(parsed.host_str().unwrap_or("")))
        })?;
        trace.step(WorkflowStep::ActionPolicy, || {
            let baseline = AgentAction::ReadSemanticPage { host: host.clone() };
            let requested = Self::parse_action(action, &host)?;
            for a in [baseline, requested] {
                match self.auth_policy.evaluate(&a) {
                    PolicyVerdict::Allow => {}
                    PolicyVerdict::Deny { reason }
                    | PolicyVerdict::RequireExplicitHumanApproval { reason } => {
                        return Err(WorkflowError::new(WorkflowReason::PolicyRejected, reason));
                    }
                }
            }
            Ok(())
        })?;
        Ok((self.net_policy.sanitize_url_for_log(url), host))
    }

    fn start_proxy(
        &self,
        session: &mut WorkflowSession<'a>,
        trace: &mut Trace<'_>,
    ) -> Result<ProxyProof, WorkflowError> {
        let cfg = ProxyConfig {
            net_policy: self.net_policy.clone(),
            ..Default::default()
        };
        let rule_count = self.adblock_rules.len();
        let filter = ContentFilter::from_rules(&self.adblock_rules);
        let proxy = trace.step(WorkflowStep::ProxyStart, || {
            LocalEnforcementProxy::start(cfg, filter)
                .map_err(|e| WorkflowError::new(WorkflowReason::ExecutionError, e.to_string()))
        })?;
        let addr = proxy.addr();
        let proof = trace.step(WorkflowStep::ProxySelfCheck, || {
            let loopback_only = addr.ip().is_loopback();
            let unauth = raw_status(
                addr,
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            );
            let mut auth = proxy.credentials().basic_header_value().as_bytes().to_vec();
            let mut ssrf_blocked = true;
            for target in [
                "169.254.169.254:443",
                "10.0.0.1:443",
                "127.0.0.1:443",
                "[::1]:443",
            ] {
                let mut req =
                    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: ")
                        .into_bytes();
                req.extend_from_slice(&auth);
                req.extend_from_slice(b"\r\n\r\n");
                let status = raw_status(addr, &req);
                zeroize_bytes(&mut req);
                ssrf_blocked &= status == Some(403);
            }
            zeroize_bytes(&mut auth);
            let proof = ProxyProof {
                loopback_only,
                auth_required: true,
                unauthenticated_rejected: unauth == Some(407),
                ssrf_targets_blocked: ssrf_blocked,
                adblock_rule_count: rule_count,
                stats: ProxyStatsSnapshot::from_stats(proxy.stats()),
            };
            if proof.loopback_only && proof.unauthenticated_rejected && proof.ssrf_targets_blocked {
                Ok(proof)
            } else {
                Err(WorkflowError::new(
                    WorkflowReason::ExecutionError,
                    "proxy enforcement self-check failed (fail-closed)",
                ))
            }
        })?;
        session.proxy = Some(proxy);
        Ok(proof)
    }

    /// Full Ephemeral inspect workflow: gate -> sandbox gate -> session -> proxy -> dual extraction
    /// -> close. The session guard destroys an owned profile on every exit path.
    pub fn inspect_page(&self, req: &InspectRequest) -> Result<InspectReport, WorkflowError> {
        let mut trace = self.trace();
        trace.step(WorkflowStep::ProfileGate, || {
            Self::require_ephemeral(req.kind)
        })?;
        let (url_sanitized, host) = self.gate(&mut trace, &req.url, &req.action)?;
        let bin = trace.step(WorkflowStep::SandboxGate, || {
            self.worker_bin.ok_or_else(|| {
                WorkflowError::new(
                    WorkflowReason::SandboxUnavailable,
                    "sandboxed parser worker unavailable (fail-closed)",
                )
            })
        })?;

        let mut session = trace.step(WorkflowStep::SessionCreate, || match &req.adopt {
            Some((sid, handle)) => self.adopt_session(sid.clone(), handle.clone()),
            None => self.begin_session(req.kind),
        })?;
        let body = (|| -> Result<_, WorkflowError> {
            let proxy = self.start_proxy(&mut session, &mut trace)?;

            let semantic = trace.step(WorkflowStep::ParseSemantic, || {
                let doc = run_sandboxed_parse(
                    bin,
                    &ParseRequest {
                        url: url_sanitized.clone(),
                        html: req.html.clone(),
                        previous_hash: req.previous_hash.clone(),
                    },
                )
                .map_err(|e| WorkflowError::new(WorkflowReason::ExecutionError, e.to_string()))?;
                let (markdown, markdown_truncated) =
                    truncate_utf8(&doc.markdown, MAX_WORKFLOW_MARKDOWN_BYTES);
                let refs_total = doc.refs.len();
                let refs = doc
                    .refs
                    .into_iter()
                    .take(MAX_WORKFLOW_REFS)
                    .map(|r| InteractiveRef {
                        id: cap_field(&r.id),
                        role: cap_field(&r.role),
                        label: cap_field(&r.label),
                        href: r.href.as_deref().map(cap_field),
                    })
                    .collect();
                Ok(SemanticSummary {
                    title: cap_field(&doc.title),
                    content_sha256: doc.content_sha256,
                    unchanged: doc.unchanged,
                    markdown,
                    markdown_truncated,
                    refs,
                    refs_total,
                    stats: doc.stats,
                })
            })?;

            let reader = trace.step(WorkflowStep::ReaderSanitize, || {
                let doc = run_sandboxed_reader_sanitize(
                    bin,
                    &ReaderSanitizeRequest {
                        url: url_sanitized.clone(),
                        html: req.html.clone(),
                    },
                )
                .map_err(|e| WorkflowError::new(WorkflowReason::ExecutionError, e.to_string()))?;
                if doc
                    .policy_proof
                    .os_sandbox
                    .as_deref()
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(WorkflowError::new(
                        WorkflowReason::SandboxUnavailable,
                        "worker did not verify active OS kernel sandbox enforcement",
                    ));
                }
                let omit = doc.sanitized_html.len() > MAX_WORKFLOW_SANITIZED_HTML_BYTES;
                let links_total = doc.links.len();
                Ok(ReaderSummary {
                    source_url: doc.source_url,
                    title: cap_field(&doc.title),
                    content_sha256: doc.content_sha256,
                    sanitized_html: if omit { None } else { Some(doc.sanitized_html) },
                    sanitized_html_omitted: omit,
                    plain_text_preview: doc.plain_text_preview,
                    links: doc.links.into_iter().take(MAX_WORKFLOW_LINKS).collect(),
                    links_total,
                    policy_proof: doc.policy_proof,
                })
            })?;

            let os_sandbox = reader.policy_proof.os_sandbox.clone().unwrap_or_default();
            let workflow_sha256 = sha256_hex(
                format!(
                    "rb-workflow-v1\n{}\n{}\n{}",
                    reader.source_url, semantic.content_sha256, reader.content_sha256
                )
                .as_bytes(),
            );
            Ok((proxy, semantic, reader, os_sandbox, workflow_sha256))
        })();
        let (proxy, semantic, reader, os_sandbox, workflow_sha256) = match body {
            Ok(v) => v,
            Err(mut e) => {
                // Early-error path: never discard a cleanup failure; combine it with the original.
                let owned = session.is_owned();
                let closed = !owned || session.close();
                sweep_failed_cleanups(self.profiles, self.audit);
                if !closed {
                    trace.steps.push(self.audit.record(
                        trace.run,
                        WorkflowStep::SessionClose,
                        false,
                        WorkflowReason::CleanupFailed,
                    ));
                    e.message.push_str(
                        "; additionally: ephemeral profile cleanup failed (retained for retry)",
                    );
                }
                return Err(e);
            }
        };

        let session_id = session.session_id().to_string();
        let session_owned = session.is_owned();
        let session_kind = session.handle().kind();
        let session_destroyed = session.close();
        sweep_failed_cleanups(self.profiles, self.audit);
        // Owned sessions must be verifiably destroyed; a failed cleanup is audited as a failure.
        let (close_ok, close_reason) = if session_owned && !session_destroyed {
            (false, WorkflowReason::CleanupFailed)
        } else {
            (true, WorkflowReason::Ok)
        };
        trace.steps.push(self.audit.record(
            trace.run,
            WorkflowStep::SessionClose,
            close_ok,
            close_reason,
        ));

        Ok(InspectReport {
            workflow: "agent.ephemeral.inspect_page",
            session_id,
            session_kind,
            session_owned,
            session_destroyed,
            url_sanitized,
            host,
            action: if req.action.is_empty() {
                "ReadSemanticPage".into()
            } else {
                req.action.clone()
            },
            proxy,
            semantic,
            reader,
            os_sandbox,
            workflow_sha256,
            steps: trace.steps,
        })
    }

    /// Live Chromium Ephemeral browsing over the private FD 3/4 CDP pipe (zero TCP debugging
    /// port) with mandatory proxy lockdown, ending in the dual-layer `TabLiveProbe` check.
    pub fn live_browse(
        &self,
        session: &mut WorkflowSession<'a>,
        req: &LiveBrowseRequest,
    ) -> Result<LiveBrowseReport, WorkflowError> {
        let mut trace = self.trace();
        trace.step(WorkflowStep::ProfileGate, || {
            Self::require_ephemeral(session.handle().kind())
        })?;
        let (url_sanitized, _host) = self.gate(&mut trace, &req.url, "NavigateAgentTab")?;
        // CDP launches its own policy-identical proxy; release the pre-flight one first.
        session.proxy.take();

        let cfg = CdpLaunchConfig {
            chrome_binary: req.chrome_binary.clone(),
            headless: req.headless,
            net_policy: self.net_policy.clone(),
            auth_policy: self.auth_policy.clone(),
            allowed_loopback_ports: req.allowed_loopback_ports.clone(),
            adblock_rules: self.adblock_rules.clone(),
        };
        let handle = session.handle().clone();
        let url = req.url.clone();
        let (probe, document_complete, blocked, oopifs, stats) =
            trace.step(WorkflowStep::LiveBrowse, || {
                let mut cdp = CdpPipeClient::launch(handle, cfg)?;
                let sid = cdp.attach_initial_page()?;
                let nav = cdp.safe_navigate(&sid, &url)?;
                // `Page.navigate` succeeds at the protocol level even when the load itself
                // failed; the failure is only reported in `errorText`.
                if let Err(e) = navigation_result(&nav) {
                    cdp.close();
                    return Err(e);
                }
                let complete = cdp.wait_document_complete(&sid, 150);
                cdp.pump_events(&sid, 5);
                let probe = cdp.probe_live_tab_state(&sid, true, false);
                // Those helpers swallow per-call errors; a post-navigation timeout has already
                // killed Chromium and must not be recorded as a successful live browse.
                if let Err(e) = ensure_cdp_alive(cdp.is_dead()) {
                    cdp.close();
                    return Err(e);
                }
                let blocked = cdp.cdp_blocked_requests();
                let oopifs = cdp.attached_oopif_count();
                let stats = ProxyStatsSnapshot::from_stats(cdp.proxy_stats());
                cdp.close();
                Ok((probe, complete, blocked, oopifs, stats))
            })?;
        let protection_reason = probe.protection_reason();
        Ok(LiveBrowseReport {
            session_id: session.session_id().to_string(),
            session_kind: session.handle().kind(),
            url_sanitized,
            private_pipe_cdp: true,
            tcp_debugging_port: self
                .governor
                .config()
                .invariants
                .remote_debugging_tcp_port_enabled,
            navigated: true,
            document_complete,
            cdp_blocked_requests: blocked,
            attached_oopif_count: oopifs,
            eviction_safe: !probe.is_protected()
                && !self
                    .governor
                    .config()
                    .invariants
                    .remote_debugging_tcp_port_enabled,
            protection_reason,
            probe,
            proxy_stats: stats,
            steps: trace.steps,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    pub(super) static PANIC_ON_LOG: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Number of log calls to let through before `PANIC_ON_LOG` fires.
    static LOG_SKIP: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn should_panic_on_log() -> bool {
        if !PANIC_ON_LOG.load(Ordering::SeqCst) {
            return false;
        }
        if LOG_SKIP.load(Ordering::SeqCst) > 0 {
            LOG_SKIP.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        PANIC_ON_LOG.swap(false, Ordering::SeqCst)
    }

    use super::*;

    /// The cleanup registry/counter are process-global: serialise the tests that touch them.
    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    fn reset_globals() {
        FAILED_CLEANUPS.lock().clear();
        UNAUDITED_EVICTIONS.store(0, Ordering::Relaxed);
    }

    #[test]
    fn eviction_audit_is_capped_per_sweep_and_remainder_carried_forward() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        let extra = MAX_FAILED_CLEANUPS + 40;
        for i in 0..(MAX_FAILED_CLEANUPS + extra) {
            let h = profiles
                .open_or_create(ProfileKind::Ephemeral, &format!("ev-{i}"))
                .unwrap();
            record_failed_cleanup(&h);
        }
        assert_eq!(UNAUDITED_EVICTIONS.load(Ordering::Relaxed), extra as u64);
        let audit = WorkflowAuditLog::new();
        sweep_failed_cleanups(&profiles, &audit);
        let dropped = |a: &WorkflowAuditLog| {
            a.snapshot()
                .iter()
                .filter(|e| e.reason == WorkflowReason::CleanupDropped)
                .count()
        };
        // 256 per-drop entries + 1 summary; 40 remain pending, none lost.
        assert_eq!(dropped(&audit), MAX_FAILED_CLEANUPS + 1);
        assert_eq!(UNAUDITED_EVICTIONS.load(Ordering::Relaxed), 40);
        let audit2 = WorkflowAuditLog::new();
        sweep_failed_cleanups(&profiles, &audit2);
        assert_eq!(dropped(&audit2), 40);
        assert_eq!(UNAUDITED_EVICTIONS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn registration_is_not_blocked_while_a_retry_is_in_progress() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        let h0 = profiles
            .open_or_create(ProfileKind::Ephemeral, "slow-0")
            .unwrap();
        let h1 = profiles
            .open_or_create(ProfileKind::Ephemeral, "slow-1")
            .unwrap();
        record_failed_cleanup(&h0);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let worker = std::thread::spawn(move || {
            retry_failed_cleanups_with(&|_| true, &|_| {
                started_tx.send(()).unwrap();
                release_rx.lock().recv().unwrap(); // deletion "I/O" blocks here
                false // still failing -> must be put back
            })
        });
        started_rx.recv().unwrap();
        // Retry is mid-deletion: registry operations must complete without waiting for it.
        let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
        let h1c = h1.clone();
        std::thread::spawn(move || {
            record_failed_cleanup(&h1c);
            done_tx.send(pending_failed_cleanups().len()).unwrap();
        });
        let during = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("registry blocked while a retry holds deletion I/O");
        assert_eq!(during, 1); // h0 is drained (in flight), h1 registered
        release_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), 2);
        let pending = pending_failed_cleanups();
        assert_eq!(pending.len(), 2);
        assert!(pending[0].ends_with("ephemeral-slow-0")); // failure restored, oldest first
        reset_globals();
    }

    #[test]
    fn panicking_delete_restores_unresolved_handles_and_releases_in_flight() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        for i in 0..3 {
            let h = profiles
                .open_or_create(ProfileKind::Ephemeral, &format!("pn-{i}"))
                .unwrap();
            record_failed_cleanup(&h);
        }
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            retry_failed_cleanups_with(&|_| true, &|_| {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    true // first one verified gone
                } else {
                    panic!("deletion hook panics")
                }
            })
        }));
        assert!(r.is_err());
        assert_eq!(pending_failed_cleanups().len(), 2);
        assert_eq!(IN_FLIGHT.load(Ordering::SeqCst), 0);
        reset_globals();
    }

    #[test]
    fn logging_panic_during_drain_still_releases_in_flight() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        for i in 0..2 {
            let h = profiles
                .open_or_create(ProfileKind::Ephemeral, &format!("lp-{i}"))
                .unwrap();
            record_failed_cleanup(&h);
        }
        // The first log call after this point panics once (as `eprintln!` would on a broken
        // stderr): the failing-retry message inside the drain loop.
        PANIC_ON_LOG.store(true, Ordering::SeqCst);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            retry_failed_cleanups_with(&|_| true, &|_| false)
        }));
        PANIC_ON_LOG.store(false, Ordering::SeqCst);
        assert!(r.is_err(), "the simulated logging panic must propagate");
        // The unwind guard restored both handles and released the in-flight count.
        assert_eq!(IN_FLIGHT.load(Ordering::SeqCst), 0);
        assert_eq!(pending_failed_cleanups().len(), 2);
        reset_globals();
    }

    #[test]
    fn concurrent_sweep_reports_pending_while_another_retry_is_in_flight() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        let h = profiles
            .open_or_create(ProfileKind::Ephemeral, "inflight-0")
            .unwrap();
        record_failed_cleanup(&h);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let worker = std::thread::spawn(move || {
            let audit = WorkflowAuditLog::new();
            sweep_with(&audit, &|_| true, &|_| {
                started_tx.send(()).unwrap();
                release_rx.lock().recv().unwrap();
                false
            })
        });
        started_rx.recv().unwrap();
        let audit_b = WorkflowAuditLog::new();
        let b = sweep_with(&audit_b, &|_| true, &|_| true);
        assert!(b > 0, "sweep B must see the in-flight retry as pending");
        release_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), 1);
        assert_eq!(pending_total(), 1);
        reset_globals();
    }

    #[test]
    fn logging_panic_while_restoring_over_cap_still_releases_in_flight_and_lock() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        let drained = profiles
            .open_or_create(ProfileKind::Ephemeral, "rs-drained")
            .unwrap();
        record_failed_cleanup(&drained);
        let fillers: Vec<_> = (0..MAX_FAILED_CLEANUPS)
            .map(|i| {
                profiles
                    .open_or_create(ProfileKind::Ephemeral, &format!("rs-{i}"))
                    .unwrap()
            })
            .collect();
        let only_drained = drained.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            retry_failed_cleanups_with(&|h| h.data_dir() == only_drained.data_dir(), &|_| {
                // While the retry is in flight the registry fills up to its cap...
                for f in &fillers {
                    record_failed_cleanup(f);
                }
                // ...so restoring the failure evicts one entry. Let the "still failing" log
                // through, then panic inside the eviction log of `DrainGuard::drop`.
                LOG_SKIP.store(1, Ordering::SeqCst);
                PANIC_ON_LOG.store(true, Ordering::SeqCst);
                false
            })
        }));
        PANIC_ON_LOG.store(false, Ordering::SeqCst);
        LOG_SKIP.store(0, Ordering::SeqCst);
        assert!(r.is_err(), "the simulated logging panic must propagate");
        assert_eq!(IN_FLIGHT.load(Ordering::SeqCst), 0);
        // Registry lock was released by the unwind and the eviction was already accounted.
        assert_eq!(pending_failed_cleanups().len(), MAX_FAILED_CLEANUPS);
        assert_eq!(UNAUDITED_EVICTIONS.load(Ordering::Relaxed), 1);
        reset_globals();
    }

    #[test]
    fn failed_close_transfers_ownership_so_drop_never_retries() {
        use std::os::unix::fs::PermissionsExt;
        let _s = TEST_SERIAL.lock();
        reset_globals();
        if unsafe { libc::geteuid() } == 0 {
            return; // permission-based failure injection does not work as root
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("p");
        let profiles = ProfileManager::new(&root).unwrap();
        let handle = profiles
            .open_or_create(ProfileKind::Ephemeral, "own-0")
            .unwrap();
        let mut session = WorkflowSession {
            profiles: &profiles,
            handle: handle.clone(),
            session_id: "own-0".into(),
            owned: true,
            destroyed: false,
            registered: false,
            proxy: None,
        };
        // Root not writable: the final rmdir of the profile folder fails (EACCES).
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(!session.destroy_inner(), "deletion must fail");
        assert!(session.registered);
        assert_eq!(pending_failed_cleanups().len(), 1);
        // The failure is now writable again, as if the sweep's retry could succeed...
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        // ...but the session itself (explicit retry or `Drop`) must not touch the directory:
        // ownership of the retry belongs to the registry.
        assert!(!session.destroy_inner());
        drop(session);
        assert!(
            handle.data_dir().exists(),
            "Drop must not retry a registered failure"
        );
        assert_eq!(pending_failed_cleanups().len(), 1);
        // The registry owner (a sweep) completes the deletion.
        assert_eq!(retry_failed_cleanups(&profiles), 0);
        assert!(!handle.data_dir().exists());
        reset_globals();
    }

    #[test]
    fn navigate_error_text_is_reported_as_failure() {
        use serde_json::json;
        assert!(navigation_result(&json!({"frameId": "f", "loaderId": "l"})).is_ok());
        assert!(navigation_result(&json!({"frameId": "f", "errorText": null})).is_ok());
        let e =
            navigation_result(&json!({"frameId": "f", "errorText": "net::ERR_NAME_NOT_RESOLVED"}))
                .unwrap_err();
        assert_eq!(e.reason, WorkflowReason::ExecutionError);
        assert!(e.message.contains("net::ERR_NAME_NOT_RESOLVED"));
        // Non-printable / oversized text is sanitised and bounded.
        let long = format!("net::ERR\n\u{1b}[31m{}", "x".repeat(500));
        let e = navigation_result(&json!({ "errorText": long })).unwrap_err();
        assert!(
            e.message.len() < 200 && !e.message.contains('\n') && !e.message.contains('\u{1b}')
        );
        assert!(navigation_result(&json!({"errorText": 5})).is_err());
    }

    #[test]
    fn navigate_result_without_frame_id_is_not_success() {
        use serde_json::json;
        for bad in [
            json!(null),
            json!({}),
            json!({"loaderId": "l"}),
            json!({"frameId": null}),
            json!({"frameId": ""}),
            json!({"frameId": 7}),
            json!({"errorText": null}),
            json!("ok"),
        ] {
            let e = navigation_result(&bad).unwrap_err();
            assert_eq!(e.reason, WorkflowReason::ExecutionError, "{bad}");
            assert!(e.message.contains("frameId"), "{bad}: {}", e.message);
        }
    }

    #[test]
    fn dead_cdp_client_after_navigation_is_an_error() {
        assert!(ensure_cdp_alive(false).is_ok());
        let e = ensure_cdp_alive(true).unwrap_err();
        assert_eq!(e.reason, WorkflowReason::ExecutionError);
        assert!(e.message.contains("CDP connection died"));
    }

    #[test]
    fn failed_cleanup_registry_is_bounded_and_drops_are_audited() {
        let _s = TEST_SERIAL.lock();
        reset_globals();
        let tmp = tempfile::tempdir().unwrap();
        let profiles = ProfileManager::new(tmp.path().join("p")).unwrap();
        let total = MAX_FAILED_CLEANUPS + 5;
        for i in 0..total {
            let h = profiles
                .open_or_create(ProfileKind::Ephemeral, &format!("cap-{i}"))
                .unwrap();
            record_failed_cleanup(&h);
        }
        assert_eq!(pending_failed_cleanups().len(), MAX_FAILED_CLEANUPS);
        // Oldest were dropped, newest retained.
        let pending = pending_failed_cleanups();
        assert!(!pending.iter().any(|p| p.ends_with("ephemeral-cap-0")));
        assert!(
            pending
                .iter()
                .any(|p| p.ends_with(format!("ephemeral-cap-{}", total - 1)))
        );
        let audit = WorkflowAuditLog::new();
        // Production sweep: retries (dirs exist and are deletable -> all removed) and audits drops.
        let remaining = sweep_failed_cleanups(&profiles, &audit);
        assert_eq!(remaining, 0);
        let entries = audit.snapshot();
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.reason == WorkflowReason::CleanupDropped && !e.ok)
                .count(),
            5
        );
        assert!(
            entries
                .iter()
                .any(|e| e.step == WorkflowStep::CleanupSweep && e.ok)
        );
    }
}
