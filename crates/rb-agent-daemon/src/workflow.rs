use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rb_cdp::{CdpLaunchConfig, CdpPipeClient};
use rb_core::crypto::SecretToken;
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind, ProfileManager};
use rb_net_proxy::fetch::{FetchError, MAX_AGENT_FETCH_TIMEOUT, fetch_html_via_proxy};
use rb_parser_worker::ParseRequest;
use rb_parser_worker::reader::{ReaderSanitizeRequest, SanitizedReaderDocument};
use rb_parser_worker::sandbox::{run_sandboxed_parse, run_sandboxed_reader_sanitize};
use rb_parser_worker::{MAX_INPUT_BYTES, SemanticDocument};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_WORKFLOW_HTML_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_WORKFLOW_DURATION: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowRequest {
    pub target_url: String,
    #[serde(default)]
    pub html: Option<String>,
    pub profile_kind: ProfileKind,
    #[serde(default)]
    pub profile_path: Option<PathBuf>,
    #[serde(default)]
    pub previous_hash: Option<String>,
    #[serde(default)]
    pub cdp_session_id: Option<String>,
    #[serde(default)]
    pub cdp_mode: Option<CdpMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdpMode {
    Pipe,
    Tier0Only,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowPolicy {
    pub max_html_bytes: usize,
    pub fetch_timeout_millis: u64,
    pub cdp_mode: CdpMode,
}

impl Default for WorkflowPolicy {
    fn default() -> Self {
        Self {
            max_html_bytes: MAX_WORKFLOW_HTML_BYTES,
            fetch_timeout_millis: MAX_AGENT_FETCH_TIMEOUT.as_millis() as u64,
            cdp_mode: CdpMode::Tier0Only,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowAuditStage {
    RequestValidated,
    FetchCompleted,
    ProfileCreated,
    SemanticExtraction,
    ReaderSanitization,
    ProfileCleanup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowAuditCategory {
    Ok,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowAuditEvent {
    pub stage: WorkflowAuditStage,
    pub allowed: bool,
    pub category: WorkflowAuditCategory,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenEfficiencyMetrics {
    pub raw_html_bytes: usize,
    pub semantic_json_bytes: usize,
    pub sanitized_reader_bytes: usize,
    pub compression_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentWorkflowResult {
    pub semantic: SemanticDocument,
    pub reader: SanitizedReaderDocument,
    pub metrics: TokenEfficiencyMetrics,
    pub cdp_mode: CdpMode,
    pub profile_cleanup_completed: bool,
    pub audit_events: Vec<WorkflowAuditEvent>,
}

#[derive(Debug, Error)]
pub enum AgentWorkflowError {
    #[error("invalid workflow request")]
    InvalidRequest,
    #[error("network policy rejected target")]
    PolicyRejected,
    #[error("remote fetch failed")]
    FetchFailed,
    #[error("remote response exceeded allowed size")]
    ResponseTooLarge,
    #[error("sandboxed parser worker unavailable")]
    SandboxUnavailable,
    #[error("sandboxed workflow stage failed")]
    SandboxExecutionFailed,
    #[error("ephemeral profile operation failed")]
    ProfileFailed,
    #[error("ephemeral profile cleanup failed")]
    CleanupFailed,
    #[error("CDP pipe exchange failed")]
    CdpPipeFailed,
    #[error("workflow exceeded its absolute execution deadline")]
    WorkflowTimeout,
}

impl AgentWorkflowError {
    pub fn category(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::PolicyRejected => "policy_rejected",
            Self::FetchFailed => "fetch_failed",
            Self::ResponseTooLarge => "response_too_large",
            Self::SandboxUnavailable => "sandbox_unavailable",
            Self::SandboxExecutionFailed => "sandbox_execution_failed",
            Self::ProfileFailed => "profile_failed",
            Self::CleanupFailed => "cleanup_failed",
            Self::CdpPipeFailed => "cdp_pipe_failed",
            Self::WorkflowTimeout => "workflow_timeout",
        }
    }
}

struct EphemeralProfileGuard<'a> {
    manager: &'a ProfileManager,
    handle: Option<ProfileHandle>,
}

impl EphemeralProfileGuard<'_> {
    fn handle(&self) -> &ProfileHandle {
        self.handle.as_ref().expect("ephemeral profile is present")
    }

    fn cleanup(&mut self) -> Result<(), ProfileError> {
        let Some(handle) = self.handle.as_ref() else {
            return Ok(());
        };
        self.manager.destroy_ephemeral(handle)?;
        self.handle = None;
        Ok(())
    }
}

impl Drop for EphemeralProfileGuard<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.as_ref() {
            let _ = self.manager.destroy_ephemeral(handle);
        }
    }
}

pub struct AgentWorkflowOrchestrator {
    profiles: ProfileManager,
    worker_bin: Option<PathBuf>,
    net_policy: NetworkPolicy,
    policy: WorkflowPolicy,
    cdp_browser_binary: Option<PathBuf>,
    cdp_profiles: Mutex<HashMap<String, ProfileHandle>>,
    cdp_sessions: Mutex<HashMap<String, CdpPipeClient>>,
}

impl Drop for AgentWorkflowOrchestrator {
    fn drop(&mut self) {
        let sessions = std::mem::take(&mut *self.cdp_sessions.lock());
        drop(sessions);
        let profiles = std::mem::take(&mut *self.cdp_profiles.lock());
        for (_, profile) in profiles {
            let _ = self.profiles.destroy_ephemeral(&profile);
        }
    }
}

impl AgentWorkflowOrchestrator {
    pub fn new(
        runtime_root: impl AsRef<std::path::Path>,
        worker_bin: Option<PathBuf>,
    ) -> Result<Self, ProfileError> {
        Self::new_inner(runtime_root, worker_bin, None)
    }

    pub fn new_with_cdp_launcher(
        runtime_root: impl AsRef<std::path::Path>,
        worker_bin: Option<PathBuf>,
        cdp_browser_binary: PathBuf,
    ) -> Result<Self, ProfileError> {
        Self::new_inner(runtime_root, worker_bin, Some(cdp_browser_binary))
    }

    fn new_inner(
        runtime_root: impl AsRef<std::path::Path>,
        worker_bin: Option<PathBuf>,
        cdp_browser_binary: Option<PathBuf>,
    ) -> Result<Self, ProfileError> {
        let ephemeral_profile_root = runtime_root.as_ref().join("ephemeral-workflows");
        Ok(Self {
            profiles: ProfileManager::new(ephemeral_profile_root)?,
            worker_bin,
            net_policy: NetworkPolicy::default(),
            policy: WorkflowPolicy::default(),
            cdp_browser_binary,
            cdp_profiles: Mutex::new(HashMap::new()),
            cdp_sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Reserve an ephemeral profile for a daemon-owned hardened CDP session.
    pub fn reserve_cdp_profile(&self) -> Result<(String, ProfileHandle), AgentWorkflowError> {
        let token = SecretToken::generate().map_err(|_| AgentWorkflowError::ProfileFailed)?;
        let session_id = format!("cdp-{}", &token.as_str()[..24]);
        let profile_id = format!("wf-{}", &token.as_str()[24..48]);
        let profile = self
            .profiles
            .open_or_create(ProfileKind::Ephemeral, &profile_id)
            .map_err(|_| AgentWorkflowError::ProfileFailed)?;
        self.cdp_profiles
            .lock()
            .insert(session_id.clone(), profile.clone());
        Ok((session_id, profile))
    }

    /// Register only an `rb-cdp` session launched with the reserved exact profile handle.
    pub fn register_cdp_session(
        &self,
        session_id: &str,
        session: CdpPipeClient,
    ) -> Result<(), AgentWorkflowError> {
        let reserved = self
            .cdp_profiles
            .lock()
            .get(session_id)
            .cloned()
            .ok_or(AgentWorkflowError::CdpPipeFailed)?;
        if session.profile() != &reserved
            || !session.is_workflow_safe()
            || !session.profile().verify_directory_identity().is_ok()
        {
            return Err(AgentWorkflowError::CdpPipeFailed);
        }
        let mut sessions = self.cdp_sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(AgentWorkflowError::CdpPipeFailed);
        }
        sessions.insert(session_id.to_string(), session);
        Ok(())
    }

    pub fn discard_cdp_profile(&self, session_id: &str) -> Result<(), AgentWorkflowError> {
        self.cdp_sessions.lock().remove(session_id);
        if let Some(profile) = self.cdp_profiles.lock().remove(session_id) {
            self.profiles
                .destroy_ephemeral(&profile)
                .map_err(|_| AgentWorkflowError::CleanupFailed)?;
        }
        Ok(())
    }

    fn valid_cdp_session_id(session_id: &str) -> bool {
        session_id.len() == 28
            && session_id.starts_with("cdp-")
            && session_id[4..].bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    pub fn run(
        &self,
        request: AgentWorkflowRequest,
    ) -> Result<AgentWorkflowResult, AgentWorkflowError> {
        let deadline = Instant::now() + MAX_WORKFLOW_DURATION;
        if request.profile_kind != ProfileKind::Ephemeral
            || request.profile_path.is_some()
            || request.html.as_ref().is_some_and(|html| {
                html.len() > self.policy.max_html_bytes || html.len() > MAX_INPUT_BYTES
            })
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let cdp_session_id = request.cdp_session_id.as_deref();
        if cdp_session_id.is_some_and(|id| !Self::valid_cdp_session_id(id)) {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        if request.cdp_mode == Some(CdpMode::Tier0Only) && cdp_session_id.is_some() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let cdp_requested =
            request.cdp_mode == Some(CdpMode::Pipe) || request.cdp_session_id.is_some();
        let target = self
            .net_policy
            .validate_url_syntax(&request.target_url)
            .map_err(|_| AgentWorkflowError::PolicyRejected)?;
        let fetch_url = target.as_str().to_string();

        let worker_bin = self
            .worker_bin
            .as_ref()
            .ok_or(AgentWorkflowError::SandboxUnavailable)?;
        let mut audit_events = vec![WorkflowAuditEvent {
            stage: WorkflowAuditStage::RequestValidated,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        }];
        let (handle, mut pending_cdp_session) = if let Some(session_id) = cdp_session_id {
            let session = self.cdp_sessions.lock().remove(session_id);
            let reserved = self.cdp_profiles.lock().remove(session_id);
            match (session, reserved) {
                (Some(session), Some(profile))
                    if session.profile() == &profile && session.is_workflow_safe() =>
                {
                    (profile, Some(session))
                }
                (session, Some(profile)) => {
                    drop(session);
                    self.profiles
                        .destroy_ephemeral(&profile)
                        .map_err(|_| AgentWorkflowError::CleanupFailed)?;
                    return Err(AgentWorkflowError::CdpPipeFailed);
                }
                (session, None) => {
                    drop(session);
                    return Err(AgentWorkflowError::CdpPipeFailed);
                }
            }
        } else {
            let token = SecretToken::generate().map_err(|_| AgentWorkflowError::ProfileFailed)?;
            let profile_id = format!("wf-{}", &token.as_str()[..24]);
            let profile = self
                .profiles
                .open_or_create(ProfileKind::Ephemeral, &profile_id)
                .map_err(|_| AgentWorkflowError::ProfileFailed)?;
            (profile, None)
        };
        let mut profile = EphemeralProfileGuard {
            manager: &self.profiles,
            handle: Some(handle),
        };
        if profile.handle().verify_directory_identity().is_err() {
            drop(pending_cdp_session);
            return Err(AgentWorkflowError::ProfileFailed);
        }
        if cdp_requested && pending_cdp_session.is_none() {
            let browser_binary = self
                .cdp_browser_binary
                .as_ref()
                .ok_or(AgentWorkflowError::CdpPipeFailed)?;
            if !browser_binary.is_absolute() {
                return Err(AgentWorkflowError::CdpPipeFailed);
            }
            let session = CdpPipeClient::launch(
                profile.handle().clone(),
                CdpLaunchConfig {
                    chrome_binary: browser_binary.clone(),
                    ..CdpLaunchConfig::default()
                },
            )
            .map_err(|_| AgentWorkflowError::CdpPipeFailed)?;
            pending_cdp_session = Some(session);
        }
        let mut cdp_session = pending_cdp_session;
        let cdp_mode = if let Some(session) = cdp_session.as_mut() {
            session
                .navigate_and_verify_until(&fetch_url, deadline)
                .map_err(|_| {
                    if Instant::now() >= deadline {
                        AgentWorkflowError::WorkflowTimeout
                    } else {
                        AgentWorkflowError::CdpPipeFailed
                    }
                })?;
            CdpMode::Pipe
        } else {
            CdpMode::Tier0Only
        };
        audit_events.push(WorkflowAuditEvent {
            stage: WorkflowAuditStage::ProfileCreated,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        });

        let (html, content_url) = match request.html {
            Some(html) => (html, fetch_url.clone()),
            None => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(AgentWorkflowError::WorkflowTimeout);
                }
                let fetched = fetch_html_via_proxy(
                    &fetch_url,
                    &self.net_policy,
                    self.policy.max_html_bytes,
                    Duration::from_millis(self.policy.fetch_timeout_millis).min(remaining),
                )
                .map_err(|error| match error {
                    FetchError::PolicyRejected => AgentWorkflowError::PolicyRejected,
                    FetchError::TooLarge => AgentWorkflowError::ResponseTooLarge,
                    FetchError::Timeout if Instant::now() >= deadline => {
                        AgentWorkflowError::WorkflowTimeout
                    }
                    _ => AgentWorkflowError::FetchFailed,
                })?;
                audit_events.push(WorkflowAuditEvent {
                    stage: WorkflowAuditStage::FetchCompleted,
                    allowed: true,
                    category: WorkflowAuditCategory::Ok,
                });
                (fetched.html, fetched.effective_url)
            }
        };
        if html.len() > self.policy.max_html_bytes || html.len() > MAX_INPUT_BYTES {
            return Err(AgentWorkflowError::ResponseTooLarge);
        }
        let html_bytes = html.len();
        if deadline.saturating_duration_since(Instant::now())
            <= rb_parser_worker::sandbox::DEFAULT_TIMEOUT
        {
            return Err(AgentWorkflowError::WorkflowTimeout);
        }
        let content_url = self.net_policy.sanitize_url_for_log(&content_url);
        let semantic = run_sandboxed_parse(
            worker_bin,
            &ParseRequest {
                url: content_url.clone(),
                html: html.clone(),
                previous_hash: request.previous_hash,
            },
        )
        .map_err(|_| AgentWorkflowError::SandboxExecutionFailed)?;
        if semantic.policy_proof.os_sandbox.is_none() {
            return Err(AgentWorkflowError::SandboxExecutionFailed);
        }
        audit_events.push(WorkflowAuditEvent {
            stage: WorkflowAuditStage::SemanticExtraction,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        });

        if deadline.saturating_duration_since(Instant::now())
            <= rb_parser_worker::sandbox::DEFAULT_TIMEOUT
        {
            return Err(AgentWorkflowError::WorkflowTimeout);
        }
        let reader = run_sandboxed_reader_sanitize(
            worker_bin,
            &ReaderSanitizeRequest {
                url: content_url,
                html,
            },
        )
        .map_err(|_| AgentWorkflowError::SandboxExecutionFailed)?;
        if reader.policy_proof.os_sandbox.is_none() {
            return Err(AgentWorkflowError::SandboxExecutionFailed);
        }
        audit_events.push(WorkflowAuditEvent {
            stage: WorkflowAuditStage::ReaderSanitization,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        });

        let semantic_json_bytes = serde_json::to_vec(&semantic)
            .map_err(|_| AgentWorkflowError::SandboxExecutionFailed)?
            .len();
        let sanitized_reader_bytes = reader.sanitized_html.len();
        let combined_output_bytes = semantic_json_bytes.saturating_add(sanitized_reader_bytes);
        let compression_ratio = if html_bytes == 0 {
            0.0
        } else {
            combined_output_bytes as f64 / html_bytes as f64
        };

        drop(cdp_session);
        profile
            .cleanup()
            .map_err(|_| AgentWorkflowError::CleanupFailed)?;
        audit_events.push(WorkflowAuditEvent {
            stage: WorkflowAuditStage::ProfileCleanup,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        });

        Ok(AgentWorkflowResult {
            semantic,
            reader,
            metrics: TokenEfficiencyMetrics {
                raw_html_bytes: html_bytes,
                semantic_json_bytes,
                sanitized_reader_bytes,
                compression_ratio,
            },
            cdp_mode,
            profile_cleanup_completed: true,
            audit_events,
        })
    }
}
