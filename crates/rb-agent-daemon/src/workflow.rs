use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use rb_cdp::CdpPipeTransport;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub cdp_pipe: Option<CdpPipeRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpPipeRequest {
    pub transport: String,
    pub endpoint: String,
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
    runtime_root: PathBuf,
}

impl AgentWorkflowOrchestrator {
    pub fn new(
        runtime_root: impl AsRef<std::path::Path>,
        worker_bin: Option<PathBuf>,
    ) -> Result<Self, ProfileError> {
        let ephemeral_profile_root = runtime_root.as_ref().join("ephemeral-workflows");
        Ok(Self {
            profiles: ProfileManager::new(ephemeral_profile_root)?,
            worker_bin,
            net_policy: NetworkPolicy::default(),
            policy: WorkflowPolicy::default(),
            runtime_root: runtime_root.as_ref().to_path_buf(),
        })
    }

    pub fn run(
        &self,
        request: AgentWorkflowRequest,
    ) -> Result<AgentWorkflowResult, AgentWorkflowError> {
        if request.profile_kind != ProfileKind::Ephemeral
            || request.profile_path.is_some()
            || request.html.as_ref().is_some_and(|html| {
                html.len() > self.policy.max_html_bytes || html.len() > MAX_INPUT_BYTES
            })
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let cdp_pipe = request.cdp_pipe.clone();
        if let Some(cdp) = cdp_pipe.as_ref() {
            if cdp.transport != "pipe" {
                return Err(AgentWorkflowError::InvalidRequest);
            }
            let endpoint = Path::new(&cdp.endpoint);
            if !endpoint.is_absolute()
                || cdp.endpoint.to_ascii_lowercase().contains("://")
                || cdp.endpoint.contains("remote-debugging-port")
            {
                return Err(AgentWorkflowError::InvalidRequest);
            }
            let cdp_root = self.runtime_root.join("cdp-pipes");
            if !endpoint.starts_with(&cdp_root) {
                return Err(AgentWorkflowError::InvalidRequest);
            }
        }
        let target = self
            .net_policy
            .validate_url_syntax(&request.target_url)
            .map_err(|_| AgentWorkflowError::PolicyRejected)?;
        let fetch_url = target.as_str().to_string();
        let target_url = self.net_policy.sanitize_url_for_log(&fetch_url);

        let worker_bin = self
            .worker_bin
            .as_ref()
            .ok_or(AgentWorkflowError::SandboxUnavailable)?;
        let mut audit_events = vec![WorkflowAuditEvent {
            stage: WorkflowAuditStage::RequestValidated,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        }];
        let token = SecretToken::generate().map_err(|_| AgentWorkflowError::ProfileFailed)?;
        let profile_id = format!("wf-{}", &token.as_str()[..24]);
        let handle = self
            .profiles
            .open_or_create(ProfileKind::Ephemeral, &profile_id)
            .map_err(|_| AgentWorkflowError::ProfileFailed)?;
        let mut profile = EphemeralProfileGuard {
            manager: &self.profiles,
            handle: Some(handle),
        };
        profile
            .handle()
            .verify_directory_identity()
            .map_err(|_| AgentWorkflowError::ProfileFailed)?;
        let cdp_mode = if let Some(cdp) = cdp_pipe.as_ref() {
            #[cfg(unix)]
            {
                let mut transport = CdpPipeTransport::connect_ipc(&cdp.endpoint)
                    .map_err(|_| AgentWorkflowError::CdpPipeFailed)?;
                transport
                    .inspect_and_navigate(&fetch_url)
                    .map_err(|_| AgentWorkflowError::CdpPipeFailed)?;
                CdpMode::Pipe
            }
            #[cfg(not(unix))]
            {
                let _ = cdp;
                return Err(AgentWorkflowError::CdpPipeFailed);
            }
        } else {
            CdpMode::Tier0Only
        };
        audit_events.push(WorkflowAuditEvent {
            stage: WorkflowAuditStage::ProfileCreated,
            allowed: true,
            category: WorkflowAuditCategory::Ok,
        });

        let html = match request.html {
            Some(html) => html,
            None => {
                let html = fetch_html_via_proxy(
                    &fetch_url,
                    &self.net_policy,
                    self.policy.max_html_bytes,
                    Duration::from_millis(self.policy.fetch_timeout_millis),
                )
                .map_err(|error| match error {
                    FetchError::PolicyRejected => AgentWorkflowError::PolicyRejected,
                    FetchError::TooLarge => AgentWorkflowError::ResponseTooLarge,
                    _ => AgentWorkflowError::FetchFailed,
                })?;
                audit_events.push(WorkflowAuditEvent {
                    stage: WorkflowAuditStage::FetchCompleted,
                    allowed: true,
                    category: WorkflowAuditCategory::Ok,
                });
                html
            }
        };
        if html.len() > self.policy.max_html_bytes || html.len() > MAX_INPUT_BYTES {
            return Err(AgentWorkflowError::ResponseTooLarge);
        }
        let html_bytes = html.len();
        let semantic = run_sandboxed_parse(
            worker_bin,
            &ParseRequest {
                url: target_url.clone(),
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

        let reader = run_sandboxed_reader_sanitize(
            worker_bin,
            &ReaderSanitizeRequest {
                url: target_url,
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
