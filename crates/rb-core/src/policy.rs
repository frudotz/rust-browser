//! External Authorization Policy for Prompt-Injection Containment.
//!
//! Host-side policy decisions NEVER trust page DOM attributes, page text, or
//! model-claimed justifications. Unknown or high-risk actions fail closed.

use serde::{Deserialize, Serialize};
use crate::profile::ProfileKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentAction {
    /// Read-only Tier 0 semantic parse of a validated URL.
    ReadSemanticPage { host: String },
    /// Navigate an isolated agent Chromium tab.
    NavigateAgentTab { host: String, profile_kind: ProfileKind },
    /// Submit a web form or trigger a state-changing POST.
    SubmitForm { host: String },
    /// Trigger file download or filesystem write.
    DownloadFile { host: String },
    /// Write to OS clipboard.
    ClipboardWrite,
    /// Access a human profile or cookie jar.
    AccessHumanProfile,
    /// Read resource governor metrics.
    GovernorRead,
    /// Request eviction of an idle, unprotected tab.
    GovernorEvictIdle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdict {
    Allow,
    Deny { reason: String },
    RequireExplicitHumanApproval { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalAuthPolicy {
    /// Optional domain allowlist (if non-empty, only listed hosts or subdomains are allowed).
    pub allowed_hosts: Vec<String>,
    /// Explicitly blocked hosts (always takes precedence).
    pub denied_hosts: Vec<String>,
    /// Allow agent form submission without human prompt (default: false — fail-closed).
    pub allow_form_submit: bool,
    /// Allow agent file downloads without human prompt (default: false — fail-closed).
    pub allow_downloads: bool,
}

impl Default for ExternalAuthPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            allow_form_submit: false,
            allow_downloads: false,
        }
    }
}

impl ExternalAuthPolicy {
    fn host_matches(pattern: &str, host: &str) -> bool {
        let p = crate::net_policy::canonical_host(pattern);
        let h = crate::net_policy::canonical_host(host);
        !p.is_empty() && (h == p || h.ends_with(&format!(".{p}")))
    }

    fn check_host(&self, host: &str) -> Result<(), String> {
        if self.denied_hosts.iter().any(|d| Self::host_matches(d, host)) {
            return Err(format!("host `{host}` is explicitly denied by policy"));
        }
        if !self.allowed_hosts.is_empty()
            && !self
                .allowed_hosts
                .iter()
                .any(|a| Self::host_matches(a, host))
        {
            return Err(format!("host `{host}` is outside configured allowlist"));
        }
        Ok(())
    }

    pub fn evaluate(&self, action: &AgentAction) -> PolicyVerdict {
        match action {
            AgentAction::AccessHumanProfile => PolicyVerdict::Deny {
                reason: "agents are strictly forbidden from accessing human profiles".into(),
            },
            AgentAction::ClipboardWrite => PolicyVerdict::RequireExplicitHumanApproval {
                reason: "clipboard writes require explicit user gesture/approval".into(),
            },
            AgentAction::ReadSemanticPage { host } => match self.check_host(host) {
                Ok(()) => PolicyVerdict::Allow,
                Err(reason) => PolicyVerdict::Deny { reason },
            },
            AgentAction::NavigateAgentTab { host, profile_kind } => {
                if *profile_kind == ProfileKind::Human {
                    return PolicyVerdict::Deny {
                        reason: "agent navigation cannot target a Human profile".into(),
                    };
                }
                match self.check_host(host) {
                    Ok(()) => PolicyVerdict::Allow,
                    Err(reason) => PolicyVerdict::Deny { reason },
                }
            }
            AgentAction::SubmitForm { host } => {
                if let Err(reason) = self.check_host(host) {
                    return PolicyVerdict::Deny { reason };
                }
                if self.allow_form_submit {
                    PolicyVerdict::Allow
                } else {
                    PolicyVerdict::RequireExplicitHumanApproval {
                        reason: "form submission is blocked by default to contain prompt injection"
                            .into(),
                    }
                }
            }
            AgentAction::DownloadFile { host } => {
                if let Err(reason) = self.check_host(host) {
                    return PolicyVerdict::Deny { reason };
                }
                if self.allow_downloads {
                    PolicyVerdict::Allow
                } else {
                    PolicyVerdict::RequireExplicitHumanApproval {
                        reason: "downloads require explicit human approval".into(),
                    }
                }
            }
            AgentAction::GovernorRead | AgentAction::GovernorEvictIdle => PolicyVerdict::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_blocks_human_profile_and_high_risk_actions() {
        let pol = ExternalAuthPolicy::default();
        assert!(matches!(
            pol.evaluate(&AgentAction::AccessHumanProfile),
            PolicyVerdict::Deny { .. }
        ));
        assert!(matches!(
            pol.evaluate(&AgentAction::NavigateAgentTab {
                host: "example.com".into(),
                profile_kind: ProfileKind::Human
            }),
            PolicyVerdict::Deny { .. }
        ));
        assert!(matches!(
            pol.evaluate(&AgentAction::SubmitForm {
                host: "example.com".into()
            }),
            PolicyVerdict::RequireExplicitHumanApproval { .. }
        ));
        assert_eq!(
            pol.evaluate(&AgentAction::ReadSemanticPage {
                host: "example.com".into()
            }),
            PolicyVerdict::Allow
        );
    }
}
