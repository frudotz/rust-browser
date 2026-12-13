//! Portable evidence checks. Only reviewed in-tree captures feed the CRI report.
use super::{ProcStatusSandboxFields, ProofScope};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Serialize, Deserialize)]
pub struct MacosKernelProof {
    pub pid: u32,
    pub seatbelt_profile_applied: bool,
    pub network_outbound_denied: bool,
    pub file_write_data_denied: bool,
    pub process_fork_denied: bool,
}

impl MacosKernelProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        if !self.seatbelt_profile_applied {
            return Err("Seatbelt profile inactive");
        }
        if !self.network_outbound_denied
            || !self.file_write_data_denied
            || !self.process_fork_denied
        {
            return Err("Seatbelt default operation checks did not deny");
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WindowsRendererSandboxProof {
    pub pid: u32,
    pub integrity_rid: u32,
    pub app_container: bool,
    pub restricted_token: bool,
    pub dep_enabled: Option<bool>,
    pub aslr_flags: Option<u32>,
    pub prohibit_dynamic_code: Option<bool>,
    pub disable_win32k_system_calls: Option<bool>,
}

impl WindowsRendererSandboxProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        // An AppContainer or restricted SID list never overrides elevated integrity.
        if !matches!(self.integrity_rid, 0 | 0x1000) {
            return Err("token integrity must be Untrusted or Low");
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NamespaceDifferences {
    pub pid: bool,
    pub net: bool,
    pub mnt: bool,
    pub user: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LinuxRendererSandboxProof {
    pub pid: u32,
    pub parent_pid: u32,
    pub status: ProcStatusSandboxFields,
    pub different_namespaces: NamespaceDifferences,
}

impl LinuxRendererSandboxProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        self.status.verify()
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct PlatformSandboxEvidence {
    platform: &'static str,
    scope: ProofScope,
    sandbox_verified: bool,
    negative_control_detected: bool,
}

impl PlatformSandboxEvidence {
    fn verified(&self, platform: &str) -> bool {
        self.platform == platform
            && self.scope == ProofScope::LiveCefRenderer
            && self.sandbox_verified
            && self.negative_control_detected
    }
}

#[derive(Debug, Serialize)]
pub struct CrossPlatformRendererSandboxMatrix {
    pub macos: PlatformSandboxEvidence,
    pub linux: PlatformSandboxEvidence,
    pub windows: PlatformSandboxEvidence,
}

const MACOS_CAPTURE: &str =
    include_str!("../../../../docs/reports/stage-l3-macos-renderer-sandbox.json");
const STAGE_H: &str =
    include_str!("../../../../docs/research/stage-h-renderer-sandbox-results.json");

impl CrossPlatformRendererSandboxMatrix {
    pub fn reviewed() -> Self {
        // Never accept untrusted CLI input or the current host's self-test as release evidence.
        Self {
            macos: verify_macos_renderer_proof(MACOS_CAPTURE).unwrap_or(PlatformSandboxEvidence {
                platform: "macos",
                ..Default::default()
            }),
            linux: PlatformSandboxEvidence {
                platform: "linux",
                ..Default::default()
            },
            windows: PlatformSandboxEvidence {
                platform: "windows",
                ..Default::default()
            },
        }
    }

    pub fn all_tier1_verified(&self) -> bool {
        self.macos.verified("macos")
            && self.linux.verified("linux")
            && self.windows.verified("windows")
    }
}

#[derive(Debug, Deserialize)]
struct Run<T> {
    browser_pid: u32,
    no_sandbox: bool,
    cef_module_verified: bool,
    fixture_js_executed: bool,
    renderers: Vec<T>,
}

#[derive(Debug, Deserialize)]
pub struct LiveCefRendererProof<T> {
    platform: String,
    scope: ProofScope,
    cef_version: String,
    chromium_version: String,
    renderer_pid: u32,
    sandbox_verified: bool,
    negative_control_detected: bool,
    seatbelt_profile_applied: Option<bool>,
    positive: Run<T>,
    negative: Run<T>,
}

pub type MacosRendererSandboxProof = LiveCefRendererProof<MacosKernelProof>;

impl<T> LiveCefRendererProof<T> {
    fn validate(
        &self,
        platform: &'static str,
        check: impl Fn(&T, u32, bool) -> (u32, bool),
    ) -> Result<PlatformSandboxEvidence, &'static str> {
        #[derive(Deserialize)]
        struct Pins {
            cef_version: String,
            chromium_cef_version: String,
        }
        let pins: Pins = serde_json::from_str(include_str!("../../../../pins.json"))
            .map_err(|_| "invalid pins")?;
        if self.platform != platform
            || self.scope != ProofScope::LiveCefRenderer
            || !self.sandbox_verified
            || !self.negative_control_detected
            || pins.cef_version.split('+').next() != Some(self.cef_version.as_str())
            || pins.chromium_cef_version != self.chromium_version
        {
            return Err("incomplete or unpinned live CEF proof");
        }
        let mut seen = HashSet::new();
        for (run, negative) in [(&self.positive, false), (&self.negative, true)] {
            if !run.cef_module_verified
                || !run.fixture_js_executed
                || run.no_sandbox != negative
                || run.browser_pid == 0
                || !seen.insert(run.browser_pid)
                || run.renderers.is_empty()
            {
                return Err("missing CEF run or control");
            }
            let mut observed = false;
            for renderer in &run.renderers {
                let (pid, valid) = check(renderer, run.browser_pid, negative);
                if !valid || pid == 0 || !seen.insert(pid) {
                    return Err("invalid renderer observation");
                }
                observed |= self.renderer_pid == pid;
            }
            if !negative && !observed {
                return Err("renderer PID not in positive run");
            }
        }
        Ok(PlatformSandboxEvidence {
            platform,
            scope: self.scope,
            sandbox_verified: self.sandbox_verified,
            negative_control_detected: self.negative_control_detected,
        })
    }
}

/// Stage H stripped PIDs and recorded only a positive run. Require its original
/// runtime and Seatbelt summary plus the PID-bearing paired Stage L3 capture.
pub fn verify_macos_renderer_proof(json: &str) -> Result<PlatformSandboxEvidence, &'static str> {
    let pair: MacosRendererSandboxProof =
        serde_json::from_str(json).map_err(|_| "invalid macOS proof")?;
    let legacy: serde_json::Value =
        serde_json::from_str(STAGE_H).map_err(|_| "invalid Stage H proof")?;
    let summary = &legacy["summary"];
    if pair.seatbelt_profile_applied != Some(true)
        || legacy["runtime_cef_version"]
            != format!("cef={} chrome={}", pair.cef_version, pair.chromium_version)
        || legacy["chrome_runtime_style_verified"] != true
        || legacy["expected_http_200_load_end_verified"] != true
        || legacy["browser_js_execution_computed"] != 1240
        || summary["renderer_count"].as_u64().unwrap_or(0) == 0
        || summary["no_sandbox_flag_seen"] != false
        || summary["disable_gpu_sandbox_flag_seen"] != false
        || summary["all_observed_renderers_seatbelt_active_and_unfiltered_denied"] != true
        || summary["all_helpers_kernel_seatbelt_active"] != true
    {
        return Err("missing Stage H or live Seatbelt evidence");
    }
    pair.validate("macos", |r, _, negative| {
        (
            r.pid,
            if negative {
                !r.seatbelt_profile_applied
            } else {
                r.verify().is_ok()
            },
        )
    })
}

pub fn verify_linux_renderer_proof(json: &str) -> Result<PlatformSandboxEvidence, &'static str> {
    let pair: LiveCefRendererProof<LinuxRendererSandboxProof> =
        serde_json::from_str(json).map_err(|_| "invalid Linux proof")?;
    pair.validate("linux", |r, browser, negative| {
        let ns = &r.different_namespaces;
        let valid = if negative {
            r.status.seccomp < 2 || (r.status.seccomp == 2 && !r.status.no_new_privs)
        } else {
            r.verify().is_ok() && ns.pid && ns.net
        };
        (r.pid, r.parent_pid == browser && valid)
    })
}

pub fn verify_windows_renderer_proof(json: &str) -> Result<PlatformSandboxEvidence, &'static str> {
    let pair: LiveCefRendererProof<WindowsRendererSandboxProof> =
        serde_json::from_str(json).map_err(|_| "invalid Windows proof")?;
    pair.validate("windows", |r, _, negative| {
        (
            r.pid,
            if negative {
                r.integrity_rid >= 0x2000
            } else {
                r.verify().is_ok() && (r.app_container || r.restricted_token)
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_in_pair_requires_real_renderer_observations_on_both_runs() {
        assert!(verify_macos_renderer_proof(STAGE_H).is_err());
        assert!(
            verify_macos_renderer_proof(MACOS_CAPTURE)
                .unwrap()
                .verified("macos")
        );
        for (pointer, replacement) in [
            ("/sandbox_verified", "false"),
            ("/negative_control_detected", "false"),
            ("/scope", "\"KernelHarnessOnly\""),
            ("/cef_version", "\"0.0.0\""),
            ("/renderer_pid", "0"),
            ("/seatbelt_profile_applied", "false"),
            ("/positive/renderers/0/process_fork_denied", "false"),
            ("/positive/renderers", "[]"),
            ("/negative/no_sandbox", "false"),
            ("/negative/renderers/0/seatbelt_profile_applied", "true"),
            ("/negative/fixture_js_executed", "false"),
        ] {
            let mut doc: serde_json::Value = serde_json::from_str(MACOS_CAPTURE).unwrap();
            *doc.pointer_mut(pointer).unwrap() = serde_json::from_str(replacement).unwrap();
            assert!(
                verify_macos_renderer_proof(&doc.to_string()).is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn windows_integrity_cannot_be_overridden_by_flags() {
        let mut proof = WindowsRendererSandboxProof {
            pid: 1,
            integrity_rid: 0,
            app_container: true,
            restricted_token: true,
            dep_enabled: None,
            aslr_flags: None,
            prohibit_dynamic_code: None,
            disable_win32k_system_calls: None,
        };
        for rid in [0, 0x1000] {
            proof.integrity_rid = rid;
            proof.verify().unwrap();
        }
        for rid in [0x1001, 0x2000, 0x3000, 0x4000] {
            proof.integrity_rid = rid;
            assert!(proof.verify().is_err());
        }
    }

    #[test]
    fn a_kernel_pair_cannot_be_relabelled_as_cef() {
        let pair = serde_json::json!({
            "scope": "LiveCefRenderer",
            "platform": "linux",
            "sandbox_verified": true,
            "negative_control_detected": true,
            "positive": {"pid": 1},
            "negative": {"pid": 2}
        });
        assert!(verify_linux_renderer_proof(&pair.to_string()).is_err());
        assert!(verify_windows_renderer_proof(MACOS_CAPTURE).is_err());
        assert!(verify_linux_renderer_proof(MACOS_CAPTURE).is_err());
    }

    #[test]
    fn every_platform_requires_both_live_controls() {
        let mut m = CrossPlatformRendererSandboxMatrix::reviewed();
        assert!(!m.all_tier1_verified());
        m.linux = m.macos;
        m.windows = m.macos;
        assert!(!m.all_tier1_verified());
        m.linux.platform = "linux";
        m.windows.platform = "windows";
        assert!(m.all_tier1_verified());
        m.linux.scope = ProofScope::KernelHarnessOnly;
        assert!(!m.all_tier1_verified());
        m.linux.scope = ProofScope::LiveCefRenderer;
        m.windows.negative_control_detected = false;
        assert!(!m.all_tier1_verified());
        m.windows.negative_control_detected = true;
        m.macos.sandbox_verified = false;
        assert!(!m.all_tier1_verified());
    }
}
