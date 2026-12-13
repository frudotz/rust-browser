//! Portable evidence checks. Only reviewed in-tree captures feed the CRI report.
use super::{ProcStatusSandboxFields, ProofScope};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Serialize, Deserialize)]
pub struct MacosKernelProof {
    // Legacy captures parse, but verification rejects a missing identity token.
    #[serde(default)]
    pub start_time: u64,
    pub pid: u32,
    pub seatbelt_profile_applied: bool,
    pub network_outbound_denied: bool,
    pub file_write_data_denied: bool,
    pub process_fork_denied: bool,
}

impl MacosKernelProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.start_time == 0 {
            return Err("process identity unavailable");
        }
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
    pub start_time: u64,
    pub integrity_rid: u32,
    pub integrity_restricted: bool,
    pub token_restricted_or_app_container: bool,
    pub app_container: bool,
    pub restricted_token: bool,
    pub dep_enabled: Option<bool>,
    pub aslr_flags: Option<u32>,
    pub prohibit_dynamic_code: Option<bool>,
    pub disable_win32k_system_calls: Option<bool>,
}

impl WindowsRendererSandboxProof {
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.start_time == 0 {
            return Err("process identity unavailable");
        }
        if !self.consistent() {
            return Err("inconsistent Windows token evidence");
        }
        if !self.integrity_restricted {
            return Err("token integrity must be Untrusted or Low");
        }
        if !self.token_restricted_or_app_container {
            return Err("AppContainer or restricted token required");
        }
        Ok(())
    }

    fn consistent(&self) -> bool {
        self.integrity_restricted == matches!(self.integrity_rid, 0x0000 | 0x1000)
            && self.token_restricted_or_app_container
                == (self.app_container || self.restricted_token)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceDifferences {
    pub pid: bool,
    pub net: bool,
    pub mnt: bool,
    pub user: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LinuxRendererSandboxProof {
    pub start_time: u64,
    pub threads: Vec<LinuxThreadObservation>,
    pub pid: u32,
    pub parent_pid: u32,
    pub status: ProcStatusSandboxFields,
    pub different_namespaces: NamespaceDifferences,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxThreadObservation {
    pub tid: u32,
    pub start_time: u64,
    pub status: ProcStatusSandboxFields,
    pub different_net_namespace: bool,
}

impl LinuxRendererSandboxProof {
    fn consistent_threads(&self) -> bool {
        let mut seen = HashSet::new();
        self.threads
            .iter()
            .all(|t| t.tid != 0 && t.start_time != 0 && seen.insert(t.tid))
            && self.threads.iter().any(|t| {
                t.tid == self.pid
                    && t.start_time == self.start_time
                    && t.status == self.status
                    && t.different_net_namespace == self.different_namespaces.net
            })
    }

    pub(super) fn verify_threads(&self) -> Result<(), &'static str> {
        if !self.consistent_threads() {
            return Err("missing or inconsistent task observations");
        }
        for thread in &self.threads {
            thread.status.verify()?;
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), &'static str> {
        if self.start_time == 0 {
            return Err("process identity unavailable");
        }
        self.verify_threads()?;
        if !self.different_namespaces.pid || !self.different_namespaces.net {
            return Err("separate PID and network namespaces required");
        }
        if !self.threads.iter().all(|t| t.different_net_namespace) {
            return Err("every thread must use a separate network namespace");
        }
        Ok(())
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

/// Structural validation for tools does not confer release credit.
///
/// ```compile_fail
/// use rb_desktop::renderer_sandbox::{verify_linux_renderer_proof, PlatformSandboxEvidence};
/// let slot: PlatformSandboxEvidence = verify_linux_renderer_proof("{}").unwrap();
/// ```
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct ValidatedSandboxCapture(PlatformSandboxEvidence);

/// Only checked-in evidence selected in `reviewed` may populate these slots.
///
/// ```compile_fail
/// use rb_desktop::renderer_sandbox::CrossPlatformRendererSandboxMatrix;
/// let mut matrix = CrossPlatformRendererSandboxMatrix::reviewed();
/// matrix.linux = *matrix.macos();
/// ```
#[derive(Debug, Serialize)]
pub struct CrossPlatformRendererSandboxMatrix {
    macos: PlatformSandboxEvidence,
    linux: PlatformSandboxEvidence,
    windows: PlatformSandboxEvidence,
}

const MACOS_CAPTURE: &str =
    include_str!("../../../../docs/reports/stage-l3-macos-renderer-sandbox.json");
const STAGE_H: &str =
    include_str!("../../../../docs/research/stage-h-renderer-sandbox-results.json");

impl CrossPlatformRendererSandboxMatrix {
    pub fn reviewed() -> Self {
        // Never accept untrusted CLI input or the current host's self-test as release evidence.
        Self {
            macos: verify_macos_renderer_proof(MACOS_CAPTURE)
                .map(|capture| capture.0)
                .unwrap_or(PlatformSandboxEvidence {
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

    pub fn macos(&self) -> &PlatformSandboxEvidence {
        &self.macos
    }
    pub fn linux(&self) -> &PlatformSandboxEvidence {
        &self.linux
    }
    pub fn windows(&self) -> &PlatformSandboxEvidence {
        &self.windows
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
    browser_start_time: u64,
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
    ) -> Result<ValidatedSandboxCapture, &'static str> {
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
                || run.browser_start_time == 0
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
        Ok(ValidatedSandboxCapture(PlatformSandboxEvidence {
            platform,
            scope: self.scope,
            sandbox_verified: self.sandbox_verified,
            negative_control_detected: self.negative_control_detected,
        }))
    }
}

/// Stage H stripped PIDs and recorded only a positive run. Require its original
/// runtime and Seatbelt summary plus the PID-bearing paired Stage L3 capture.
pub fn verify_macos_renderer_proof(json: &str) -> Result<ValidatedSandboxCapture, &'static str> {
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
                r.start_time != 0 && !r.seatbelt_profile_applied
            } else {
                r.verify().is_ok()
            },
        )
    })
}

pub fn verify_linux_renderer_proof(json: &str) -> Result<ValidatedSandboxCapture, &'static str> {
    let pair: LiveCefRendererProof<LinuxRendererSandboxProof> =
        serde_json::from_str(json).map_err(|_| "invalid Linux proof")?;
    pair.validate("linux", |r, browser, negative| {
        let valid = if negative {
            r.consistent_threads()
                && (r.status.seccomp == 0
                    || (matches!(r.status.seccomp, 1 | 2) && !r.status.no_new_privs))
        } else {
            r.verify().is_ok()
        };
        (r.pid, r.parent_pid == browser && valid)
    })
}

pub fn verify_windows_renderer_proof(json: &str) -> Result<ValidatedSandboxCapture, &'static str> {
    let pair: LiveCefRendererProof<WindowsRendererSandboxProof> =
        serde_json::from_str(json).map_err(|_| "invalid Windows proof")?;
    pair.validate("windows", |r, _, negative| {
        (
            r.pid,
            r.start_time != 0
                && if negative {
                    r.consistent() && r.integrity_rid >= 0x2000
                } else {
                    r.verify().is_ok()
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
        assert!(verify_macos_renderer_proof(MACOS_CAPTURE).is_ok());
        assert!(
            CrossPlatformRendererSandboxMatrix::reviewed()
                .macos()
                .verified("macos")
        );
        // Start with a valid synthetic pair so each mutation tests its own invariant.
        let mut baseline: serde_json::Value = serde_json::from_str(MACOS_CAPTURE).unwrap();
        for run in ["positive", "negative"] {
            baseline[run]["browser_start_time"] = 1.into();
            for renderer in baseline[run]["renderers"].as_array_mut().unwrap() {
                renderer["start_time"] = 2.into();
            }
        }
        verify_macos_renderer_proof(&baseline.to_string()).unwrap();
        assert!(!CrossPlatformRendererSandboxMatrix::reviewed().all_tier1_verified());
        for (pointer, replacement) in [
            ("/positive/browser_start_time", "0"),
            ("/positive/renderers/0/start_time", "0"),
            ("/negative/renderers/0/start_time", "0"),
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
            let mut doc = baseline.clone();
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
            start_time: 1,
            integrity_rid: 0,
            integrity_restricted: true,
            token_restricted_or_app_container: true,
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
        proof.app_container = false;
        proof.restricted_token = false;
        assert!(proof.verify().is_err()); // inconsistent summary
        proof.token_restricted_or_app_container = false;
        assert!(proof.verify().is_err()); // bare Low
        proof.restricted_token = true;
        proof.token_restricted_or_app_container = true;
        proof.verify().unwrap();
        proof.integrity_restricted = false;
        for rid in [0x0500, 0x1001, 0x2000, 0x3000, 0x4000] {
            proof.integrity_rid = rid;
            assert!(proof.verify().is_err());
        }
    }

    #[test]
    fn linux_requires_both_namespaces_and_every_thread() {
        let status = ProcStatusSandboxFields {
            seccomp: 2,
            no_new_privs: true,
            cap_eff: 0,
            uid: [1; 4],
            gid: [1; 4],
        };
        let mut proof = LinuxRendererSandboxProof {
            pid: 2,
            parent_pid: 1,
            start_time: 10,
            status: status.clone(),
            different_namespaces: NamespaceDifferences {
                pid: true,
                net: true,
                mnt: false,
                user: false,
            },
            threads: vec![],
        };
        assert!(proof.verify().is_err());
        for tid in [2, 3] {
            proof.threads.push(LinuxThreadObservation {
                tid,
                start_time: 10,
                status: status.clone(),
                different_net_namespace: true,
            });
        }
        proof.verify().unwrap();
        proof.threads[1].different_net_namespace = false;
        assert!(proof.verify().is_err());
        proof.threads[1].different_net_namespace = true;
        proof.threads[1].status.seccomp = 0;
        assert!(proof.verify().is_err());
        proof.threads[1].status = status;
        proof.different_namespaces.pid = false;
        assert!(proof.verify().is_err());
        proof.different_namespaces.pid = true;
        proof.different_namespaces.net = false;
        assert!(proof.verify().is_err());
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
        m.macos = PlatformSandboxEvidence {
            platform: "macos",
            scope: ProofScope::LiveCefRenderer,
            sandbox_verified: true,
            negative_control_detected: true,
        };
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
