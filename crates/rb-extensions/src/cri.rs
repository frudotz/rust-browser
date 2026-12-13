//! Deterministic Chrome Replacement Index (CRI) scorer with external mandatory security gate.
//!
//! Per `docs/research/chrome-parity-requirements.md`, security & privacy invariants are NEVER
//! traded off against CRI points: they act as an external pass/fail release gate, while CRI
//! measures functional, compatibility, extension, UX, performance, and AI readiness out of 100.

use serde::{Deserialize, Serialize};

/// Mandatory external security pass/fail gates (kept strictly outside CRI score).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGateStatus {
    pub seatbelt_sandbox_100pct: bool,
    pub b1_network_ssrf_closed: bool,
    pub b1_eviction_signals_closed: bool,
    pub zero_alloy_permission_broadening: bool,
    pub zero_gpl_in_permissive_core: bool,
    pub profile_isolation_verified: bool,
}

impl SecurityGateStatus {
    pub fn all_passed(&self) -> bool {
        self.seatbelt_sandbox_100pct
            && self.b1_network_ssrf_closed
            && self.b1_eviction_signals_closed
            && self.zero_alloy_permission_broadening
            && self.zero_gpl_in_permissive_core
            && self.profile_isolation_verified
    }
}

/// Weighted 100-point Chrome Replacement Index dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CriScores {
    /// Core web platform compatibility (0..=25).
    pub web_compatibility_25: f64,
    /// MV3 extension ecosystem parity (0..=20).
    pub extension_parity_20: f64,
    /// Everyday desktop UX & accessibility (0..=20).
    pub ux_accessibility_20: f64,
    /// DevTools & developer workflow parity (0..=10).
    pub devtools_parity_10: f64,
    /// Resource & memory efficiency (0..=10).
    pub resource_efficiency_10: f64,
    /// Auth, passkeys, autofill & sync readiness (0..=10).
    pub auth_autofill_sync_10: f64,
    /// AI-native agentic capability & isolation (0..=5).
    pub ai_native_5: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseVerdict {
    /// Security gate passed AND CRI >= 90.0.
    ReadyForPublicBeta,
    /// Security gate passed, CRI < 90.0 (continue engineering).
    BelowCriThreshold,
    /// One or more mandatory security gates failed (BLOCKED regardless of CRI score).
    BlockedSecurityGate,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CriReport {
    pub total_cri: f64,
    pub security_passed: bool,
    pub verdict: ReleaseVerdict,
}

pub const CRI_TARGET_THRESHOLD: f64 = 90.0;

impl CriScores {
    pub fn evaluate(&self, security: SecurityGateStatus) -> CriReport {
        let total = self.web_compatibility_25.clamp(0.0, 25.0)
            + self.extension_parity_20.clamp(0.0, 20.0)
            + self.ux_accessibility_20.clamp(0.0, 20.0)
            + self.devtools_parity_10.clamp(0.0, 10.0)
            + self.resource_efficiency_10.clamp(0.0, 10.0)
            + self.auth_autofill_sync_10.clamp(0.0, 10.0)
            + self.ai_native_5.clamp(0.0, 5.0);

        let security_passed = security.all_passed();
        let verdict = if !security_passed {
            ReleaseVerdict::BlockedSecurityGate
        } else if total >= CRI_TARGET_THRESHOLD {
            ReleaseVerdict::ReadyForPublicBeta
        } else {
            ReleaseVerdict::BelowCriThreshold
        };

        CriReport {
            total_cri: (total * 100.0).round() / 100.0,
            security_passed,
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_failure_blocks_release_even_at_100_cri() {
        let perfect = CriScores {
            web_compatibility_25: 25.0,
            extension_parity_20: 20.0,
            ux_accessibility_20: 20.0,
            devtools_parity_10: 10.0,
            resource_efficiency_10: 10.0,
            auth_autofill_sync_10: 10.0,
            ai_native_5: 5.0,
        };
        let failing_sec = SecurityGateStatus {
            seatbelt_sandbox_100pct: true,
            b1_network_ssrf_closed: true,
            b1_eviction_signals_closed: true,
            zero_alloy_permission_broadening: false,
            zero_gpl_in_permissive_core: true,
            profile_isolation_verified: true,
        };
        let rep = perfect.evaluate(failing_sec);
        assert_eq!(rep.total_cri, 100.0);
        assert_eq!(rep.verdict, ReleaseVerdict::BlockedSecurityGate);

        let passing_sec = SecurityGateStatus {
            zero_alloy_permission_broadening: true,
            ..failing_sec
        };
        assert_eq!(
            perfect.evaluate(passing_sec).verdict,
            ReleaseVerdict::ReadyForPublicBeta
        );
    }
}
