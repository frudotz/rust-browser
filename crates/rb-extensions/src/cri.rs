//! Deterministic Chrome Replacement Index (CRI) scorer aligned with
//! `docs/research/chrome-parity-requirements.md` (M9).
//!
//! Enforces:
//! - Independent external mandatory `SecurityGateStatus` pass/fail gate (outside CRI score).
//! - Exact 7-dimension weights summing to 100 (`25 / 20 / 15 / 10 / 10 / 10 / 10`).
//! - Mandatory per-dimension minimum floors (`22.5 / 18.0 / 12.0 / 8.0 / 8.5 / 8.5 / 8.5`).
//! - Mandatory P0 workflow minimum reliability floor (`>= 3` on the 0–4 scale).
//! - Strictly `total_cri > 90.0` (exact `90.0` is NOT eligible for public beta/GA).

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

/// Official Phase 0.3 CRI dimensions (`docs/research/chrome-parity-requirements.md`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CriScores {
    /// 1. Web Standards & Site Compatibility (max 25.0, mandatory floor >= 22.5 / 90%).
    pub web_standards_25: f64,
    /// 2. Core Browser Features (max 20.0, mandatory floor >= 18.0 / 90%).
    pub core_browser_20: f64,
    /// 3. Extension Ecosystem MV3 Parity (max 15.0, mandatory floor >= 12.0 / 80%).
    pub extensions_15: f64,
    /// 4. Media & Communications (max 10.0, mandatory floor >= 8.0 / 80%).
    pub media_comms_10: f64,
    /// 5. Authentication & Credentials (max 10.0, mandatory floor >= 8.5 / 85%).
    pub auth_credentials_10: f64,
    /// 6. UX & Accessibility (max 10.0, mandatory floor >= 8.5 / 85%).
    pub ux_accessibility_10: f64,
    /// 7. Platform Integration & Updates (max 10.0, mandatory floor >= 8.5 / 85%).
    pub platform_updates_10: f64,
    /// Minimum reliability score across all P0 critical workflows (0..=4; mandatory floor >= 3).
    pub p0_min_workflow_score: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseVerdict {
    /// Security gate passed, ALL dimension + P0 floors met, AND `total_cri > 90.0`.
    ReadyForPublicRelease,
    /// Security gate passed, but `total_cri <= 90.0` or one or more mandatory floors failed.
    BelowCriOrFloorThreshold,
    /// One or more mandatory security gates failed (BLOCKED regardless of CRI score).
    BlockedSecurityGate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriReport {
    pub total_cri: f64,
    pub security_passed: bool,
    pub failed_floors: Vec<String>,
    pub verdict: ReleaseVerdict,
}

pub const CRI_STRICT_THRESHOLD: f64 = 90.0;
pub const P0_MIN_REQUIRED_SCORE: u8 = 3;

impl CriScores {
    pub fn evaluate(&self, security: SecurityGateStatus) -> CriReport {
        let web = self.web_standards_25.clamp(0.0, 25.0);
        let core = self.core_browser_20.clamp(0.0, 20.0);
        let ext = self.extensions_15.clamp(0.0, 15.0);
        let media = self.media_comms_10.clamp(0.0, 10.0);
        let auth = self.auth_credentials_10.clamp(0.0, 10.0);
        let ux = self.ux_accessibility_10.clamp(0.0, 10.0);
        let plat = self.platform_updates_10.clamp(0.0, 10.0);

        let raw_total = web + core + ext + media + auth + ux + plat;
        let total = (raw_total * 100.0).round() / 100.0;

        let mut failed_floors = Vec::new();
        if web < 22.5 {
            failed_floors.push("web_standards_25 (< 22.5)".into());
        }
        if core < 18.0 {
            failed_floors.push("core_browser_20 (< 18.0)".into());
        }
        if ext < 12.0 {
            failed_floors.push("extensions_15 (< 12.0)".into());
        }
        if media < 8.0 {
            failed_floors.push("media_comms_10 (< 8.0)".into());
        }
        if auth < 8.5 {
            failed_floors.push("auth_credentials_10 (< 8.5)".into());
        }
        if ux < 8.5 {
            failed_floors.push("ux_accessibility_10 (< 8.5)".into());
        }
        if plat < 8.5 {
            failed_floors.push("platform_updates_10 (< 8.5)".into());
        }
        if self.p0_min_workflow_score < P0_MIN_REQUIRED_SCORE {
            failed_floors.push("p0_min_workflow_score (< 3/4)".into());
        }

        let security_passed = security.all_passed();
        let verdict = if !security_passed {
            ReleaseVerdict::BlockedSecurityGate
        } else if raw_total > CRI_STRICT_THRESHOLD && failed_floors.is_empty() {
            ReleaseVerdict::ReadyForPublicRelease
        } else {
            ReleaseVerdict::BelowCriOrFloorThreshold
        };

        CriReport {
            total_cri: total,
            security_passed,
            failed_floors,
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_sec() -> SecurityGateStatus {
        SecurityGateStatus {
            seatbelt_sandbox_100pct: true,
            b1_network_ssrf_closed: true,
            b1_eviction_signals_closed: true,
            zero_alloy_permission_broadening: true,
            zero_gpl_in_permissive_core: true,
            profile_isolation_verified: true,
        }
    }

    #[test]
    fn enforces_strict_gt_90_dimension_floors_p0_floor_and_external_security_gate() {
        // Exact 90.0 MUST NOT pass (`CRI > 90` required!)
        let exact_90 = CriScores {
            web_standards_25: 23.0,
            core_browser_20: 18.0,
            extensions_15: 13.0,
            media_comms_10: 9.0,
            auth_credentials_10: 9.0,
            ux_accessibility_10: 9.0,
            platform_updates_10: 9.0,
            p0_min_workflow_score: 3,
        };
        let r90 = exact_90.evaluate(passing_sec());
        assert_eq!(r90.total_cri, 90.0);
        assert_eq!(r90.verdict, ReleaseVerdict::BelowCriOrFloorThreshold);

        // 92.0 with a single failed dimension floor (extensions = 11.5 < 12.0) MUST NOT pass!
        let bad_floor = CriScores {
            web_standards_25: 25.0,
            core_browser_20: 20.0,
            extensions_15: 11.5,
            media_comms_10: 9.0,
            auth_credentials_10: 9.0,
            ux_accessibility_10: 9.0,
            platform_updates_10: 8.5,
            p0_min_workflow_score: 4,
        };
        let r_floor = bad_floor.evaluate(passing_sec());
        assert_eq!(r_floor.total_cri, 92.0);
        assert!(!r_floor.failed_floors.is_empty());
        assert_eq!(r_floor.verdict, ReleaseVerdict::BelowCriOrFloorThreshold);

        // 92.0 with P0 workflow score < 3 MUST NOT pass!
        let bad_p0 = CriScores {
            extensions_15: 13.5,
            web_standards_25: 24.0,
            core_browser_20: 19.0,
            media_comms_10: 8.5,
            auth_credentials_10: 9.0,
            ux_accessibility_10: 9.0,
            platform_updates_10: 9.0,
            p0_min_workflow_score: 2,
        };
        assert_eq!(
            bad_p0.evaluate(passing_sec()).verdict,
            ReleaseVerdict::BelowCriOrFloorThreshold
        );

        // 92.0 with all floors + P0 >= 3 + passing security -> PASS!
        let ga = CriScores {
            p0_min_workflow_score: 3,
            ..bad_p0
        };
        assert_eq!(
            ga.evaluate(passing_sec()).verdict,
            ReleaseVerdict::ReadyForPublicRelease
        );

        // Security failure overrides even 92.0 + all floors!
        let bad_sec = SecurityGateStatus {
            zero_alloy_permission_broadening: false,
            ..passing_sec()
        };
        assert_eq!(
            ga.evaluate(bad_sec).verdict,
            ReleaseVerdict::BlockedSecurityGate
        );
    }
}
