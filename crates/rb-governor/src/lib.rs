//! Memory-Aware Resource Governor (B1 hardened per Codex review #5).
//!
//! Enforces:
//! 1. Three-state signal model (`Inactive` / `Active` / `Unknown`): EVERY unmeasured or
//!    unreachable signal (`Unknown`) fails closed to PROTECTED — zero hardcoded `false`!
//! 2. Protected-tab budget overflow -> triggers `queue_new_work = true` backpressure instead
//!    of evicting protected tabs.
//! 3. System memory pressure adaptation (`Normal` -> `Warn` -> `Critical`).
//! 4. Safety invariants: K2 snapshots OFF; E3 `--process-per-site` OFF by default.

use rb_core::{FunctionalClass, SecurityInvariants};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod rusage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressure {
    Normal,
    Warn,
    Critical,
}

/// Tri-state browser-owned signal: ONLY `Inactive` allows eviction; `Active` and `Unknown` protect!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalState {
    Inactive,
    Active,
    Unknown,
}

impl SignalState {
    pub fn is_safe_to_evict(self) -> bool {
        matches!(self, SignalState::Inactive)
    }
}

/// Live state verified immediately BEFORE an eviction decision (B1 requirement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabLiveProbe {
    pub is_active: SignalState,
    pub is_pinned: SignalState,
    pub form_dirty: SignalState,
    pub media_playing: SignalState,
    pub web_audio_active: SignalState,
    pub websocket_open: SignalState,
    pub notifications_allowed: SignalState,
    pub cross_origin_frame_work: SignalState,
}

impl TabLiveProbe {
    /// Fail-closed default: all signals `Unknown` -> protected until explicitly verified `Inactive`.
    pub fn all_unknown() -> Self {
        Self {
            is_active: SignalState::Unknown,
            is_pinned: SignalState::Unknown,
            form_dirty: SignalState::Unknown,
            media_playing: SignalState::Unknown,
            web_audio_active: SignalState::Unknown,
            websocket_open: SignalState::Unknown,
            notifications_allowed: SignalState::Unknown,
            cross_origin_frame_work: SignalState::Unknown,
        }
    }

    /// Explicitly verified idle tab (ONLY valid when browser-owned probes confirmed every signal Inactive).
    pub fn verified_all_inactive() -> Self {
        Self {
            is_active: SignalState::Inactive,
            is_pinned: SignalState::Inactive,
            form_dirty: SignalState::Inactive,
            media_playing: SignalState::Inactive,
            web_audio_active: SignalState::Inactive,
            websocket_open: SignalState::Inactive,
            notifications_allowed: SignalState::Inactive,
            cross_origin_frame_work: SignalState::Inactive,
        }
    }

    pub fn protection_reason(&self) -> Option<&'static str> {
        let checks = [
            (self.is_active, "active_tab", "active_unknown"),
            (self.is_pinned, "pinned", "pinned_unknown"),
            (self.form_dirty, "form_dirty", "form_unknown"),
            (self.media_playing, "media_playing", "media_unknown"),
            (
                self.web_audio_active,
                "web_audio_active",
                "web_audio_unknown",
            ),
            (self.websocket_open, "websocket_open", "websocket_unknown"),
            (
                self.notifications_allowed,
                "notifications_allowed",
                "notifications_unknown",
            ),
            (
                self.cross_origin_frame_work,
                "cross_origin_frame_work",
                "cross_origin_frame_unknown",
            ),
        ];
        for (state, active_reason, unknown_reason) in checks {
            match state {
                SignalState::Active => return Some(active_reason),
                SignalState::Unknown => return Some(unknown_reason),
                SignalState::Inactive => {}
            }
        }
        None
    }

    pub fn is_protected(&self) -> bool {
        self.protection_reason().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedTab {
    pub tab_id: String,
    pub origin: String,
    pub footprint_mib: f64,
    pub last_used_epoch_sec: u64,
    pub live_probe: TabLiveProbe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorConfig {
    pub budget_mib: f64,
    pub hot_pool_normal: usize,
    pub hot_pool_warn: usize,
    pub hot_pool_critical: usize,
    pub invariants: SecurityInvariants,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            budget_mib: 512.0,
            hot_pool_normal: 3,
            hot_pool_warn: 2,
            hot_pool_critical: 1,
            invariants: SecurityInvariants::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvictionPlan {
    pub pressure: MemoryPressure,
    pub effective_hot_pool_keep: usize,
    pub total_mib: f64,
    pub protected_mib: f64,
    pub protected_count: usize,
    pub evict_tab_ids: Vec<String>,
    pub queue_new_work: bool,
    pub queue_reason: Option<String>,
    pub functional_class: FunctionalClass,
    pub skipped_protected: BTreeMap<String, String>,
}

pub struct ResourceGovernor {
    config: GovernorConfig,
}

impl ResourceGovernor {
    pub fn new(config: GovernorConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &GovernorConfig {
        &self.config
    }

    pub fn effective_keep(&self, pressure: MemoryPressure) -> usize {
        match pressure {
            MemoryPressure::Normal => self.config.hot_pool_normal,
            MemoryPressure::Warn => self.config.hot_pool_warn,
            MemoryPressure::Critical => self.config.hot_pool_critical,
        }
    }

    pub fn evaluate(&self, tabs: &[TrackedTab], pressure: MemoryPressure) -> EvictionPlan {
        let keep = self.effective_keep(pressure);
        let total_mib: f64 = tabs.iter().map(|t| t.footprint_mib.max(0.0)).sum();

        let mut protected_mib = 0.0;
        let mut protected_count = 0usize;
        let mut skipped_protected = BTreeMap::new();
        let mut evictable: Vec<&TrackedTab> = Vec::new();

        for tab in tabs {
            if let Some(reason) = tab.live_probe.protection_reason() {
                protected_mib += tab.footprint_mib.max(0.0);
                protected_count += 1;
                skipped_protected.insert(tab.tab_id.clone(), reason.to_string());
            } else {
                evictable.push(tab);
            }
        }

        evictable.sort_by(|a, b| {
            a.last_used_epoch_sec
                .cmp(&b.last_used_epoch_sec)
                .then_with(|| a.tab_id.cmp(&b.tab_id))
        });

        let mut evict_tab_ids = Vec::new();
        let mut projected_mib = total_mib;
        let live_slots_remaining = keep.saturating_sub(protected_count);
        let overflow_by_count = evictable.len().saturating_sub(live_slots_remaining);

        for (idx, tab) in evictable.iter().enumerate() {
            let over_count = idx < overflow_by_count;
            let over_budget = projected_mib > self.config.budget_mib;
            if over_count || over_budget {
                evict_tab_ids.push(tab.tab_id.clone());
                projected_mib -= tab.footprint_mib.max(0.0);
            }
        }

        let queue_new_work = projected_mib > self.config.budget_mib;
        let queue_reason = if queue_new_work {
            Some(format!(
                "protected tabs ({protected_count}, {protected_mib:.1} MiB) exceed budget ({:.1} MiB); queueing new work",
                self.config.budget_mib
            ))
        } else {
            None
        };

        let functional_class = if evict_tab_ids.is_empty() {
            FunctionalClass::ClassE
        } else {
            FunctionalClass::ClassK
        };

        EvictionPlan {
            pressure,
            effective_hot_pool_keep: keep,
            total_mib,
            protected_mib,
            protected_count,
            evict_tab_ids,
            queue_new_work,
            queue_reason,
            functional_class,
            skipped_protected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(id: &str, mib: f64, ts: u64, probe: TabLiveProbe) -> TrackedTab {
        TrackedTab {
            tab_id: id.into(),
            origin: format!("https://{id}.example"),
            footprint_mib: mib,
            last_used_epoch_sec: ts,
            live_probe: probe,
        }
    }

    #[test]
    fn unmeasured_signals_fail_closed_to_protected_and_trigger_backpressure() {
        let gov = ResourceGovernor::new(GovernorConfig {
            budget_mib: 150.0,
            ..Default::default()
        });
        // Even a single Unknown signal (e.g. unmeasured WebSocket) MUST protect the tab!
        let mut unmeasured_ws = TabLiveProbe::verified_all_inactive();
        unmeasured_ws.websocket_open = SignalState::Unknown;

        let tabs = vec![
            tab("t-unmeasured", 180.0, 1, unmeasured_ws),
            tab("t-idle", 50.0, 2, TabLiveProbe::verified_all_inactive()),
        ];
        let plan = gov.evaluate(&tabs, MemoryPressure::Critical);
        assert_eq!(plan.evict_tab_ids, vec!["t-idle".to_string()]);
        assert_eq!(
            plan.skipped_protected
                .get("t-unmeasured")
                .map(String::as_str),
            Some("websocket_unknown")
        );
        assert!(plan.queue_new_work);
    }

    #[test]
    fn pressure_scales_hot_pool_and_evicts_oldest_verified_idle_first() {
        let gov = ResourceGovernor::new(GovernorConfig {
            budget_mib: 1000.0,
            hot_pool_normal: 3,
            hot_pool_warn: 2,
            hot_pool_critical: 1,
            ..Default::default()
        });
        let mut active = TabLiveProbe::verified_all_inactive();
        active.is_active = SignalState::Active;
        let tabs = vec![
            tab("active", 100.0, 100, active),
            tab("idle-old", 50.0, 10, TabLiveProbe::verified_all_inactive()),
            tab("idle-mid", 50.0, 20, TabLiveProbe::verified_all_inactive()),
            tab("idle-new", 50.0, 30, TabLiveProbe::verified_all_inactive()),
        ];
        let p_norm = gov.evaluate(&tabs, MemoryPressure::Normal);
        assert_eq!(p_norm.evict_tab_ids, vec!["idle-old"]);

        let p_crit = gov.evaluate(&tabs, MemoryPressure::Critical);
        assert_eq!(
            p_crit.evict_tab_ids,
            vec!["idle-old", "idle-mid", "idle-new"]
        );
    }
}
