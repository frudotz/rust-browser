//! The adapter between Orbit's tab sleeping (`idle.rs`) and the permissive
//! core's `rb-tab-governor`. Orbit keeps its own loop, clocks and storage;
//! this module only answers "may this tab sleep now?" with the governor's
//! rule: a tab with any protection set is never touched.
//!
//! Orbit can only unload a page (there is no freeze), so the answer is
//! `Keep` or `Discard`.

use std::time::Duration;

use rb_tab_governor::{Action, MemoryPressure, Protections, State, Tab};

use crate::settings::MemorySaver;

/// What is known about a tab, as far as sleeping goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Signals {
    /// Shown, being dragged, floating a video, or worked in by an agent.
    pub in_use: bool,
    pub pinned: bool,
    /// Sound is playing from the page.
    pub playing_audio: bool,
    /// An `AudioContext` in the `running` state (Web Audio).
    pub web_audio: bool,
    /// An open `WebSocket` or `WebTransport` session.
    pub live_connection: bool,
    /// Camera, microphone or screen capture (which also covers WebRTC calls).
    pub capture: bool,
    /// A download from the tab's site is running.
    pub downloading: bool,
    /// Text typed into a form, as the page said.
    pub unsaved_input: bool,
    /// Its site may show notifications, which only an open page can.
    pub notifies: bool,
    pub crashed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    Keep,
    Discard,
}

/// The saver's level and the memory pressure this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Policy {
    pub level: MemorySaver,
    pub pressure: MemoryPressure,
}

/// The shortest idle limit pressure can bring on: a tab is looked at once a
/// minute, and one left for seconds is not idle.
const MIN_LIMIT: Duration = Duration::from_secs(300);

impl Policy {
    /// What the tab keeps it awake for, mapped onto the governor's own
    /// vocabulary. `Off` keeps only what Orbit always did.
    fn protections(&self, tab: &Signals) -> Protections {
        let governed = self.level != MemorySaver::Off;
        Protections {
            capture: tab.capture,
            web_rtc: tab.capture || tab.live_connection,
            user_exempt: tab.notifies,
            unknown_signal: tab.crashed,
            media_playing: (governed && tab.playing_audio) || tab.web_audio,
            pending_download: governed && tab.downloading,
            unsaved_input: governed && tab.unsaved_input,
            pinned: governed && tab.pinned,
            ..Protections::default()
        }
    }

    /// Whether the governor lets this tab be put to sleep at all.
    pub fn may_sleep(&self, tab: &Signals) -> bool {
        if tab.in_use {
            return false;
        }
        // Idle time is the caller's; the governor judges the protections.
        Tab {
            id: 0,
            state: State::Background,
            protections: self.protections(tab),
            idle_seconds: u64::MAX,
            estimated_bytes: 0,
            restore_ms: 0,
        }
        .transition(Action::Freeze)
        .is_some()
    }

    /// The idle limit once pressure and level are counted in.
    pub fn limit(&self, base: Duration) -> Duration {
        let divisor: u32 = match (self.level, self.pressure) {
            (MemorySaver::Off, _) => 1,
            (_, MemoryPressure::Normal) => 1,
            (_, MemoryPressure::Warn) => 3,
            (_, MemoryPressure::Critical) => 10,
        };
        let divisor = if self.level == MemorySaver::Aggressive {
            divisor * 2
        } else {
            divisor
        };
        (base / divisor).max(MIN_LIMIT).min(base)
    }

    /// How many tabs may stay loaded before the least recently used sleep.
    pub fn cap(&self, base: usize) -> usize {
        let cap = match (self.level, self.pressure) {
            (MemorySaver::Off, _) | (_, MemoryPressure::Normal) => base,
            (_, MemoryPressure::Warn) => base * 4 / 5,
            (_, MemoryPressure::Critical) => base / 2,
        };
        let cap = if self.level == MemorySaver::Aggressive {
            cap * 4 / 5
        } else {
            cap
        };
        cap.max(3).min(base)
    }

    pub fn decide(&self, tab: &Signals, idle: Duration, base_limit: Duration) -> Decision {
        if self.may_sleep(tab) && idle >= self.limit(base_limit) {
            Decision::Discard
        } else {
            Decision::Keep
        }
    }
}

/// The pressure a browser footprint of `mib` means at `level`. Whole
/// process-tree footprint, so it is a heuristic and not the machine's own
/// pressure reading.
pub(super) fn pressure_for(level: MemorySaver, mib: u64) -> MemoryPressure {
    let (warn, critical) = match level {
        MemorySaver::Off => return MemoryPressure::Normal,
        MemorySaver::Moderate => (3072, 6144),
        MemorySaver::Aggressive => (1536, 3072),
    };
    if mib >= critical {
        MemoryPressure::Critical
    } else if mib >= warn {
        MemoryPressure::Warn
    } else {
        MemoryPressure::Normal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60;
    fn mins(m: u64) -> Duration {
        Duration::from_secs(m * MIN)
    }
    fn policy(level: MemorySaver, pressure: MemoryPressure) -> Policy {
        Policy { level, pressure }
    }
    fn with(f: impl FnOnce(&mut Signals)) -> Signals {
        let mut s = Signals::default();
        f(&mut s);
        s
    }

    #[test]
    fn sleep_decisions() {
        use Decision::*;
        use MemoryPressure::*;
        use MemorySaver::*;
        let cases: Vec<(&str, Policy, Signals, u64, Decision)> = vec![
            (
                "idle plain tab sleeps",
                policy(Moderate, Normal),
                Signals::default(),
                60,
                Discard,
            ),
            (
                "not idle long enough",
                policy(Moderate, Normal),
                Signals::default(),
                59,
                Keep,
            ),
            (
                "active tab",
                policy(Moderate, Critical),
                with(|s| s.in_use = true),
                999,
                Keep,
            ),
            (
                "pinned",
                policy(Moderate, Normal),
                with(|s| s.pinned = true),
                999,
                Keep,
            ),
            (
                "audio",
                policy(Moderate, Normal),
                with(|s| s.playing_audio = true),
                999,
                Keep,
            ),
            (
                "web audio",
                policy(Moderate, Normal),
                with(|s| s.web_audio = true),
                999,
                Keep,
            ),
            (
                "web audio under critical pressure",
                policy(Aggressive, Critical),
                with(|s| s.web_audio = true),
                999,
                Keep,
            ),
            (
                "live websocket/webtransport",
                policy(Moderate, Normal),
                with(|s| s.live_connection = true),
                999,
                Keep,
            ),
            (
                "live connection under critical pressure",
                policy(Aggressive, Critical),
                with(|s| s.live_connection = true),
                999,
                Keep,
            ),
            (
                "capture/webrtc",
                policy(Aggressive, Critical),
                with(|s| s.capture = true),
                999,
                Keep,
            ),
            (
                "download",
                policy(Moderate, Normal),
                with(|s| s.downloading = true),
                999,
                Keep,
            ),
            (
                "unsaved input",
                policy(Moderate, Normal),
                with(|s| s.unsaved_input = true),
                999,
                Keep,
            ),
            (
                "notifies",
                policy(Aggressive, Warn),
                with(|s| s.notifies = true),
                999,
                Keep,
            ),
            (
                "crashed",
                policy(Moderate, Normal),
                with(|s| s.crashed = true),
                999,
                Keep,
            ),
            (
                "warn: 60/3 = 20 min",
                policy(Moderate, Warn),
                Signals::default(),
                20,
                Discard,
            ),
            (
                "warn: 19 min is too soon",
                policy(Moderate, Warn),
                Signals::default(),
                19,
                Keep,
            ),
            (
                "critical: 60/10 = 6 min",
                policy(Moderate, Critical),
                Signals::default(),
                6,
                Discard,
            ),
            (
                "critical never below floor",
                policy(Moderate, Critical),
                Signals::default(),
                4,
                Keep,
            ),
            (
                "aggressive halves limit",
                policy(Aggressive, Normal),
                Signals::default(),
                30,
                Discard,
            ),
            (
                "off ignores pressure",
                policy(Off, Critical),
                Signals::default(),
                59,
                Keep,
            ),
            (
                "off: legacy pinned sleeps",
                policy(Off, Normal),
                with(|s| s.pinned = true),
                60,
                Discard,
            ),
            (
                "off: audio is the page ask's",
                policy(Off, Normal),
                with(|s| s.playing_audio = true),
                60,
                Discard,
            ),
            (
                "off: call still protected",
                policy(Off, Normal),
                with(|s| s.capture = true),
                999,
                Keep,
            ),
            (
                "off: web audio still protected",
                policy(Off, Normal),
                with(|s| s.web_audio = true),
                999,
                Keep,
            ),
            (
                "off: live connection still protected",
                policy(Off, Normal),
                with(|s| s.live_connection = true),
                999,
                Keep,
            ),
            (
                "off: active still protected",
                policy(Off, Normal),
                with(|s| s.in_use = true),
                999,
                Keep,
            ),
        ];
        for (name, policy, signals, idle_min, want) in cases {
            assert_eq!(
                policy.decide(&signals, mins(idle_min), mins(60)),
                want,
                "{name}"
            );
        }
    }

    #[test]
    fn cap_shrinks_with_pressure_and_level() {
        use MemoryPressure::*;
        use MemorySaver::*;
        let cap = |l, p| policy(l, p).cap(10);
        assert_eq!(cap(Off, Critical), 10);
        assert_eq!(cap(Moderate, Normal), 10);
        assert_eq!(cap(Moderate, Warn), 8);
        assert_eq!(cap(Moderate, Critical), 5);
        assert_eq!(cap(Aggressive, Normal), 8);
        assert_eq!(cap(Aggressive, Critical), 4);
    }

    #[test]
    fn pressure_thresholds() {
        use MemoryPressure::*;
        use MemorySaver::*;
        assert_eq!(pressure_for(Off, 99_999), Normal);
        assert_eq!(pressure_for(Moderate, 3071), Normal);
        assert_eq!(pressure_for(Moderate, 3072), Warn);
        assert_eq!(pressure_for(Moderate, 6144), Critical);
        assert_eq!(pressure_for(Aggressive, 1536), Warn);
        assert_eq!(pressure_for(Aggressive, 3072), Critical);
    }
}
