//! Pure tab lifecycle decisions for caller-supplied snapshots.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Background,
    Frozen,
    Discarded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryPressure {
    Normal,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    LowResource,
    Gaming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Protections {
    pub unknown_signal: bool,
    pub media_playing: bool,
    pub capture: bool,
    pub web_rtc: bool,
    pub pending_download: bool,
    pub pending_upload: bool,
    pub unsaved_input: bool,
    pub extension_confirmation: bool,
    pub security_prompt: bool,
    pub agent_session_in_use: bool,
    pub pinned: bool,
    pub user_exempt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tab {
    pub id: u64,
    pub state: State,
    pub protections: Protections,
    pub idle_seconds: u64,
    pub estimated_bytes: u64,
    pub restore_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Freeze,
    Discard,
    Restore,
}

impl Tab {
    /// Validate a hint against a fresh snapshot. Focus changes are host events.
    pub fn transition(&self, action: Action) -> Option<State> {
        let protected = self.protections != Protections::default();
        match (self.state, action) {
            (State::Background, Action::Freeze) if !protected => Some(State::Frozen),
            (State::Frozen, Action::Discard) if !protected => Some(State::Discarded),
            (State::Frozen | State::Discarded, Action::Restore) => Some(State::Background),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    pub id: u64,
    pub action: Action,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateId(pub u64);

const LEVELS: [MemoryPressure; 3] = [
    MemoryPressure::Normal,
    MemoryPressure::Warn,
    MemoryPressure::Critical,
];

const DISCARD_SECONDS: u64 = 3600;

/// A host without freeze support can request a direct discard in Normal mode.
/// Keep this separate from the staged planner and its transition contract.
pub fn background_discard(tab: &Tab, pressure: MemoryPressure) -> Option<Hint> {
    (tab.state == State::Background
        && tab.protections == Protections::default()
        && tab.idle_seconds >= DISCARD_SECONDS / pressure_factor(pressure))
    .then_some(Hint {
        id: tab.id,
        action: Action::Discard,
        reason: "background discard threshold reached",
    })
}

fn pressure_factor(pressure: MemoryPressure) -> u64 {
    match pressure {
        MemoryPressure::Normal => 1,
        MemoryPressure::Warn => 3,
        MemoryPressure::Critical => 10,
    }
}

fn candidate(tab: &Tab, mode: Mode) -> Option<(MemoryPressure, Hint)> {
    let (action, reason, base_seconds) = match tab.state {
        State::Active => return None,
        State::Frozen | State::Discarded if tab.protections != Protections::default() => {
            (Action::Restore, "protected tab needs a live document", 0)
        }
        State::Background => (Action::Freeze, "background idle threshold reached", 600),
        State::Frozen => (
            Action::Discard,
            "frozen tab reached discard threshold",
            DISCARD_SECONDS,
        ),
        State::Discarded => return None,
    };
    tab.transition(action)?;
    let divisor = match mode {
        Mode::Normal => 1,
        Mode::LowResource => 2,
        Mode::Gaming => 4,
    };
    let minimum = LEVELS.into_iter().find(|pressure| {
        let factor = pressure_factor(*pressure);
        tab.idle_seconds >= base_seconds / (divisor * factor)
    })?;
    Some((
        minimum,
        Hint {
            id: tab.id,
            action,
            reason,
        },
    ))
}

/// Return at most `cap` hints. O(n log n) time and O(n) space.
/// A higher pressure admits new candidates after all previously eligible ones.
pub fn plan(
    tabs: &[Tab],
    pressure: MemoryPressure,
    mode: Mode,
    cap: usize,
) -> Result<Vec<Hint>, DuplicateId> {
    use std::cmp::Reverse;
    use std::collections::BTreeSet;

    let mut seen = BTreeSet::new();
    let mut ranked = Vec::new();
    for tab in tabs {
        if !seen.insert(tab.id) {
            return Err(DuplicateId(tab.id));
        }
        if let Some((minimum, hint)) = candidate(tab, mode)
            && minimum <= pressure
        {
            let key = (
                hint.action != Action::Restore,
                minimum,
                Reverse(tab.estimated_bytes),
                tab.restore_ms,
                Reverse(tab.idle_seconds),
                tab.id,
            );
            ranked.push((key, hint));
        }
    }
    ranked.sort_unstable_by_key(|&(key, _)| key);
    Ok(ranked.into_iter().take(cap).map(|(_, hint)| hint).collect())
}

#[cfg(test)]
mod tests;
