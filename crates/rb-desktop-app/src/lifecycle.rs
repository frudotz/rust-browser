use rb_desktop::shell::TabSummary;
use rb_tab_governor::{MemoryPressure, Protections, State, Tab};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

pub(crate) trait Pressure {
    fn read(&self) -> Option<MemoryPressure>;
}

pub(crate) struct SystemPressure;
impl Pressure for SystemPressure {
    #[cfg(target_os = "macos")]
    fn read(&self) -> Option<MemoryPressure> {
        let mut level: libc::c_int = 0;
        let mut size = size_of_val(&level);
        // SAFETY: The name is NUL-terminated, both output pointers remain valid
        // for the call, and a null input with length zero requests a read.
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.memorystatus_vm_pressure_level".as_ptr(),
                (&raw mut level).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 || size != size_of_val(&level) {
            return None;
        }
        match level {
            1 => Some(MemoryPressure::Normal),
            2 => Some(MemoryPressure::Warn),
            4 => Some(MemoryPressure::Critical),
            _ => None,
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn read(&self) -> Option<MemoryPressure> {
        None
    }
}

#[derive(Default)]
pub(crate) struct Lifecycle {
    pub enabled: bool,
    last_sample: Option<Instant>,
    active: Option<u64>,
    background_since: HashMap<u64, Instant>,
    pub closing: Option<(u64, Instant)>,
    pub wedged: HashSet<u64>,
    pub user_close: HashSet<u64>,
    #[cfg(test)]
    pub observed_inactive: bool,
    pub discarded: HashSet<u64>,
}

impl Lifecycle {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Self::default()
        }
    }
    pub fn sample(&mut self, now: Instant, pressure: &impl Pressure) -> Option<MemoryPressure> {
        if !self.enabled
            || self
                .last_sample
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5))
        {
            return None;
        }
        self.last_sample = Some(now);
        pressure.read()
    }

    // Track focus on every poll, even between pressure samples.
    pub fn focus(&mut self, id: u64, now: Instant) {
        if !self.enabled || self.active == Some(id) {
            return;
        }
        if let Some(previous) = self.active.replace(id) {
            self.background_since.insert(previous, now);
        }
        self.background_since.remove(&id);
    }

    pub fn discard_outstanding(&self, id: u64) -> bool {
        self.closing.is_some_and(|(pending, _)| pending == id) || self.wedged.contains(&id)
    }

    pub fn finish_discard(&mut self, id: u64) -> bool {
        if self.wedged.remove(&id) {
            return true;
        }
        self.closing
            .take_if(|(pending, _)| *pending == id)
            .is_some()
    }

    pub fn forget(&mut self, id: u64) {
        if self.active == Some(id) {
            self.active = None;
        }
        self.background_since.remove(&id);
        self.discarded.remove(&id);
    }

    pub fn snapshot(
        &mut self,
        tab: &TabSummary,
        active: u64,
        now: Instant,
        pending_download: bool,
        extension_confirmation: bool,
        agent: bool,
    ) -> Tab {
        let state = if tab.is_suspended {
            State::Discarded
        } else if tab.id == active {
            State::Active
        } else {
            State::Background
        };
        let idle_seconds = if state == State::Background {
            now.duration_since(*self.background_since.entry(tab.id).or_insert(now))
                .as_secs()
        } else {
            0
        };
        #[cfg(test)]
        let unknown = !self.observed_inactive;
        #[cfg(not(test))]
        let unknown = true;
        Tab {
            id: tab.id,
            state,
            idle_seconds,
            estimated_bytes: 0,
            restore_ms: 0,
            protections: Protections {
                pinned: tab.is_pinned,
                pending_download,
                extension_confirmation,
                agent_session_in_use: agent,
                security_prompt: unknown,
                // Native dialogs and safe reload metadata remain unknown.
                unknown_signal: unknown,
                media_playing: unknown,
                capture: unknown,
                web_rtc: unknown,
                pending_upload: unknown,
                unsaved_input: unknown,
                user_exempt: tab.is_dirty_protected,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_desktop::shell::{CompanionShellState, Locale};
    use std::cell::Cell;

    struct Counter(Cell<usize>);
    impl Pressure for Counter {
        fn read(&self) -> Option<MemoryPressure> {
            self.0.set(self.0.get() + 1);
            Some(MemoryPressure::Critical)
        }
    }

    #[test]
    fn opt_in_and_minimum_interval_gate_reads() {
        let source = Counter(Cell::new(0));
        let now = Instant::now();
        let mut lifecycle = Lifecycle::default();
        assert_eq!(lifecycle.sample(now, &source), None);
        assert_eq!(source.0.get(), 0);
        lifecycle.enabled = true;
        for seconds in 0..=5 {
            let level = lifecycle.sample(now + Duration::from_secs(seconds), &source);
            assert_eq!(
                level,
                (seconds % 5 == 0).then_some(MemoryPressure::Critical)
            );
        }
        assert_eq!(source.0.get(), 2);
    }

    #[test]
    fn snapshots_keep_unknowns_protected_and_measure_background_time() {
        let mut shell = CompanionShellState::new(Locale::En);
        let id = shell.open_tab("about:blank", "Title");
        let tab = shell.tab_mut(id).unwrap();
        let now = Instant::now();
        let mut life = Lifecycle::new(true);
        let active = life.snapshot(tab, id, now, false, false, false);
        assert_eq!(active.state, State::Active);
        let p = active.protections;
        assert!(
            p.media_playing
                && p.capture
                && p.web_rtc
                && p.unsaved_input
                && p.pending_upload
                && p.security_prompt
                && p.unknown_signal
        );
        assert!(
            !p.pinned
                && !p.pending_download
                && !p.agent_session_in_use
                && !p.extension_confirmation
        );
        life.snapshot(tab, id + 1, now, false, false, false);
        tab.is_pinned = true;
        let bg = life.snapshot(
            tab,
            id + 1,
            now + Duration::from_secs(4000),
            true,
            true,
            true,
        );
        assert_eq!(bg.state, State::Background);
        assert_eq!(bg.idle_seconds, 4000);
        let p = bg.protections;
        assert!(
            p.pinned && p.pending_download && p.agent_session_in_use && p.extension_confirmation
        );
        assert!(rb_tab_governor::background_discard(&bg, MemoryPressure::Critical).is_none());
    }
}
