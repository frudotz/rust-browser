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
