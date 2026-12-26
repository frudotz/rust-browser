//! Authentication and policy for the emulated Pointer Lock channel (Windows).
//!
//! The injected shim reports lock changes by writing a console line. A page
//! can write any console line, so the line is only honoured when it carries a
//! per-tab secret nonce that exists solely inside the injected shim's closure,
//! and the host additionally requires recent user activation, a focused
//! visible tab, and enforces release and a hard time limit itself.

use std::time::{Duration, Instant};

pub(crate) const MARKER_PREFIX: &str = "__gpui_cef_pointer_lock__:";

/// How long after a mouse-down / key-down a lock request is still honoured.
pub(crate) const ACTIVATION_WINDOW: Duration = Duration::from_secs(2);
/// A lock is dropped by the host after this long without re-activation.
pub(crate) const MAX_LOCK_WITHOUT_ACTIVATION: Duration = Duration::from_secs(30);

/// 128-bit random nonce as 32 hex characters.
#[cfg(target_os = "windows")]
pub(crate) fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS randomness unavailable");
    encode_nonce(&bytes)
}

pub(crate) fn encode_nonce(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why a console line was not accepted as a lock marker.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MarkerError {
    /// Not a marker line at all.
    NotMarker,
    /// Marker prefix present but nonce missing, wrong, or payload malformed.
    Rejected,
}

/// Parses `__gpui_cef_pointer_lock__:<nonce>:<0|1>`. The nonce is compared in
/// constant time with respect to its contents.
pub(crate) fn parse_marker(line: &str, nonce: &str) -> Result<bool, MarkerError> {
    let rest = line.strip_prefix(MARKER_PREFIX).ok_or(MarkerError::NotMarker)?;
    let (got, state) = rest.split_once(':').ok_or(MarkerError::Rejected)?;
    if !ct_eq(got.as_bytes(), nonce.as_bytes()) || nonce.is_empty() {
        return Err(MarkerError::Rejected);
    }
    match state.trim() {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(MarkerError::Rejected),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Builds the shim source for one tab. The nonce lives only in the closure.
pub(crate) fn shim_source(template: &str, nonce: &str) -> String {
    template.replace("__NONCE__", nonce)
}

/// Host-side lock state machine; time is passed in so it can be tested.
#[derive(Default)]
pub(crate) struct LockPolicy {
    last_activation: Option<Instant>,
    locked_since: Option<Instant>,
}

impl LockPolicy {
    pub(crate) fn note_activation(&mut self, now: Instant) {
        self.last_activation = Some(now);
    }

    pub(crate) fn has_recent_activation(&self, now: Instant) -> bool {
        self.last_activation
            .is_some_and(|t| now.saturating_duration_since(t) <= ACTIVATION_WINDOW)
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn is_locked(&self) -> bool {
        self.locked_since.is_some()
    }

    /// A page asked to lock. Granted only with recent activation and a
    /// focused, visible, foreground tab.
    pub(crate) fn request_lock(&mut self, now: Instant, eligible: bool) -> bool {
        if eligible && self.has_recent_activation(now) {
            self.locked_since = Some(now);
            true
        } else {
            false
        }
    }

    pub(crate) fn release(&mut self) {
        self.locked_since = None;
    }

    /// Whether the host must drop the lock now (time cap, or lost eligibility).
    /// Activation while locked extends the cap.
    pub(crate) fn must_release(&mut self, now: Instant, eligible: bool) -> bool {
        let Some(since) = self.locked_since else { return false };
        let anchor = self.last_activation.map_or(since, |a| a.max(since));
        !eligible || now.saturating_duration_since(anchor) > MAX_LOCK_WITHOUT_ACTIVATION
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn nonce_is_128_bit_hex() {
        let s = encode_nonce(&[0xab; 16]);
        assert_eq!(s.len(), 32);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn accepts_matching_nonce() {
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}{N}:1"), N), Ok(true));
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}{N}:0"), N), Ok(false));
    }

    #[test]
    fn rejects_missing_or_wrong_nonce() {
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}1"), N), Err(MarkerError::Rejected));
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}:1"), N), Err(MarkerError::Rejected));
        let bad = "ffffffffffffffffffffffffffffffff";
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}{bad}:1"), N), Err(MarkerError::Rejected));
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}{N}:x"), N), Err(MarkerError::Rejected));
        assert_eq!(parse_marker(&format!("{MARKER_PREFIX}{N}:1"), ""), Err(MarkerError::Rejected));
        assert_eq!(parse_marker("hello", N), Err(MarkerError::NotMarker));
    }

    #[test]
    fn shim_template_carries_nonce_only_in_source() {
        let s = shim_source("var n='__NONCE__';", N);
        assert!(s.contains(N));
    }

    #[test]
    fn lock_needs_recent_activation_and_eligibility() {
        let t0 = Instant::now();
        let mut p = LockPolicy::default();
        assert!(!p.request_lock(t0, true), "no activation");
        p.note_activation(t0);
        assert!(!p.request_lock(t0, false), "not focused/visible");
        assert!(p.request_lock(t0 + Duration::from_secs(1), true));
        p.release();
        assert!(!p.request_lock(t0 + Duration::from_secs(3), true), "activation expired");
    }

    #[test]
    fn host_enforces_time_cap_and_eligibility() {
        let t0 = Instant::now();
        let mut p = LockPolicy::default();
        p.note_activation(t0);
        assert!(p.request_lock(t0, true));
        assert!(!p.must_release(t0 + Duration::from_secs(10), true));
        assert!(p.must_release(t0 + Duration::from_secs(10), false));
        assert!(p.must_release(t0 + MAX_LOCK_WITHOUT_ACTIVATION + Duration::from_secs(1), true));
        p.note_activation(t0 + Duration::from_secs(31));
        assert!(!p.must_release(t0 + Duration::from_secs(40), true));
    }
}
