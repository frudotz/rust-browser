//! `HMAC-SHA256`-authenticated, descriptor/handle-pinned, exclusive-lease-owned per-profile
//! session restore & crash-loop safe-mode circuit breaker (`ProfileKind::Human` only).
//!
//! ## Exclusive Session Ownership & Crash-Loop Safe Mode
//! - [`SessionStore::begin_session`] acquires a non-blocking exclusive lifetime OS lock
//!   (`.session_instance.lock`) returned inside [`ActiveSessionLease`] alongside a monotonic
//!   `session_generation`. A second concurrent browser instance on the same profile fails closed
//!   with [`VaultError::SessionAlreadyActive`] instead of falsely counting a live session as a
//!   crash or overwriting its dirty-exit marker.
//! - If a prior owner crashed (releasing `.session_instance.lock` without calling
//!   [`SessionStore::mark_clean_shutdown`]), `startup_in_progress` remains `true` and the next
//!   [`SessionStore::begin_session`] increments `consecutive_unclean_exits`.
//! - Once `consecutive_unclean_exits >= SAFE_MODE_CRASH_THRESHOLD` (3), [`SessionStore::begin_session`]
//!   returns [`RecoveryMode::SafeModeLazyRestore`], which [`rb_desktop::launch`] enforces by
//!   emitting `--disable-extensions` and suppressing extension loading while the shell keeps
//!   restored tabs explicitly suspended until human selection.
//!
//! ## Threat Model & Explicit Limitations
//! - Per-file `HMAC-SHA256` detects tampering, truncation, and cross-profile substitution.
//! - Sanitized tab URLs (paths) and page titles are stored in plaintext JSON (authenticated, not
//!   encrypted) and may contain sensitive page text until cleared.
//! - Whole-file rollback/replay of an older authenticated snapshot, file deletion, and same-UID
//!   master-key compromise remain explicit limitations without external OS/TPM monotonic state.

use crate::vault::{
    MasterKey, MasterKeyProvider, PinnedProfileDir, StorageLockGuard, VaultError,
    canonicalize_http_or_https_origin, profile_binding_string,
};
use rb_core::crypto::{ct_eq, hmac_sha256_hex};
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileHandle, ProfileKind, ProfileManager};
use serde::{Deserialize, Serialize};
use std::io::Read;

pub const SESSION_VERSION: u32 = 1;
pub const MAX_SESSION_TABS: usize = 256;
pub const MAX_TAB_URL_BYTES: usize = 4096;
pub const MAX_TAB_TITLE_BYTES: usize = 512;
const MAX_RAW_TAB_TITLE_BYTES: usize = MAX_TAB_TITLE_BYTES * 4;
pub const MAX_SESSION_AGGREGATE_TEXT_BYTES: usize = 512 * 1024; // 512 KiB pre-serialization cap
pub const MAX_SESSION_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const SAFE_MODE_CRASH_THRESHOLD: u32 = 3;
const SESSION_FILE_NAME: &str = "session_state.json";
const SESSION_LOCK_NAME: &str = ".session_state.lock";
const SESSION_INSTANCE_LOCK_NAME: &str = ".session_instance.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryMode {
    /// Clean startup or first launch.
    Normal,
    /// Previous run exited uncleanly (1–2 times); restore tabs cleanly.
    CrashRestore,
    /// 3+ consecutive unclean exits detected: disable extensions & restore tabs lazily (suspended).
    SafeModeLazyRestore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTab {
    pub origin: String,
    pub url: String,
    pub title: String,
    pub is_pinned: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStateData {
    pub session_generation: u64,
    pub startup_in_progress: bool,
    pub consecutive_unclean_exits: u32,
    pub active_tab_index: Option<usize>,
    pub tabs: Vec<PersistedTab>,
}

/// Exclusive lifetime lease proving ownership of the active profile session, cryptographically
/// and structurally bound to its originating [`ProfileHandle`] identity `(kind, id, data_dir, dev, ino)`
/// and monotonic `generation`. Dropping this lease without calling [`SessionStore::mark_clean_shutdown`]
/// simulates an unclean exit so the next session detects the crash accurately.
pub struct ActiveSessionLease {
    _live_lock: StorageLockGuard,
    profile: ProfileHandle,
    generation: u64,
}

impl ActiveSessionLease {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStartupDecision {
    pub session_generation: u64,
    pub recovery_mode: RecoveryMode,
    pub consecutive_unclean_exits: u32,
    pub active_tab_index: Option<usize>,
    pub tabs: Vec<PersistedTab>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReadonlySummary {
    pub tab_count: usize,
    pub consecutive_unclean_exits: u32,
    pub startup_in_progress: bool,
    pub safe_mode_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedSessionEnvelope {
    version: u32,
    profile_binding: String,
    salt_hex: String,
    data: SessionStateData,
    hmac_sha256_hex: String,
}

fn compute_session_hmac(
    mac_key: &[u8; 32],
    version: u32,
    profile_binding: &str,
    salt_hex: &str,
    data: &SessionStateData,
) -> String {
    let data_json = serde_json::to_vec(data).expect("session state serializable");
    let mut payload =
        Vec::with_capacity(32 + profile_binding.len() + salt_hex.len() + data_json.len());
    payload.extend_from_slice(b"rb-session-state-hmac-v1:");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    payload.extend_from_slice(profile_binding.as_bytes());
    payload.extend_from_slice(&(salt_hex.len() as u64).to_le_bytes());
    payload.extend_from_slice(salt_hex.as_bytes());
    payload.extend_from_slice(&data_json);
    hmac_sha256_hex(mac_key, &payload)
}

fn sanitize_tab_title(raw: &str) -> Result<String, VaultError> {
    if raw.len() > MAX_RAW_TAB_TITLE_BYTES {
        return Err(VaultError::QuotaExceeded);
    }
    let cleaned: String = raw.chars().filter(|&c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_TAB_TITLE_BYTES {
        return Ok(trimmed.to_string());
    }
    let mut end = MAX_TAB_TITLE_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Ok(trimmed[..end].to_string())
}

/// Sanitize a tab for persistence: enforces early raw byte limits BEFORE URL parsing, validates
/// HTTP(S) via shared WHATWG canonicalization (blocking `blob:`, `javascript:`, `file:`), and
/// strips userinfo/query tokens/fragments via `NetworkPolicy`.
pub fn sanitize_persisted_tab(
    url: &str,
    title: &str,
    is_pinned: bool,
) -> Result<PersistedTab, VaultError> {
    if url.len() > MAX_TAB_URL_BYTES {
        return Err(VaultError::QuotaExceeded);
    }
    let origin = canonicalize_http_or_https_origin(url, true, false, true)?;
    let sanitized_url = NetworkPolicy::default().sanitize_url_for_log(url.trim());
    if sanitized_url.len() > MAX_TAB_URL_BYTES {
        return Err(VaultError::QuotaExceeded);
    }
    let clean_title = sanitize_tab_title(title)?;
    Ok(PersistedTab {
        origin,
        url: sanitized_url,
        title: clean_title,
        is_pinned,
    })
}

fn check_aggregate_session_bounds(tabs: &[PersistedTab]) -> Result<(), VaultError> {
    if tabs.len() > MAX_SESSION_TABS {
        return Err(VaultError::QuotaExceeded);
    }
    let mut total_bytes: usize = 0;
    for t in tabs {
        if t.url.len() > MAX_TAB_URL_BYTES || t.title.len() > MAX_TAB_TITLE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        total_bytes = total_bytes
            .saturating_add(t.origin.len())
            .saturating_add(t.url.len())
            .saturating_add(t.title.len());
        if total_bytes > MAX_SESSION_AGGREGATE_TEXT_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
    }
    Ok(())
}

fn load_and_verify_session(
    dir: &PinnedProfileDir,
    profile: &ProfileHandle,
    master_key: &MasterKey,
) -> Result<([u8; 32], SessionStateData), VaultError> {
    let binding = profile_binding_string(profile);
    let Some(f) = dir.open_regular_read(SESSION_FILE_NAME, false)? else {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::RngFailed)?;
        return Ok((salt, SessionStateData::default()));
    };
    let mut raw = Vec::new();
    f.take(MAX_SESSION_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_SESSION_FILE_BYTES {
        return Err(VaultError::QuotaExceeded);
    }
    let env: SignedSessionEnvelope =
        serde_json::from_slice(&raw).map_err(|_| VaultError::MalformedStorageFormat)?;
    if env.version != SESSION_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    check_aggregate_session_bounds(&env.data.tabs)?;
    if let Some(idx) = env.data.active_tab_index
        && idx >= env.data.tabs.len()
    {
        return Err(VaultError::IntegrityCheckFailed);
    }
    if env.profile_binding != binding {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let salt_vec = hex::decode(&env.salt_hex).map_err(|_| VaultError::IntegrityCheckFailed)?;
    if salt_vec.len() != 32 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&salt_vec);
    let mac_key = master_key.derive_subkey(&salt, b"rb-storage-session-hmac-v1");
    let expected = compute_session_hmac(&mac_key, env.version, &binding, &env.salt_hex, &env.data);
    if !ct_eq(expected.as_bytes(), env.hmac_sha256_hex.as_bytes()) {
        return Err(VaultError::IntegrityCheckFailed);
    }
    Ok((salt, env.data))
}

/// Human-profile-only authenticated crash-recovery & session restore store.
pub struct SessionStore {
    profile: ProfileHandle,
    master_key: MasterKey,
}

impl SessionStore {
    pub fn open(
        profile: ProfileHandle,
        provider: &dyn MasterKeyProvider,
    ) -> Result<Self, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;
        let master_key = provider.load_or_create(&profile)?;
        let store = Self {
            profile,
            master_key,
        };
        let dir = PinnedProfileDir::open(&store.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let _ = load_and_verify_session(&dir, &store.profile, &store.master_key)?;
        Ok(store)
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }

    /// Genuinely read-only inspection without creating directories, keys, or lockfiles.
    pub fn inspect_readonly_summary(
        profile: &ProfileHandle,
        provider: &dyn MasterKeyProvider,
    ) -> Result<SessionReadonlySummary, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        let dir = PinnedProfileDir::open(profile)?;
        let Some(f) = dir.open_regular_read(SESSION_FILE_NAME, false)? else {
            return Ok(SessionReadonlySummary {
                tab_count: 0,
                consecutive_unclean_exits: 0,
                startup_in_progress: false,
                safe_mode_active: false,
            });
        };
        drop(f);
        let Some(master_key) = provider.load_existing(profile)? else {
            return Err(VaultError::IntegrityCheckFailed);
        };
        let (_, data) = load_and_verify_session(&dir, profile, &master_key)?;
        Ok(SessionReadonlySummary {
            tab_count: data.tabs.len(),
            consecutive_unclean_exits: data.consecutive_unclean_exits,
            startup_in_progress: data.startup_in_progress,
            safe_mode_active: data.consecutive_unclean_exits >= SAFE_MODE_CRASH_THRESHOLD,
        })
    }

    fn persist_locked(
        &self,
        dir: &PinnedProfileDir,
        salt: &[u8; 32],
        data: &SessionStateData,
    ) -> Result<(), VaultError> {
        check_aggregate_session_bounds(&data.tabs)?;
        if let Some(idx) = data.active_tab_index
            && idx >= data.tabs.len()
        {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let binding = profile_binding_string(&self.profile);
        let salt_hex = hex::encode(salt);
        let mac_key = self
            .master_key
            .derive_subkey(salt, b"rb-storage-session-hmac-v1");
        let hmac_sha256_hex =
            compute_session_hmac(&mac_key, SESSION_VERSION, &binding, &salt_hex, data);
        let env = SignedSessionEnvelope {
            version: SESSION_VERSION,
            profile_binding: binding,
            salt_hex,
            data: data.clone(),
            hmac_sha256_hex,
        };
        let bytes =
            serde_json::to_vec_pretty(&env).map_err(|_| VaultError::MalformedStorageFormat)?;
        if (bytes.len() as u64) > MAX_SESSION_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        dir.write_atomic_replace(SESSION_FILE_NAME, &bytes)
    }

    /// Acquire exclusive session lifetime ownership (`.session_instance.lock`), detect unclean
    /// prior exit, advance `session_generation`, and return `(ActiveSessionLease, SessionStartupDecision)`.
    /// Fails closed with [`VaultError::SessionAlreadyActive`] if another live instance owns this profile.
    pub fn begin_session(
        &self,
    ) -> Result<(ActiveSessionLease, SessionStartupDecision), VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let live_lock = dir.try_acquire_live_lock(SESSION_INSTANCE_LOCK_NAME)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        if data.startup_in_progress {
            data.consecutive_unclean_exits = data.consecutive_unclean_exits.saturating_add(1);
        }
        data.session_generation = data
            .session_generation
            .checked_add(1)
            .ok_or(VaultError::QuotaExceeded)?;
        data.startup_in_progress = true;
        let generation = data.session_generation;
        self.persist_locked(&dir, &salt, &data)?;

        let recovery_mode = if data.consecutive_unclean_exits >= SAFE_MODE_CRASH_THRESHOLD {
            RecoveryMode::SafeModeLazyRestore
        } else if data.consecutive_unclean_exits > 0 {
            RecoveryMode::CrashRestore
        } else {
            RecoveryMode::Normal
        };
        let lease = ActiveSessionLease {
            _live_lock: live_lock,
            profile: self.profile.clone(),
            generation,
        };
        let decision = SessionStartupDecision {
            session_generation: generation,
            recovery_mode,
            consecutive_unclean_exits: data.consecutive_unclean_exits,
            active_tab_index: data.active_tab_index,
            tabs: data.tabs,
        };
        Ok((lease, decision))
    }

    /// Save the current open tabs under an active [`ActiveSessionLease`] (verifying generation,
    /// sanitizing every URL, and enforcing early raw & aggregate bounds).
    pub fn save_tabs(
        &self,
        lease: &ActiveSessionLease,
        raw_tabs: &[(&str, &str, bool)],
        active_tab_index: Option<usize>,
    ) -> Result<usize, VaultError> {
        // Enforce strict profile-ownership binding on the lease (prevents cross-profile transfer!).
        ProfileManager::authorize_access(&lease.profile, &self.profile)?;
        if raw_tabs.len() > MAX_SESSION_TABS {
            return Err(VaultError::QuotaExceeded);
        }
        let mut tabs = Vec::with_capacity(raw_tabs.len());
        for &(url, title, is_pinned) in raw_tabs {
            tabs.push(sanitize_persisted_tab(url, title, is_pinned)?);
        }
        check_aggregate_session_bounds(&tabs)?;
        let validated_active = match active_tab_index {
            Some(i) if i < tabs.len() => Some(i),
            Some(_) => return Err(VaultError::IntegrityCheckFailed),
            None => None,
        };
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        if data.session_generation != lease.generation || !data.startup_in_progress {
            return Err(VaultError::IntegrityCheckFailed);
        }
        data.tabs = tabs;
        data.active_tab_index = validated_active;
        let saved = data.tabs.len();
        self.persist_locked(&dir, &salt, &data)?;
        Ok(saved)
    }

    /// Mark clean shutdown consuming the active [`ActiveSessionLease`]: clears dirty-exit marker
    /// and resets crash-loop counter to 0 before releasing exclusive session ownership.
    pub fn mark_clean_shutdown(&self, lease: ActiveSessionLease) -> Result<(), VaultError> {
        // Enforce strict profile-ownership binding on the lease (prevents cross-profile transfer!).
        ProfileManager::authorize_access(&lease.profile, &self.profile)?;
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        if data.session_generation != lease.generation || !data.startup_in_progress {
            return Err(VaultError::IntegrityCheckFailed);
        }
        data.startup_in_progress = false;
        data.consecutive_unclean_exits = 0;
        self.persist_locked(&dir, &salt, &data)?;
        drop(lease);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ProfileKeyFileProvider;
    use rb_core::profile::ProfileManager;
    use std::fs;

    #[test]
    fn enforces_human_only_exclusive_lease_bounds_hmac_and_3_crash_safe_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        // Ephemeral & Agent profiles strictly forbidden from session persistence!
        let eph = mgr.open_or_create(ProfileKind::Ephemeral, "e1").unwrap();
        assert!(matches!(
            SessionStore::open(eph, &ProfileKeyFileProvider),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Ephemeral))
        ));
        let agent = mgr.open_or_create(ProfileKind::Agent, "a1").unwrap();
        assert!(matches!(
            SessionStore::open(agent, &ProfileKeyFileProvider),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));

        let human = mgr.open_or_create(ProfileKind::Human, "h1").unwrap();
        let store = SessionStore::open(human.clone(), &ProfileKeyFileProvider).unwrap();

        // 1st startup -> Normal + exclusive ActiveSessionLease!
        let (lease1, s1) = store.begin_session().unwrap();
        assert_eq!(s1.recovery_mode, RecoveryMode::Normal);

        // Concurrent 2nd startup while lease1 is live MUST fail closed (MINOR #5)!
        assert!(matches!(
            store.begin_session(),
            Err(VaultError::SessionAlreadyActive)
        ));

        // Cross-profile lease transfer MUST fail closed even at identical generation (NEW MAJOR)!
        let human2 = mgr.open_or_create(ProfileKind::Human, "h2").unwrap();
        let store2 = SessionStore::open(human2, &ProfileKeyFileProvider).unwrap();
        let (lease_h2, _) = store2.begin_session().unwrap();
        assert_eq!(lease1.generation(), lease_h2.generation());
        assert!(matches!(
            store2.save_tabs(&lease1, &[("https://evil.example/", "X", false)], Some(0)),
            Err(VaultError::Profile(_))
        ));
        assert!(matches!(
            store.mark_clean_shutdown(lease_h2),
            Err(VaultError::Profile(_))
        ));

        // Reject `blob:`, `javascript:`, and oversized raw URL BEFORE parsing (MINOR #6)
        assert!(matches!(
            store.save_tabs(
                &lease1,
                &[("blob:https://docs.example/id", "Blob", false)],
                Some(0)
            ),
            Err(VaultError::InvalidOrigin(_))
        ));
        let huge_url = format!(
            "https://docs.example/{}",
            "a".repeat(MAX_TAB_URL_BYTES + 10)
        );
        assert!(matches!(
            store.save_tabs(&lease1, &[(&huge_url, "Huge", false)], Some(0)),
            Err(VaultError::QuotaExceeded)
        ));

        store
            .save_tabs(
                &lease1,
                &[
                    (
                        "https://user:pass@docs.example/page?token=secret99#h",
                        "Docs",
                        true,
                    ),
                    ("https://rust-lang.org/", "Rust", false),
                ],
                Some(1),
            )
            .unwrap();

        // Simulate crash #1 by dropping lease1 without calling `mark_clean_shutdown`!
        drop(lease1);
        let (lease2, s2) = store.begin_session().unwrap();
        assert_eq!(s2.recovery_mode, RecoveryMode::CrashRestore);
        assert_eq!(s2.consecutive_unclean_exits, 1);
        assert_eq!(s2.tabs.len(), 2);
        assert!(!s2.tabs[0].url.contains("secret99"));
        assert!(!s2.tabs[0].url.contains("pass"));

        // Crash #2 -> CrashRestore (count = 2)
        drop(lease2);
        let (lease3, s3) = store.begin_session().unwrap();
        assert_eq!(s3.recovery_mode, RecoveryMode::CrashRestore);
        assert_eq!(s3.consecutive_unclean_exits, 2);

        // Crash #3 -> SafeModeLazyRestore (circuit breaker tripped!)
        drop(lease3);
        let (lease4, s4) = store.begin_session().unwrap();
        assert_eq!(s4.recovery_mode, RecoveryMode::SafeModeLazyRestore);
        assert_eq!(s4.consecutive_unclean_exits, 3);

        // Read-only summary reports safe mode accurately without side effects
        let summary =
            SessionStore::inspect_readonly_summary(&human, &ProfileKeyFileProvider).unwrap();
        assert!(summary.safe_mode_active);
        assert_eq!(summary.tab_count, 2);

        // Clean shutdown resets crash-loop counter -> next startup is Normal!
        store.mark_clean_shutdown(lease4).unwrap();
        let (lease5, s5) = store.begin_session().unwrap();
        assert_eq!(s5.recovery_mode, RecoveryMode::Normal);
        assert_eq!(s5.consecutive_unclean_exits, 0);
        drop(lease5);

        // Tampering with persisted session file fails HMAC!
        let path = human.data_dir().join(SESSION_FILE_NAME);
        let tampered = fs::read_to_string(&path)
            .unwrap()
            .replace("Docs", "Tampered");
        fs::write(&path, tampered).unwrap();
        assert!(matches!(
            store.begin_session(),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }
}
