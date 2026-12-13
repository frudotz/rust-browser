//! `HMAC-SHA256`-authenticated, descriptor/handle-pinned, `File::lock()`-serialized per-profile
//! session restore & crash-loop safe-mode circuit breaker (`ProfileKind::Human` only).
//!
//! ## Crash-Loop Safe Mode
//! - On startup, [`SessionStore::begin_session`] marks `startup_in_progress = true`. If the
//!   previous run exited uncleanly (`startup_in_progress` was already `true`),
//!   `consecutive_unclean_exits` increments.
//! - Once `consecutive_unclean_exits >= SAFE_MODE_CRASH_THRESHOLD` (3), [`SessionStore::begin_session`]
//!   returns [`RecoveryMode::SafeModeLazyRestore`], signaling the shell to disable extensions for
//!   the recovery session and restore tabs lazily (suspended) so crashing pages do not loop.
//! - On clean exit, [`SessionStore::mark_clean_shutdown`] clears `startup_in_progress` and resets
//!   `consecutive_unclean_exits = 0`.
//!
//! ## Threat Model & Explicit Limitations
//! - Per-file `HMAC-SHA256` detects tampering, truncation, and cross-profile substitution.
//! - Whole-file rollback/replay of an older authenticated snapshot, file deletion, and same-UID
//!   master-key compromise remain explicit limitations without external OS/TPM monotonic state.

use crate::vault::{
    MasterKey, MasterKeyProvider, PinnedProfileDir, VaultError, canonicalize_http_or_https_origin,
    profile_binding_string,
};
use rb_core::crypto::{ct_eq, hmac_sha256_hex};
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::io::Read;

pub const SESSION_VERSION: u32 = 1;
pub const MAX_SESSION_TABS: usize = 256;
pub const MAX_SESSION_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const SAFE_MODE_CRASH_THRESHOLD: u32 = 3;
const MAX_TAB_TITLE_BYTES: usize = 512;
const SESSION_FILE_NAME: &str = "session_state.json";
const SESSION_LOCK_NAME: &str = ".session_state.lock";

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
    pub startup_in_progress: bool,
    pub consecutive_unclean_exits: u32,
    pub active_tab_index: Option<usize>,
    pub tabs: Vec<PersistedTab>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStartupDecision {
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

fn sanitize_tab_title(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|&c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_TAB_TITLE_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_TAB_TITLE_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Sanitize a tab for persistence: validates HTTP(S) via shared WHATWG canonicalization (blocking
/// `blob:`, `javascript:`, `file:`) and strips userinfo/query tokens/fragments via `NetworkPolicy`.
pub fn sanitize_persisted_tab(
    url: &str,
    title: &str,
    is_pinned: bool,
) -> Result<PersistedTab, VaultError> {
    let origin = canonicalize_http_or_https_origin(url, true, false, true)?;
    let sanitized_url = NetworkPolicy::default().sanitize_url_for_log(url.trim());
    Ok(PersistedTab {
        origin,
        url: sanitized_url,
        title: sanitize_tab_title(title),
        is_pinned,
    })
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
    if env.data.tabs.len() > MAX_SESSION_TABS {
        return Err(VaultError::QuotaExceeded);
    }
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
        if data.tabs.len() > MAX_SESSION_TABS {
            return Err(VaultError::QuotaExceeded);
        }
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

    /// Record startup, detect unclean prior exit, increment crash-loop counter, and return the
    /// authenticated recovery decision (`Normal`, `CrashRestore`, or `SafeModeLazyRestore`).
    pub fn begin_session(&self) -> Result<SessionStartupDecision, VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        if data.startup_in_progress {
            data.consecutive_unclean_exits = data.consecutive_unclean_exits.saturating_add(1);
        }
        data.startup_in_progress = true;
        self.persist_locked(&dir, &salt, &data)?;

        let recovery_mode = if data.consecutive_unclean_exits >= SAFE_MODE_CRASH_THRESHOLD {
            RecoveryMode::SafeModeLazyRestore
        } else if data.consecutive_unclean_exits > 0 {
            RecoveryMode::CrashRestore
        } else {
            RecoveryMode::Normal
        };
        Ok(SessionStartupDecision {
            recovery_mode,
            consecutive_unclean_exits: data.consecutive_unclean_exits,
            active_tab_index: data.active_tab_index,
            tabs: data.tabs,
        })
    }

    /// Save the current open tabs (sanitizing every URL and enforcing `MAX_SESSION_TABS`).
    pub fn save_tabs(
        &self,
        raw_tabs: &[(&str, &str, bool)],
        active_tab_index: Option<usize>,
    ) -> Result<usize, VaultError> {
        if raw_tabs.len() > MAX_SESSION_TABS {
            return Err(VaultError::QuotaExceeded);
        }
        let mut tabs = Vec::with_capacity(raw_tabs.len());
        for &(url, title, is_pinned) in raw_tabs {
            tabs.push(sanitize_persisted_tab(url, title, is_pinned)?);
        }
        let validated_active = match active_tab_index {
            Some(i) if i < tabs.len() => Some(i),
            Some(_) => return Err(VaultError::IntegrityCheckFailed),
            None => None,
        };
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        data.tabs = tabs;
        data.active_tab_index = validated_active;
        let saved = data.tabs.len();
        self.persist_locked(&dir, &salt, &data)?;
        Ok(saved)
    }

    /// Mark clean shutdown: clears dirty-exit marker and resets crash-loop counter to 0.
    pub fn mark_clean_shutdown(&self) -> Result<(), VaultError> {
        let dir = PinnedProfileDir::open(&self.profile)?;
        let _lock = dir.acquire_lock(SESSION_LOCK_NAME)?;
        let (salt, mut data) = load_and_verify_session(&dir, &self.profile, &self.master_key)?;
        data.startup_in_progress = false;
        data.consecutive_unclean_exits = 0;
        self.persist_locked(&dir, &salt, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ProfileKeyFileProvider;
    use rb_core::profile::ProfileManager;
    use std::fs;

    #[test]
    fn enforces_human_only_url_sanitization_hmac_and_3_crash_safe_mode_circuit_breaker() {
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

        // Reject `blob:` and `javascript:` tabs
        assert!(matches!(
            store.save_tabs(&[("blob:https://docs.example/id", "Blob", false)], Some(0)),
            Err(VaultError::InvalidOrigin(_))
        ));
        assert!(matches!(
            store.save_tabs(&[("javascript:alert(1)", "XSS", false)], Some(0)),
            Err(VaultError::InvalidOrigin(_))
        ));

        // 1st startup -> Normal
        let s1 = store.begin_session().unwrap();
        assert_eq!(s1.recovery_mode, RecoveryMode::Normal);
        store
            .save_tabs(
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

        // Unclean exit #1 -> CrashRestore (count = 1)
        let s2 = store.begin_session().unwrap();
        assert_eq!(s2.recovery_mode, RecoveryMode::CrashRestore);
        assert_eq!(s2.consecutive_unclean_exits, 1);
        assert_eq!(s2.tabs.len(), 2);
        assert!(!s2.tabs[0].url.contains("secret99"));
        assert!(!s2.tabs[0].url.contains("pass"));

        // Unclean exit #2 -> CrashRestore (count = 2)
        let s3 = store.begin_session().unwrap();
        assert_eq!(s3.recovery_mode, RecoveryMode::CrashRestore);
        assert_eq!(s3.consecutive_unclean_exits, 2);

        // Unclean exit #3 -> SafeModeLazyRestore (circuit breaker tripped!)
        let s4 = store.begin_session().unwrap();
        assert_eq!(s4.recovery_mode, RecoveryMode::SafeModeLazyRestore);
        assert_eq!(s4.consecutive_unclean_exits, 3);

        // Read-only summary reports safe mode accurately without side effects
        let summary =
            SessionStore::inspect_readonly_summary(&human, &ProfileKeyFileProvider).unwrap();
        assert!(summary.safe_mode_active);
        assert_eq!(summary.tab_count, 2);

        // Clean shutdown resets crash-loop counter -> next startup is Normal!
        store.mark_clean_shutdown().unwrap();
        let s5 = store.begin_session().unwrap();
        assert_eq!(s5.recovery_mode, RecoveryMode::Normal);
        assert_eq!(s5.consecutive_unclean_exits, 0);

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
