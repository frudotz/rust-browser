//! Stage G unified desktop browser runtime coordinator (`rb-desktop::runtime`).
//!
//! Wires together the verified `ProfileKind::Human` desktop subsystems into one fail-closed
//! lifecycle coordinator:
//! - [`ExtensionRegistry`] (MV3 verification, quarantine, per-session runtime materialization)
//! - [`CredentialVault`] + [`BrowsingStateStore`] + [`SessionStore`] (authenticated storage backed
//!   by a caller-chosen [`MasterKeyProvider`], e.g. `OsProtectedKeyProvider` or `ProfileKeyFileProvider`)
//! - [`PreparedCefLaunch`] (live CEF 158 Chrome Style plan + exclusive [`ActiveSessionLease`])
//! - [`CompanionShellState`] (GPUI companion shell tabs/bookmarks/history + TR/EN Safe Mode notice)
//! - [`ResourceGovernor`] (fail-closed `TabLiveProbe::all_unknown()` default tab protection)
//! - [`rb_storage::downloads`] (quarantined downloads) & [`rb_updater`] (M-of-N signed updates)

use crate::launch::{
    DesktopLaunchError, PreparedCefLaunch, prepare_verified_cef_launch_with_provider,
};
use crate::shell::{CompanionShellState, Locale};
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileError, ProfileHandle, ProfileKind};
use rb_extensions::registry::{ExtensionRegistry, RegistryError};
use rb_governor::{
    EvictionPlan, GovernorConfig, MemoryPressure, ResourceGovernor, SignalState, TabLiveProbe,
    TrackedTab,
};
use rb_storage::downloads::{DownloadError, SavedDownload, save_quarantined_download};
use rb_storage::session::{RecoveryMode, SessionStore};
use rb_storage::state::BrowsingStateStore;
use rb_storage::vault::{CredentialVault, MasterKeyProvider, VaultError};
use rb_updater::{
    InstalledReleaseState, TargetPlatform, UpdateError, UpdateTrustPolicy, VerifiedUpdatePlan,
    verify_signed_manifest_file,
};
use std::io::Read;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DesktopRuntimeError {
    #[error("desktop runtime requires ProfileKind::Human (got {0:?})")]
    ForbiddenProfileKind(ProfileKind),
    #[error("profile error: {0}")]
    Profile(#[from] ProfileError),
    #[error("extension registry error: {0}")]
    Registry(#[from] RegistryError),
    #[error("storage error: {0}")]
    Storage(#[from] VaultError),
    #[error("launch preparation error: {0}")]
    Launch(#[from] DesktopLaunchError),
    #[error("download error: {0}")]
    Download(#[from] DownloadError),
    #[error("update verification error: {0}")]
    Update(#[from] UpdateError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for booting a live `ProfileKind::Human` desktop browser runtime.
#[derive(Clone)]
pub struct DesktopBootConfig {
    pub locale: Locale,
    pub start_url: String,
    pub lang: Option<String>,
    pub requested_recovery_mode: RecoveryMode,
    pub governor_config: GovernorConfig,
}

impl std::fmt::Debug for DesktopBootConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopBootConfig")
            .field("locale", &self.locale)
            .field(
                "start_url",
                &NetworkPolicy::default().sanitize_url_for_log(&self.start_url),
            )
            .field("lang", &self.lang)
            .field("requested_recovery_mode", &self.requested_recovery_mode)
            .finish()
    }
}

impl Default for DesktopBootConfig {
    fn default() -> Self {
        Self {
            locale: Locale::En,
            start_url: "about:blank".to_string(),
            lang: None,
            requested_recovery_mode: RecoveryMode::Normal,
            governor_config: GovernorConfig::default(),
        }
    }
}

/// Unified Stage G desktop browser runtime coordinator owning all authenticated Human-profile
/// stores, extension registry, companion shell state, memory governor, and live session lease.
pub struct DesktopBrowserRuntime {
    profile: ProfileHandle,
    extensions: ExtensionRegistry,
    vault: CredentialVault,
    browsing_state: BrowsingStateStore,
    session_store: SessionStore,
    shell: CompanionShellState,
    governor: ResourceGovernor,
    prepared_launch: PreparedCefLaunch,
}

impl std::fmt::Debug for DesktopBrowserRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopBrowserRuntime")
            .field("profile_kind", &self.profile.kind())
            .field("recovery_mode", &self.prepared_launch.plan.recovery_mode)
            .field("runtime_mode", &self.prepared_launch.plan.runtime_mode)
            .field("tab_count", &self.shell.tabs().len())
            .field(
                "session_lease_held",
                &self.prepared_launch.session_lease_held,
            )
            .finish()
    }
}

impl DesktopBrowserRuntime {
    /// Boot a live `ProfileKind::Human` desktop runtime:
    /// 1. Enforces `ProfileKind::Human` and verifies profile directory identity.
    /// 2. Opens `ExtensionRegistry`, `CredentialVault`, `BrowsingStateStore`, and `SessionStore`
    ///    under `key_provider`.
    /// 3. Prepares a verified CEF 158 Chrome Style launch via `prepare_verified_cef_launch_with_provider`
    ///    (automatically acquiring the exclusive `ActiveSessionLease` and enforcing the 3-crash
    ///    `SafeModeLazyRestore` circuit breaker).
    /// 4. Hydrates `CompanionShellState` from authenticated bookmarks/history and session restore
    ///    state, and registers restored active tabs in `ResourceGovernor` (fail-closed `Unknown`).
    pub fn boot_human_session(
        profile: ProfileHandle,
        key_provider: &dyn MasterKeyProvider,
        cfg: &DesktopBootConfig,
    ) -> Result<Self, DesktopRuntimeError> {
        if profile.kind() != ProfileKind::Human {
            return Err(DesktopRuntimeError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;

        let ext_key = ExtensionRegistry::load_or_create_profile_key(&profile)?;
        let extensions = ExtensionRegistry::open(profile.clone(), ext_key)?;
        let vault = CredentialVault::open(profile.clone(), key_provider)?;
        let browsing_state = BrowsingStateStore::open(profile.clone(), key_provider)?;
        let session_store = SessionStore::open(profile.clone(), key_provider)?;

        let prepared_launch = prepare_verified_cef_launch_with_provider(
            &profile,
            Some(&extensions),
            &cfg.start_url,
            cfg.lang.as_deref(),
            None,
            cfg.requested_recovery_mode,
            key_provider,
        )?;

        let mut shell = CompanionShellState::new(cfg.locale);
        if let Err(e) = shell.sync_from_browsing_store(&browsing_state) {
            // Ensure materialized runtime extension copies are never orphaned on post-launch boot error (M6).
            let _ = prepared_launch.cleanup();
            return Err(DesktopRuntimeError::Storage(e));
        }
        if let Some(decision) = prepared_launch.session_startup() {
            shell.restore_from_session_startup(decision);
        }

        let governor = ResourceGovernor::new(cfg.governor_config.clone());

        Ok(Self {
            profile,
            extensions,
            vault,
            browsing_state,
            session_store,
            shell,
            governor,
            prepared_launch,
        })
    }

    pub fn profile(&self) -> &ProfileHandle {
        &self.profile
    }

    pub fn extensions(&self) -> &ExtensionRegistry {
        &self.extensions
    }

    pub fn extensions_mut(&mut self) -> &mut ExtensionRegistry {
        &mut self.extensions
    }

    pub fn vault(&self) -> &CredentialVault {
        &self.vault
    }

    pub fn browsing_state(&self) -> &BrowsingStateStore {
        &self.browsing_state
    }

    pub fn shell(&self) -> &CompanionShellState {
        &self.shell
    }

    pub fn shell_mut(&mut self) -> &mut CompanionShellState {
        &mut self.shell
    }

    pub fn governor(&self) -> &ResourceGovernor {
        &self.governor
    }

    pub fn governor_mut(&mut self) -> &mut ResourceGovernor {
        &mut self.governor
    }

    pub fn prepared_launch(&self) -> &PreparedCefLaunch {
        &self.prepared_launch
    }

    /// Open a new interactive tab in the companion shell and record sanitized browsing history
    /// for `http(s)` URLs.
    pub fn open_tab(
        &mut self,
        url: impl Into<String>,
        title: impl Into<String>,
    ) -> Result<u64, DesktopRuntimeError> {
        let url_str = url.into();
        let title_str = title.into();
        let id = self.shell.open_tab(url_str.clone(), title_str.clone());
        match self.browsing_state.record_visit(&url_str, &title_str) {
            Ok(_) | Err(VaultError::InvalidOrigin(_)) => {}
            Err(e) => return Err(DesktopRuntimeError::Storage(e)),
        }
        Ok(id)
    }

    /// Wake a suspended tab after Safe Mode lazy restore.
    pub fn activate_tab(&mut self, tab_id: u64) -> bool {
        self.shell.activate_tab(tab_id)
    }

    /// Evaluate live memory pressure across all non-suspended tabs using fail-closed
    /// `TabLiveProbe::all_unknown()` defaults (no tab is evicted without explicit browser-owned
    /// `SignalState::Inactive` confirmation).
    pub fn evaluate_memory_pressure(
        &self,
        pressure: MemoryPressure,
        now_epoch_s: u64,
    ) -> EvictionPlan {
        let active_id = self.shell.active_tab().map(|t| t.id);
        let tracked: Vec<TrackedTab> = self
            .shell
            .tabs()
            .iter()
            .filter(|t| !t.is_suspended)
            .map(|t| {
                let mut probe = TabLiveProbe::all_unknown();
                if active_id == Some(t.id) {
                    probe.is_active = SignalState::Active;
                }
                if t.is_pinned {
                    probe.is_pinned = SignalState::Active;
                }
                if t.is_dirty_protected {
                    probe.form_dirty = SignalState::Active;
                }
                TrackedTab {
                    tab_id: format!("tab-{}", t.id),
                    origin: t.url.clone(),
                    footprint_mib: 128.0,
                    last_used_epoch_sec: now_epoch_s,
                    live_probe: probe,
                }
            })
            .collect();
        self.governor.evaluate(&tracked, pressure)
    }

    /// Persist the current companion shell's restorable `http(s)` tabs under the runtime's own
    /// exclusive [`ActiveSessionLease`].
    pub fn persist_open_tabs(&self) -> Result<usize, DesktopRuntimeError> {
        let lease = self
            .prepared_launch
            .session_lease()
            .ok_or(VaultError::IntegrityCheckFailed)?;
        Ok(self
            .shell
            .save_to_session_store(&self.session_store, lease)?)
    }

    /// Save a downloaded payload into `download_dir` with RTLO/traversal sanitization, SHA-256
    /// verification, and pre-publication OS quarantine/provenance marking.
    pub fn save_quarantined_download<R: Read>(
        &self,
        download_dir: &Path,
        suggested_filename: &str,
        source_url: &str,
        reader: R,
        max_bytes: u64,
    ) -> Result<SavedDownload, DesktopRuntimeError> {
        Ok(save_quarantined_download(
            download_dir,
            suggested_filename,
            source_url,
            reader,
            max_bytes,
        )?)
    }

    /// Verify a signed M-of-N ECDSA P-256 update manifest against the installed release baseline.
    pub fn verify_update_manifest(
        &self,
        manifest_path: &Path,
        policy: &UpdateTrustPolicy,
        current: &InstalledReleaseState,
        platform: TargetPlatform,
        now_utc_secs: u64,
    ) -> Result<VerifiedUpdatePlan, DesktopRuntimeError> {
        Ok(verify_signed_manifest_file(
            manifest_path,
            policy,
            current,
            platform,
            now_utc_secs,
        )?)
    }

    /// Cleanly shut down the desktop runtime: persists open tabs, ALWAYS cleans up materialized
    /// runtime extension copies even if persistence fails (M6), and releases the exclusive session
    /// lease through the ORIGINAL launch-bound `SessionStore` (impossible to switch key providers — M5).
    pub fn shutdown_cleanly(self) -> Result<(), DesktopRuntimeError> {
        let persist_res = self.persist_open_tabs();
        let cleanup_res = self.prepared_launch.cleanup();
        // Check BOTH persistence and cleanup BEFORE marking clean shutdown so either failure
        // preserves dirty-exit crash semantics while always attempting extension cleanup (M6).
        persist_res?;
        cleanup_res?;
        self.prepared_launch.mark_clean_shutdown(&self.profile)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::ProfileManager;
    use rb_extensions::ExtensionRuntimeMode;
    use rb_extensions::manifest::ManifestPolicy;
    use rb_extensions::registry::InstallState;
    use rb_storage::vault::{EphemeralMemoryKeyProvider, OriginKey, StoredSecret};
    use std::fs;

    #[test]
    fn unified_desktop_runtime_lifecycle_storage_downloads_and_3_crash_safe_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr
            .open_or_create(ProfileKind::Human, "desktop-e2e")
            .unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot-e2e").unwrap();
        let key_provider = EphemeralMemoryKeyProvider::generate().unwrap();

        // 1. Agent profile MUST fail closed before opening any store or lease!
        assert!(matches!(
            DesktopBrowserRuntime::boot_human_session(
                agent,
                &key_provider,
                &DesktopBootConfig::default(),
            ),
            Err(DesktopRuntimeError::ForbiddenProfileKind(
                ProfileKind::Agent
            ))
        ));

        // 2. First boot: save credential, bookmark, tab, quarantined download, then persist tabs
        //    and simulate a sudden crash (drop without shutdown_cleanly)!
        let boot_cfg = DesktopBootConfig {
            locale: Locale::Tr,
            start_url: "https://news.example/home?session_token=TOP_SECRET_QUERY".to_string(),
            lang: Some("tr".to_string()),
            requested_recovery_mode: RecoveryMode::Normal,
            governor_config: GovernorConfig::default(),
        };
        // Privacy redaction check on DesktopBootConfig Debug (m5):
        assert!(!format!("{boot_cfg:?}").contains("TOP_SECRET_QUERY"));
        let mut rt1 =
            DesktopBrowserRuntime::boot_human_session(human.clone(), &key_provider, &boot_cfg)
                .unwrap();
        assert_eq!(
            rt1.prepared_launch().plan.recovery_mode,
            RecoveryMode::Normal
        );
        assert!(rt1.prepared_launch().session_lease_held);

        // Install an active extension on Unix so we can verify SafeModeLazyRestore suppresses it!
        #[cfg(unix)]
        {
            let ext_src = tmp.path().join("rt-ext");
            fs::create_dir_all(&ext_src).unwrap();
            fs::write(
                ext_src.join("manifest.json"),
                r#"{"manifest_version":3,"name":"RtExt","version":"1.0.0","permissions":["declarativeNetRequest"]}"#,
            )
            .unwrap();
            let staged = rt1
                .extensions_mut()
                .install("rt-ext", &ext_src, &ManifestPolicy::default())
                .unwrap();
            let digest = match staged.state {
                InstallState::QuarantinedPendingHumanApproval(q) => q.staged_digest.clone(),
                other => panic!("expected initial install quarantine, got {other:?}"),
            };
            rt1.extensions_mut()
                .approve_quarantined_update("rt-ext", &digest)
                .unwrap();
        }
        #[cfg(not(unix))]
        let _ = ManifestPolicy::default();

        let bank_login = OriginKey::parse_https("https://bank.example/login").unwrap();
        let bank_secret = StoredSecret::new("s3cr3t-runtime").unwrap();
        rt1.vault().put(&bank_login, "alice", &bank_secret).unwrap();
        rt1.browsing_state()
            .add_bookmark("https://docs.example/rust", "Rust Docs", "toolbar")
            .unwrap();
        let t1 = rt1.open_tab("https://docs.example/rust", "Docs").unwrap();
        assert_eq!(rt1.shell().tabs().len(), 1);
        assert_eq!(rt1.persist_open_tabs().unwrap(), 1);
        let plan = rt1.evaluate_memory_pressure(MemoryPressure::Critical, 1_700_000_002);
        assert!(plan.evict_tab_ids.is_empty());
        assert_eq!(plan.protected_count, 1);

        let dl_dir = tmp.path().join("downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        let saved_dl = rt1
            .save_quarantined_download(
                &dl_dir,
                "report\u{202E}fdp.exe",
                "https://files.example/report.pdf?token=secret",
                &b"PDF-CONTENT"[..],
                1024,
            )
            .unwrap();
        assert!(!saved_dl.sanitized_filename.contains('\u{202E}'));
        assert!(!saved_dl.sanitized_source_url.contains("secret"));

        // Redacted Debug must NEVER leak secret credential, private tab URLs, query tokens, or profile paths (m5)!
        let dbg = format!("{rt1:?}");
        let launch_dbg = format!("{:?}", rt1.prepared_launch());
        assert!(!dbg.contains("s3cr3t-runtime"));
        assert!(!dbg.contains("docs.example"));
        assert!(!launch_dbg.contains("TOP_SECRET_QUERY"));
        assert!(!launch_dbg.contains("desktop-e2e"));
        assert!(t1 > 0);

        // Concurrent boot on SAME profile MUST fail closed with SessionAlreadyActive!
        assert!(matches!(
            DesktopBrowserRuntime::boot_human_session(human.clone(), &key_provider, &boot_cfg),
            Err(DesktopRuntimeError::Launch(DesktopLaunchError::Storage(
                VaultError::SessionAlreadyActive
            )))
        ));

        // Crash #1 (drop without shutdown_cleanly)
        drop(rt1);

        // Crash #2 & Crash #3
        for expected_unclean in [1u32, 2u32] {
            let crashed =
                DesktopBrowserRuntime::boot_human_session(human.clone(), &key_provider, &boot_cfg)
                    .unwrap();
            assert_eq!(
                crashed
                    .prepared_launch()
                    .session_startup()
                    .unwrap()
                    .consecutive_unclean_exits,
                expected_unclean
            );
            drop(crashed);
        }

        // 3. 4th boot MUST automatically enforce SafeModeLazyRestore, disable extensions,
        //    force about:blank, hydrate bookmarks & suspended tabs, and display TR SafeModeNotice!
        let mut rt4 =
            DesktopBrowserRuntime::boot_human_session(human.clone(), &key_provider, &boot_cfg)
                .unwrap();
        assert_eq!(
            rt4.prepared_launch().plan.recovery_mode,
            RecoveryMode::SafeModeLazyRestore
        );
        assert_eq!(
            rt4.prepared_launch().plan.runtime_mode,
            ExtensionRuntimeMode::Disabled
        );
        assert_eq!(rt4.prepared_launch().plan.start_url, "about:blank");
        assert!(rt4.prepared_launch().runtime_session_dir.is_none());
        assert!(rt4.shell().safe_mode_notice().is_some());
        assert_eq!(rt4.shell().bookmarks().len(), 1);
        assert_eq!(rt4.shell().tabs().len(), 1);
        assert!(rt4.shell().tabs()[0].is_suspended);
        assert!(!rt4.shell().tabs()[0].is_loading);

        // Credential vault remains intact and accessible under the same key provider!
        let bank_dash = OriginKey::parse_https("https://bank.example/dashboard").unwrap();
        let creds = rt4.vault().get_for_exact_origin(&bank_dash).unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].username, "alice");
        assert_eq!(creds[0].secret.expose(), "s3cr3t-runtime");

        // User wakes suspended tab manually and exits cleanly (bound to original EphemeralMemoryKeyProvider — M5!).
        let restored_id = rt4.shell().tabs()[0].id;
        assert!(rt4.activate_tab(restored_id));
        assert!(!rt4.shell().tabs()[0].is_suspended);
        rt4.shutdown_cleanly().unwrap();

        // 4. 5th boot returns cleanly to RecoveryMode::Normal!
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut rt5 =
            DesktopBrowserRuntime::boot_human_session(human.clone(), &key_provider, &boot_cfg)
                .unwrap();
        assert_eq!(
            rt5.prepared_launch().plan.recovery_mode,
            RecoveryMode::Normal
        );
        assert!(rt5.shell().safe_mode_notice().is_none());

        // 5. Failed shutdown_cleanly (overflowing MAX_SESSION_TABS -> QuotaExceeded) MUST STILL
        //    clean up materialized runtime_session_dir while preserving crash semantics (M6)!
        #[cfg(unix)]
        {
            let rt_dir = rt5.prepared_launch().runtime_session_dir.clone().unwrap();
            assert!(rt_dir.exists());
            for idx in 0..300 {
                let _ = rt5
                    .shell_mut()
                    .open_tab(format!("https://overflow.example/{idx}"), "Overflow");
            }
            assert!(matches!(
                rt5.shutdown_cleanly(),
                Err(DesktopRuntimeError::Storage(VaultError::QuotaExceeded))
            ));
            assert!(
                !rt_dir.exists(),
                "runtime_session_dir must be cleaned up even when shutdown persistence fails (M6)"
            );
        }
        #[cfg(not(unix))]
        {
            rt5.shutdown_cleanly().unwrap();
        }

        // EphemeralMemoryKeyProvider never wrote plaintext storage.master.key to disk (M5)!
        assert!(!human.data_dir().join("storage.master.key").exists());
    }
}
