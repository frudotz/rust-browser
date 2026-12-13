//! GPUI 0.3 companion shell state: tabs, bounded history/bookmarks, TR/EN localization,
//! and human-in-the-loop MV3 extension quarantine approval queue.

use rb_extensions::registry::{ExtensionRegistry, InstallState, InstalledExtension, RegistryError};
use rb_storage::downloads::{OsDownloadMarking, SavedDownload};
use rb_storage::session::{
    ActiveSessionLease, RecoveryMode, SessionStartupDecision, SessionStore, sanitize_persisted_tab,
};
use rb_storage::state::BrowsingStateStore;
use rb_storage::vault::VaultError;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const MAX_HISTORY_ENTRIES: usize = 1000;
pub const MAX_BOOKMARKS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Locale {
    En,
    Tr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSummary {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub is_loading: bool,
    #[serde(default)]
    pub awaiting_safe_reset: bool,
    /// Explicitly suspended (gated from navigation) until selected by the user (e.g. Safe Mode).
    pub is_suspended: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub is_pinned: bool,
    pub is_dirty_protected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkEntry {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub folder: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePrompt {
    pub extension_id: String,
    pub extension_name: String,
    pub from_version: String,
    pub to_version: String,
    pub staged_digest: String,
    pub added_items: Vec<String>,
    pub title: String,
    pub warning_body: String,
}

impl QuarantinePrompt {
    pub fn from_installed(ext: &InstalledExtension, locale: Locale) -> Option<Self> {
        let InstallState::QuarantinedPendingHumanApproval(q) = &ext.state else {
            return None;
        };
        let mut added_items = Vec::new();
        for p in &q.diff.added_permissions {
            added_items.push(format!("permission:{p}"));
        }
        for p in &q.diff.added_optional_permissions {
            added_items.push(format!("optional_permission:{p}"));
        }
        for h in &q.diff.added_host_permissions {
            added_items.push(format!("host:{h}"));
        }
        for h in &q.diff.added_optional_host_permissions {
            added_items.push(format!("optional_host:{h}"));
        }
        for c in &q.diff.added_content_script_matches {
            added_items.push(format!("content_script:{c}"));
        }
        for ex in &q.diff.removed_content_script_exclude_matches {
            added_items.push(format!("removed_exclude_match:{ex}"));
        }
        added_items.extend(q.diff.content_script_scope_changes.iter().cloned());
        for e in &q.diff.added_externally_connectable_matches {
            added_items.push(format!("externally_connectable:{e}"));
        }
        for eid in &q.diff.added_externally_connectable_ids {
            added_items.push(format!("externally_connectable_id:{eid}"));
        }

        let (title, warning_body) = match locale {
            Locale::En => (
                format!("Extension update quarantined: {}", ext.manifest.name),
                format!(
                    "Version {} -> {} requests expanded permissions ({}). Approval is required before activation.",
                    ext.manifest.version,
                    q.staged_manifest.version,
                    added_items.join(", ")
                ),
            ),
            Locale::Tr => (
                format!(
                    "Uzantı güncellemesi karantinaya alındı: {}",
                    ext.manifest.name
                ),
                format!(
                    "{} -> {} sürümü genişletilmiş izinler istiyor ({}). Etkinleştirmeden önce insan onayı gereklidir.",
                    ext.manifest.version,
                    q.staged_manifest.version,
                    added_items.join(", ")
                ),
            ),
        };

        Some(Self {
            extension_id: ext.id.clone(),
            extension_name: ext.manifest.name.clone(),
            from_version: ext.manifest.version.clone(),
            to_version: q.staged_manifest.version.clone(),
            staged_digest: q.staged_digest.clone(),
            added_items,
            title,
            warning_body,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadNotice {
    pub filename: String,
    pub bytes_written: u64,
    pub sha256_hex: String,
    pub os_marking: OsDownloadMarking,
    pub localized_status: String,
}

impl DownloadNotice {
    pub fn from_saved(saved: &SavedDownload, locale: Locale) -> Self {
        let localized_status = match (locale, saved.os_marking) {
            (Locale::En, OsDownloadMarking::EnforcedQuarantine) => format!(
                "Saved `{}` ({} bytes) with OS quarantine flag attached.",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::En, OsDownloadMarking::ProvenanceOnly) => format!(
                "Saved `{}` ({} bytes) with download origin provenance recorded (no OS quarantine enforcement).",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::En, OsDownloadMarking::UnsupportedFilesystem) => format!(
                "Saved `{}` ({} bytes); OS quarantine metadata unavailable on this filesystem.",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::En, OsDownloadMarking::Failed) => format!(
                "Saved `{}` ({} bytes); attaching OS quarantine metadata failed.",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::Tr, OsDownloadMarking::EnforcedQuarantine) => format!(
                "`{}` ({} bayt) işletim sistemi karantina etiketiyle kaydedildi.",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::Tr, OsDownloadMarking::ProvenanceOnly) => format!(
                "`{}` ({} bayt) indirme kaynak üst verisiyle kaydedildi (işletim sistemi karantina yaptırımı yok).",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::Tr, OsDownloadMarking::UnsupportedFilesystem) => format!(
                "`{}` ({} bayt) kaydedildi; bu dosya sisteminde karantina üst verisi desteklenmiyor.",
                saved.sanitized_filename, saved.bytes_written
            ),
            (Locale::Tr, OsDownloadMarking::Failed) => format!(
                "`{}` ({} bayt) kaydedildi; işletim sistemi karantina üst verisi eklenemedi.",
                saved.sanitized_filename, saved.bytes_written
            ),
        };
        Self {
            filename: saved.sanitized_filename.clone(),
            bytes_written: saved.bytes_written,
            sha256_hex: saved.sha256_hex.clone(),
            os_marking: saved.os_marking,
            localized_status,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeModeNotice {
    pub consecutive_unclean_exits: u32,
    pub extensions_disabled: bool,
    pub lazy_tabs_restored: usize,
    pub title: String,
    pub body: String,
}

impl SafeModeNotice {
    pub fn from_startup(decision: &SessionStartupDecision, locale: Locale) -> Option<Self> {
        if decision.recovery_mode != RecoveryMode::SafeModeLazyRestore {
            return None;
        }
        let n = decision.consecutive_unclean_exits;
        let tabs = decision.tabs.len();
        let (title, body) = match (locale, n == 0) {
            (Locale::En, true) => (
                "Safe Mode active (explicitly requested)".to_string(),
                format!(
                    "Safe Mode was explicitly requested. Extensions are disabled for this session and {tabs} restored tab(s) remain suspended until selected."
                ),
            ),
            (Locale::En, false) => (
                "Safe Mode active after repeated crashes".to_string(),
                format!(
                    "Detected {n} consecutive unclean exits. Extensions are disabled for this session and {tabs} restored tab(s) remain suspended until selected."
                ),
            ),
            (Locale::Tr, true) => (
                "Güvenli Mod etkin (elle istendi)".to_string(),
                format!(
                    "Güvenli Mod elle etkinleştirildi. Bu oturumda uzantılar devre dışı bırakıldı ve geri yüklenen {tabs} sekme seçilene kadar askıda tutuluyor."
                ),
            ),
            (Locale::Tr, false) => (
                "Tekrarlanan çökmeler sonrası Güvenli Mod etkin".to_string(),
                format!(
                    "Art arda {n} beklenmedik kapanma algılandı. Bu oturumda uzantılar devre dışı bırakıldı ve geri yüklenen {tabs} sekme seçilene kadar askıda tutuluyor."
                ),
            ),
        };
        Some(Self {
            consecutive_unclean_exits: n,
            extensions_disabled: true,
            lazy_tabs_restored: tabs,
            title,
            body,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionShellState {
    locale: Locale,
    next_id: u64,
    tabs: Vec<TabSummary>,
    active_tab_id: Option<u64>,
    bookmarks: Vec<BookmarkEntry>,
    history: VecDeque<HistoryEntry>,
    quarantine_prompts: Vec<QuarantinePrompt>,
    safe_mode_notice: Option<SafeModeNotice>,
}

impl CompanionShellState {
    pub fn new(locale: Locale) -> Self {
        Self {
            locale,
            next_id: 1,
            tabs: Vec::new(),
            active_tab_id: None,
            bookmarks: Vec::new(),
            history: VecDeque::new(),
            quarantine_prompts: Vec::new(),
            safe_mode_notice: None,
        }
    }

    pub fn locale(&self) -> Locale {
        self.locale
    }

    pub fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
    }

    pub fn open_tab(&mut self, url: impl Into<String>, title: impl Into<String>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let url_s = url.into();
        let title_s = title.into();
        self.tabs.push(TabSummary {
            id,
            title: title_s.clone(),
            url: url_s.clone(),
            is_loading: true,
            awaiting_safe_reset: false,
            is_suspended: false,
            can_go_back: false,
            can_go_forward: false,
            is_pinned: false,
            is_dirty_protected: false,
        });
        self.active_tab_id = Some(id);
        self.record_history(url_s, title_s);
        id
    }

    pub fn close_tab(&mut self, id: u64) -> bool {
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return false;
        };
        self.tabs.remove(pos);
        if self.active_tab_id == Some(id) {
            self.active_tab_id = self
                .tabs
                .get(pos.saturating_sub(1))
                .or_else(|| self.tabs.first())
                .map(|t| t.id);
        }
        true
    }

    pub fn active_tab(&self) -> Option<&TabSummary> {
        let id = self.active_tab_id?;
        self.tabs.iter().find(|t| t.id == id)
    }

    /// Explicitly select a tab by ID; if the tab was suspended by crash-loop Safe Mode, wakes it
    /// so navigation begins only after explicit human selection (MAJOR #2).
    pub fn activate_tab(&mut self, id: u64) -> bool {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) else {
            return false;
        };
        if tab.is_suspended {
            tab.is_suspended = false;
            tab.is_loading = true;
        }
        self.active_tab_id = Some(id);
        true
    }

    pub fn tabs(&self) -> &[TabSummary] {
        &self.tabs
    }

    /// Apply browser events by stable tab ID. Late events for closed tabs are ignored.
    pub fn tab_mut(&mut self, id: u64) -> Option<&mut TabSummary> {
        self.tabs.iter_mut().find(|tab| tab.id == id)
    }

    pub fn add_bookmark(
        &mut self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Option<u64> {
        if self.bookmarks.len() >= MAX_BOOKMARKS {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.bookmarks.push(BookmarkEntry {
            id,
            title: title.into(),
            url: url.into(),
            folder: folder.into(),
        });
        Some(id)
    }

    pub fn bookmarks(&self) -> &[BookmarkEntry] {
        &self.bookmarks
    }

    fn record_history(&mut self, url: String, title: String) {
        if url == "about:blank" {
            return;
        }
        if self.history.len() >= MAX_HISTORY_ENTRIES {
            self.history.pop_front();
        }
        self.history.push_back(HistoryEntry { url, title });
    }

    pub fn history(&self) -> &VecDeque<HistoryEntry> {
        &self.history
    }

    /// Load authenticated bookmarks and sanitized history from a Human profile's `BrowsingStateStore`,
    /// enforcing shell ingestion bounds (`MAX_BOOKMARKS`, `MAX_HISTORY_ENTRIES` retaining newest).
    pub fn sync_from_browsing_store(
        &mut self,
        store: &BrowsingStateStore,
    ) -> Result<(), VaultError> {
        let snap = store.snapshot()?;
        self.bookmarks = snap
            .bookmarks
            .into_iter()
            .take(MAX_BOOKMARKS)
            .map(|b| BookmarkEntry {
                id: b.id,
                title: b.title,
                url: b.url,
                folder: b.folder,
            })
            .collect();
        let skip_history = snap.history.len().saturating_sub(MAX_HISTORY_ENTRIES);
        self.history = snap
            .history
            .into_iter()
            .skip(skip_history)
            .map(|h| HistoryEntry {
                url: h.url,
                title: h.title,
            })
            .collect();
        let max_bm = self.bookmarks.iter().map(|b| b.id).max().unwrap_or(0);
        self.next_id = self.next_id.max(max_bm.saturating_add(1));
        Ok(())
    }

    /// Restore open tabs from an authenticated `SessionStartupDecision`. In `SafeModeLazyRestore`,
    /// restored tabs remain explicitly suspended (`is_suspended = true`, `is_loading = false`)
    /// until woken via [`CompanionShellState::activate_tab`], and a localized TR/EN `SafeModeNotice`
    /// is populated so crashing tabs/extensions do not loop automatically.
    pub fn restore_from_session_startup(&mut self, decision: &SessionStartupDecision) {
        self.tabs.clear();
        self.active_tab_id = None;
        let lazy = decision.recovery_mode == RecoveryMode::SafeModeLazyRestore;
        for (idx, persisted) in decision.tabs.iter().enumerate() {
            let id = self.next_id;
            self.next_id += 1;
            self.tabs.push(TabSummary {
                id,
                title: persisted.title.clone(),
                url: persisted.url.clone(),
                is_loading: !lazy,
                awaiting_safe_reset: false,
                is_suspended: lazy,
                can_go_back: false,
                can_go_forward: false,
                is_pinned: persisted.is_pinned,
                is_dirty_protected: false,
            });
            if decision.active_tab_index == Some(idx) {
                self.active_tab_id = Some(id);
            }
        }
        if self.active_tab_id.is_none() {
            self.active_tab_id = self.tabs.first().map(|t| t.id);
        }
        self.safe_mode_notice = SafeModeNotice::from_startup(decision, self.locale);
    }

    pub fn safe_mode_notice(&self) -> Option<&SafeModeNotice> {
        self.safe_mode_notice.as_ref()
    }

    /// Persist open HTTP/HTTPS tabs into an authenticated Human-profile `SessionStore` under the
    /// active [`ActiveSessionLease`], deliberately skipping unsupported internal schemes
    /// (`VaultError::InvalidOrigin`) while propagating quota/integrity failures (`QuotaExceeded`, etc.),
    /// and recomputing `active_tab_index` over the persisted tabs.
    pub fn save_to_session_store(
        &self,
        store: &SessionStore,
        lease: &ActiveSessionLease,
    ) -> Result<usize, VaultError> {
        let mut persistable: Vec<(&str, &str, bool)> = Vec::new();
        let mut active_idx: Option<usize> = None;
        for tab in &self.tabs {
            match sanitize_persisted_tab(tab.url.as_str(), tab.title.as_str(), tab.is_pinned) {
                Ok(_) => {
                    if self.active_tab_id == Some(tab.id) {
                        active_idx = Some(persistable.len());
                    }
                    persistable.push((tab.url.as_str(), tab.title.as_str(), tab.is_pinned));
                }
                Err(VaultError::InvalidOrigin(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        store.save_tabs(lease, &persistable, active_idx)
    }

    /// Synchronize quarantined extension update prompts from a Human profile's `ExtensionRegistry`.
    pub fn sync_quarantine_prompts(&mut self, registry: &ExtensionRegistry) {
        self.quarantine_prompts = registry
            .entries()
            .values()
            .filter_map(|ext| QuarantinePrompt::from_installed(ext, self.locale))
            .collect();
    }

    pub fn quarantine_prompts(&self) -> &[QuarantinePrompt] {
        &self.quarantine_prompts
    }

    /// Explicitly approve a quarantined extension update using its exact staged digest and refresh prompts.
    pub fn approve_quarantined(
        &mut self,
        registry: &mut ExtensionRegistry,
        extension_id: &str,
        staged_digest: &str,
    ) -> Result<InstalledExtension, RegistryError> {
        let activated = registry.approve_quarantined_update(extension_id, staged_digest)?;
        self.sync_quarantine_prompts(registry);
        Ok(activated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rb_core::profile::{ProfileKind, ProfileManager};
    use rb_extensions::manifest::ManifestPolicy;
    use std::fs;

    #[test]
    fn companion_shell_tracks_tabs_bookmarks_tr_quarantine_prompts_and_human_approval() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "shell").unwrap();
        let key = ExtensionRegistry::load_or_create_profile_key(&human).unwrap();
        let mut reg = ExtensionRegistry::open(human, key).unwrap();

        let v1 = tmp.path().join("v1");
        fs::create_dir_all(&v1).unwrap();
        fs::write(
            v1.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Kalkan","version":"1.0.0","permissions":["activeTab"]}"#,
        )
        .unwrap();
        let staged = reg
            .install("kalkan", &v1, &ManifestPolicy::default())
            .unwrap();
        let digest = match staged.state {
            InstallState::QuarantinedPendingHumanApproval(q) => q.staged_digest.clone(),
            other => panic!("expected initial install quarantine, got {other:?}"),
        };
        reg.approve_quarantined_update("kalkan", &digest).unwrap();

        let v2 = tmp.path().join("v2");
        fs::create_dir_all(&v2).unwrap();
        fs::write(
            v2.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Kalkan","version":"2.0.0","permissions":["activeTab"],"host_permissions":["https://example.org/*"]}"#,
        )
        .unwrap();
        reg.stage_update("kalkan", &v2, &ManifestPolicy::default())
            .unwrap();

        let mut shell = CompanionShellState::new(Locale::Tr);
        let t1 = shell.open_tab("https://example.org", "Example");
        assert_eq!(shell.active_tab().unwrap().id, t1);
        assert!(
            shell
                .add_bookmark("https://example.org", "Example", "Genel")
                .is_some()
        );

        shell.sync_quarantine_prompts(&reg);
        assert_eq!(shell.quarantine_prompts().len(), 1);
        let prompt = shell.quarantine_prompts()[0].clone();
        assert!(prompt.title.contains("karantinaya alındı"));
        assert!(prompt.warning_body.contains("host:https://example.org/*"));

        let approved = shell
            .approve_quarantined(&mut reg, &prompt.extension_id, &prompt.staged_digest)
            .unwrap();
        assert_eq!(approved.state, InstallState::Active);
        assert!(shell.quarantine_prompts().is_empty());

        // Sync authenticated bookmarks & sanitized history from `rb-storage` + TR download notice
        let human2 = mgr.open_or_create(ProfileKind::Human, "shell").unwrap();
        let bstore =
            BrowsingStateStore::open(human2, &rb_storage::vault::ProfileKeyFileProvider).unwrap();
        bstore
            .add_bookmark("https://rust-lang.org/?token=secret", "Rust", "Dev")
            .unwrap();
        bstore
            .record_visit("https://rust-lang.org/learn", "Learn Rust")
            .unwrap();
        shell.sync_from_browsing_store(&bstore).unwrap();
        assert_eq!(shell.bookmarks().len(), 1);
        assert!(!shell.bookmarks()[0].url.contains("secret"));
        assert_eq!(shell.history().len(), 1);

        let dl = rb_storage::downloads::save_quarantined_download(
            tmp.path(),
            "guide.pdf",
            "https://rust-lang.org/guide.pdf",
            std::io::Cursor::new(b"pdf-bytes"),
            1024,
        )
        .unwrap();
        let notice = DownloadNotice::from_saved(&dl, Locale::Tr);
        assert_eq!(notice.filename, "guide.pdf");
        assert!(notice.localized_status.contains("guide.pdf"));

        // Exercise crash-loop safe mode, unsupported-scheme filtering, & TR SafeModeNotice!
        let human3 = mgr.open_or_create(ProfileKind::Human, "shell").unwrap();
        let sstore =
            SessionStore::open(human3, &rb_storage::vault::ProfileKeyFileProvider).unwrap();
        let (lease0, _) = sstore.begin_session().unwrap();
        let _internal_tab = shell.open_tab("chrome://settings", "Settings");
        assert_eq!(shell.save_to_session_store(&sstore, &lease0).unwrap(), 1);
        // Oversized URL MUST propagate QuotaExceeded instead of being silently dropped (MINOR #7)!
        let huge_id = shell.open_tab(
            format!("https://docs.example/{}", "x".repeat(5000)),
            "Too Long",
        );
        assert!(matches!(
            shell.save_to_session_store(&sstore, &lease0),
            Err(VaultError::QuotaExceeded)
        ));
        shell.close_tab(huge_id);
        drop(lease0); // crash 1
        let (lease1, _) = sstore.begin_session().unwrap();
        drop(lease1); // crash 2
        let (lease2, _) = sstore.begin_session().unwrap();
        drop(lease2); // crash 3
        let (lease3, safe_startup) = sstore.begin_session().unwrap();
        assert_eq!(
            safe_startup.recovery_mode,
            RecoveryMode::SafeModeLazyRestore
        );
        shell.restore_from_session_startup(&safe_startup);
        let sm = shell
            .safe_mode_notice()
            .expect("expected TR safe mode notice");
        assert!(sm.extensions_disabled);
        assert!(sm.title.contains("Güvenli Mod"));
        assert!(shell.tabs()[0].is_suspended);
        assert!(!shell.tabs()[0].is_loading);

        // Explicit user selection wakes the suspended tab!
        let restored_id = shell.tabs()[0].id;
        assert!(shell.activate_tab(restored_id));
        assert!(!shell.tabs()[0].is_suspended);
        assert!(shell.tabs()[0].is_loading);
        sstore.mark_clean_shutdown(lease3).unwrap();
    }

    #[test]
    fn sync_from_browsing_store_enforces_shell_history_bound_keeping_newest() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "bound").unwrap();
        let store =
            BrowsingStateStore::open(human, &rb_storage::vault::ProfileKeyFileProvider).unwrap();
        for i in 0..(MAX_HISTORY_ENTRIES + 50) {
            store
                .record_visit(&format!("https://hist.example/page/{i}"), &format!("P{i}"))
                .unwrap();
        }
        let mut shell = CompanionShellState::new(Locale::En);
        shell.sync_from_browsing_store(&store).unwrap();
        assert_eq!(shell.history().len(), MAX_HISTORY_ENTRIES);
        assert_eq!(
            shell.history().front().unwrap().url,
            "https://hist.example/page/50"
        );
        assert_eq!(
            shell.history().back().unwrap().url,
            format!("https://hist.example/page/{}", MAX_HISTORY_ENTRIES + 49)
        );
    }
}
