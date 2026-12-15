use crate::Result;
use crate::cef_host::{BrowserEngineAdapter, Command, Event};
use crate::downloads::DownloadManager;
use crate::ephemeral::EphemeralSessionDir;
use crate::lifecycle::{Lifecycle, Pressure, SystemPressure};
use crate::suggest::{MAX_SUGGESTIONS, Suggestion, suggest};
use crate::ui_state::{BLANK, ExtensionRow, normalize_address};
use rb_core::profile::{ProfileKind, ProfileManager};
use rb_desktop::launch::{
    BoundEnforcementProxy, PreparedCefLaunch, prepare_verified_cef_launch_with_recovery,
};
use rb_desktop::runtime::{DesktopBootConfig, DesktopBrowserRuntime};
use rb_desktop::shell::{CompanionShellState, Locale, TabSummary};
use rb_extensions::registry::{ExtensionRegistry, InstallState};
use rb_net_proxy::{LocalEnforcementProxy, ProxyConfig, filter::ContentFilter};
use rb_storage::session::{MAX_SESSION_TABS, MAX_TAB_TITLE_BYTES, RecoveryMode};
use rb_storage::vault::ProfileKeyFileProvider;
use rb_storage::{
    bookmarks::{Bookmark, BookmarkStore},
    history::{HistoryStore, Visit},
    settings::{Settings, SettingsStore},
};
use rb_tab_governor::{Action, MemoryPressure, Tab, background_discard};
use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::{io::Read, path::Path, sync::Arc};

enum Session {
    Human(Box<DesktopBrowserRuntime>),
    Ephemeral {
        launch: Box<PreparedCefLaunch>,
        shell: Box<CompanionShellState>,
        dir: EphemeralSessionDir,
    },
}

impl Session {
    fn launch(&self) -> &PreparedCefLaunch {
        match self {
            Self::Human(rt) => rt.prepared_launch(),
            Self::Ephemeral { launch, .. } => launch,
        }
    }
    fn shell_mut(&mut self) -> &mut CompanionShellState {
        match self {
            Self::Human(rt) => rt.shell_mut(),
            Self::Ephemeral { shell, .. } => shell,
        }
    }
}

/// Open the profile's persistent stores. Ephemeral profiles get in-memory/no-op stores so
/// nothing is ever written to disk. A store that fails to open is logged and left absent;
/// boot continues so the browser still works.
fn open_stores(
    kind: ProfileKind,
    profile_dir: &Path,
) -> (
    Option<HistoryStore>,
    Option<BookmarkStore>,
    Option<SettingsStore>,
) {
    if kind == ProfileKind::Ephemeral {
        return (
            Some(HistoryStore::ephemeral()),
            None,
            Some(SettingsStore::ephemeral()),
        );
    }
    let history = match HistoryStore::open(profile_dir) {
        Ok(store) => Some(store),
        Err(err) => {
            eprintln!("could not open history store: {err}");
            None
        }
    };
    let bookmarks = match BookmarkStore::open(profile_dir) {
        Ok(store) => Some(store),
        Err(err) => {
            eprintln!("could not open bookmark store: {err}");
            None
        }
    };
    let settings_store = match SettingsStore::open(profile_dir) {
        Ok(store) => Some(store),
        Err(err) => {
            eprintln!("could not open settings store: {err}");
            None
        }
    };
    (history, bookmarks, settings_store)
}

/// History only tracks real web pages, never blank or `about:` documents.
fn is_web_url(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

/// Commit timestamp for a history visit, in whole seconds since the Unix epoch.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// CEF Find returns void. Allow only one request without a known callback ID
// per browser. While waiting, retain the latest edit for dispatch.
#[derive(Default)]
struct FindSession {
    request: u64,
    last_id: Option<i32>,
    awaiting_id: bool,
    pending: Option<(String, Option<bool>)>,
}

/// Owns the engine until shutdown, keeping its launch lease or ephemeral proxy alive.
pub struct Controller<E: BrowserEngineAdapter> {
    engine: E,
    lifecycle: Lifecycle,
    session: Session,
    pub notice: Option<String>,
    pub finds: std::collections::HashMap<u64, crate::ui_state::FindBar>,
    next_find_request: u64,
    searches: std::collections::HashMap<u64, FindSession>,
    pub downloads: DownloadManager,
    history: Option<HistoryStore>,
    bookmarks: Option<BookmarkStore>,
    settings_store: Option<SettingsStore>,
    /// Last URL recorded to history for each tab, so a page is recorded once per commit.
    recorded: HashMap<u64, String>,
}

impl<E: BrowserEngineAdapter> Controller<E> {
    pub fn boot(root: &Path, kind: ProfileKind, safe: bool, mut engine: E) -> Result<Self> {
        let mode = if safe {
            RecoveryMode::SafeModeLazyRestore
        } else {
            RecoveryMode::Normal
        };
        let session = match kind {
            ProfileKind::Human => {
                let profile = ProfileManager::new(root)?.open_or_create(kind, "desktop")?;
                let cfg = DesktopBootConfig {
                    requested_recovery_mode: mode,
                    ..Default::default()
                };
                Session::Human(Box::new(DesktopBrowserRuntime::boot_human_session(
                    profile,
                    &ProfileKeyFileProvider,
                    &cfg,
                )?))
            }
            ProfileKind::Ephemeral => {
                let dir = EphemeralSessionDir::create(root)?;
                let profile = ProfileManager::new(dir.path())?.open_or_create(kind, "desktop")?;
                let proxy = BoundEnforcementProxy::from_live_proxy(Arc::new(
                    LocalEnforcementProxy::start(ProxyConfig::default(), ContentFilter::empty())?,
                ));
                let launch = prepare_verified_cef_launch_with_recovery(
                    &profile,
                    None,
                    BLANK,
                    None,
                    Some(&proxy),
                    mode,
                )?;
                Session::Ephemeral {
                    launch: Box::new(launch),
                    shell: Box::new(CompanionShellState::new(Locale::En)),
                    dir,
                }
            }
            ProfileKind::Agent => {
                return Err("Agent profiles cannot use the interactive shell".into());
            }
        };
        let profile_dir = session.launch().plan.user_data_dir.clone();
        let (history, bookmarks, settings_store) = open_stores(kind, &profile_dir);
        // Resolve the filter list before CEF starts: env always wins, otherwise an enabled
        // setting. Ephemeral profiles only ever see store defaults here, so they stay off.
        #[cfg(all(feature = "gpui-window", target_os = "macos"))]
        crate::blocking::initialize(
            &settings_store
                .as_ref()
                .map(|store| store.get().clone())
                .unwrap_or_default(),
        );
        if let Err(err) = engine.start(session.launch()) {
            session.launch().cleanup()?;
            return Err(err.into());
        }
        let mut app = Self {
            session,
            engine,
            lifecycle: Lifecycle::new(std::env::var("RB_TAB_DISCARD").as_deref() == Ok("1")),
            notice: None,
            finds: Default::default(),
            next_find_request: 0,
            searches: Default::default(),
            downloads: DownloadManager::default(),
            history,
            bookmarks,
            settings_store,
            recorded: HashMap::new(),
        };
        if let Err(err) = app.restore() {
            app.engine.shutdown()?;
            app.launch().cleanup()?;
            return Err(err);
        }
        Ok(app)
    }

    fn restore(&mut self) -> Result<()> {
        if self.shell().tabs().is_empty() {
            self.open_tab(BLANK)?;
        } else {
            for tab in self.shell().tabs().to_vec() {
                if !tab.is_suspended {
                    self.engine
                        .send(tab.id, Command::Open(&normalize_address(&tab.url)?))?;
                }
            }
            self.focus_active()?;
            self.poll()?;
        }
        Ok(())
    }
    pub fn shell(&self) -> &CompanionShellState {
        match &self.session {
            Session::Human(rt) => rt.shell(),
            Session::Ephemeral { shell, .. } => shell,
        }
    }
    pub fn launch(&self) -> &PreparedCefLaunch {
        self.session.launch()
    }
    pub fn safe_mode(&self) -> bool {
        self.launch().plan.recovery_mode == RecoveryMode::SafeModeLazyRestore
    }
    pub fn active(&self) -> &TabSummary {
        self.shell()
            .active_tab()
            .expect("shell always has an active tab")
    }

    /// Toggle a bookmark for the active tab. Returns whether the page is now bookmarked;
    /// non-web pages are a no-op returning `Ok(false)`.
    pub fn toggle_bookmark(&mut self) -> Result<bool> {
        let url = self.active().url.clone();
        let title = self.active().title.clone();
        if !is_web_url(&url) {
            return Ok(false);
        }
        let Some(store) = self.bookmarks.as_mut() else {
            return Ok(false);
        };
        let existing = store
            .find(&url)
            .into_iter()
            .find(|bookmark| bookmark.url == url)
            .map(|bookmark| bookmark.id);
        match existing {
            Some(id) => {
                store.remove(id)?;
                Ok(false)
            }
            None => {
                store.add(&url, &title, "")?;
                Ok(true)
            }
        }
    }

    /// Whether the active tab's URL is currently bookmarked.
    pub fn is_bookmarked(&self) -> bool {
        let url = self.active().url.as_str();
        self.bookmarks
            .as_ref()
            .is_some_and(|store| store.find(url).iter().any(|bookmark| bookmark.url == url))
    }

    /// Ranked omnibox suggestions for `query`, capped at [`MAX_SUGGESTIONS`]. Missing stores
    /// simply contribute nothing.
    pub fn suggestions(&self, query: &str) -> Vec<Suggestion> {
        let bookmarks: Vec<Bookmark> = self
            .bookmarks
            .as_ref()
            .map(|store| {
                store
                    .find("")
                    .into_iter()
                    .take(crate::suggest::MAX_SCAN_ITEMS)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let visits: Vec<Visit> = self
            .history
            .as_ref()
            .map(|store| {
                store
                    .list_recent(crate::suggest::MAX_SCAN_ITEMS)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        suggest(query, &bookmarks, &visits, MAX_SUGGESTIONS)
    }

    /// Current settings, or factory defaults when the store could not be opened. Settings are
    /// exposed only; nothing here acts on them.
    pub fn settings(&self) -> Settings {
        self.settings_store
            .as_ref()
            .map(|store| store.get().clone())
            .unwrap_or_default()
    }

    /// True when this profile keeps settings in memory only (a private window).
    pub fn settings_ephemeral(&self) -> bool {
        self.settings_store
            .as_ref()
            .is_some_and(SettingsStore::is_ephemeral)
    }

    /// Apply a settings change through the store. The store validates a clone before it
    /// persists, so a rejected edit leaves the previous value in place and its message is
    /// returned for inline display.
    pub fn update_settings(
        &mut self,
        update: impl FnOnce(&mut Settings),
    ) -> std::result::Result<(), String> {
        let Some(store) = self.settings_store.as_mut() else {
            return Err("settings are unavailable for this profile".into());
        };
        store.update(update).map_err(|error| error.to_string())
    }

    fn address(&mut self, input: &str) -> Result<String> {
        self.notice = None;
        normalize_address(input).map_err(|msg| {
            self.notice = Some(msg.into());
            msg.into()
        })
    }
    pub fn open_tab(&mut self, input: &str) -> Result<u64> {
        let url = self.address(input)?;
        if self.shell().tabs().len() >= MAX_SESSION_TABS {
            return Err("Tab limit reached".into());
        }
        let previous = self.shell().active_tab().cloned();
        let id = self.session.shell_mut().open_tab(&url, "New tab");
        if let Err(err) = self.engine.send(id, Command::Open(&url)) {
            self.session.shell_mut().close_tab(id);
            if let Some(prev) = previous
                && !prev.is_suspended
            {
                self.activate(prev.id)?;
            }
            return Err(err.into());
        }
        self.poll()?;
        Ok(id)
    }
    pub fn activate(&mut self, id: u64) -> Result<()> {
        let tab = self
            .shell()
            .tabs()
            .iter()
            .find(|t| t.id == id)
            .ok_or("Unknown tab")?
            .clone();
        if tab.is_suspended {
            self.engine
                .send(id, Command::Open(&normalize_address(&tab.url)?))?;
        } else {
            self.engine.send(id, Command::Focus)?;
        }
        self.lifecycle.discarded.remove(&id);
        self.session.shell_mut().activate_tab(id);
        self.poll()?;
        Ok(())
    }
    fn focus_active(&mut self) -> Result<()> {
        if self.is_discarded(self.active().id) {
            return self.activate(self.active().id);
        }
        if !self.active().is_suspended {
            self.engine.send(self.active().id, Command::Focus)?;
        }
        Ok(())
    }
    pub fn close(&mut self, id: u64) -> Result<()> {
        let tab = self
            .shell()
            .tabs()
            .iter()
            .find(|t| t.id == id)
            .ok_or("Unknown tab")?;
        if tab.is_suspended {
            return self.remove(id);
        }
        if self.lifecycle.discard_outstanding(id) {
            self.lifecycle.user_close.insert(id);
            return Ok(());
        }
        // A page may cancel a native close. Keep it until CEF acknowledges closure.
        self.engine.send(id, Command::Close)?;
        self.poll()?;
        Ok(())
    }
    fn remove(&mut self, id: u64) -> Result<()> {
        self.lifecycle.forget(id);
        self.session.shell_mut().close_tab(id);
        if self.shell().tabs().is_empty() {
            if let Err(err) = self.open_tab(BLANK) {
                // A failed renderer creation must still leave a selectable tab.
                if self.shell().tabs().is_empty() {
                    let shell = self.session.shell_mut();
                    let id = shell.open_tab(BLANK, "Retry");
                    let tab = shell.tab_mut(id).unwrap();
                    tab.is_suspended = true;
                    tab.is_loading = false;
                }
                return Err(err);
            }
        } else {
            self.focus_active()?;
        }
        self.checkpoint()
    }
    pub fn pin(&mut self) -> Result<()> {
        let id = self.active().id;
        let tab = self.session.shell_mut().tab_mut(id).unwrap();
        tab.is_pinned = !tab.is_pinned;
        self.checkpoint()
    }
    pub fn navigate(&mut self, input: &str) -> Result<()> {
        let address = self.address(input)?;
        self.control(Command::Navigate(&address))
    }
    pub fn active_zoom(&self) -> f64 {
        self.engine.zoom(self.active().id)
    }

    fn search(&mut self, id: u64, query: &str, repeat: Option<bool>) -> Result<()> {
        let session = self.searches.entry(id).or_default();
        if let Some(bar) = self.finds.get_mut(&id) {
            bar.search_id = None;
            bar.awaiting_id = false;
            bar.result.clear();
        }
        if session.awaiting_id && !query.is_empty() {
            session.pending = Some((query.to_owned(), repeat));
            return Ok(());
        }
        let command = if query.is_empty() {
            Command::StopFinding
        } else if let Some(forward) = repeat {
            Command::RepeatFind(query, forward)
        } else {
            Command::Find(query)
        };
        self.next_find_request = self.next_find_request.wrapping_add(1);
        session.request = self.next_find_request;
        session.pending = None;
        session.awaiting_id = false;
        self.engine.send_find(id, command, session.request)?;
        session.awaiting_id = !query.is_empty();
        if let Some(bar) = self.finds.get_mut(&id) {
            bar.awaiting_id = session.awaiting_id && bar.query == query;
        }
        Ok(())
    }

    pub fn control(&mut self, command: Command<'_>) -> Result<()> {
        let target = self.active().id;
        self.poll()?;
        if matches!(
            command,
            Command::Find(_) | Command::RepeatFind(..) | Command::StopFinding | Command::Zoom(_)
        ) && self.active().id != target
        {
            return Err("Active tab changed".into());
        }
        if self.active().is_suspended {
            return Err("Select this suspended tab first".into());
        }
        if self.active().awaiting_safe_reset {
            return Err("Tab is resetting after blocked navigation".into());
        }
        match command {
            Command::Navigate(url) => {
                normalize_address(url)?;
            }
            Command::Find(q) | Command::RepeatFind(q, _)
                if !q.is_empty() && q.len() <= 256 && !q.chars().any(char::is_control) => {}
            Command::StopFinding | Command::Zoom(-3..=5) => {}
            Command::Back | Command::Forward | Command::Stop | Command::Reload => {}
            _ => return Err("Invalid navigation control".into()),
        }
        match command {
            Command::Find(query) => self.search(target, query, None)?,
            Command::RepeatFind(query, forward) => self.search(target, query, Some(forward))?,
            Command::StopFinding => self.search(target, "", None)?,
            _ => self.engine.send(self.active().id, command)?,
        }
        self.poll()?;
        Ok(())
    }

    fn checkpoint(&self) -> Result<()> {
        if let Session::Human(rt) = &self.session {
            rt.persist_open_tabs()?;
        }
        Ok(())
    }

    pub fn is_discarded(&self, id: u64) -> bool {
        self.lifecycle.discarded.contains(&id)
    }

    fn observe(&mut self, now: Instant, source: &impl Pressure) -> Result<()> {
        if let Some((id, started)) = self.lifecycle.closing
            && now.duration_since(started) >= std::time::Duration::from_secs(10)
        {
            // Timeout does not cancel the engine operation. Keep ownership of a late ack.
            self.lifecycle.closing = None;
            self.lifecycle.wedged.insert(id);
            return Ok(());
        }
        self.lifecycle.focus(self.active().id, now);
        let Some(level) = self.lifecycle.sample(now, source) else {
            return Ok(());
        };
        let confirmation = match &self.session {
            Session::Human(rt) => rt
                .extensions()
                .entries()
                .values()
                .any(|e| matches!(e.state, InstallState::QuarantinedPendingHumanApproval(_))),
            Session::Ephemeral { .. } => false,
        };
        let agent = self.launch().plan.profile_kind == ProfileKind::Agent;
        let active = self.active().id;
        for tab in self.shell().tabs().to_vec() {
            let snapshot = self.lifecycle.snapshot(
                &tab,
                active,
                now,
                self.engine.pending_download(tab.id),
                confirmation,
                agent,
            );
            self.apply_discard(snapshot, level, now)?;
        }
        Ok(())
    }

    fn apply_discard(&mut self, snapshot: Tab, level: MemoryPressure, now: Instant) -> Result<()> {
        if !self.lifecycle.enabled || self.lifecycle.closing.is_some() {
            return Ok(());
        }
        let Some(hint) = background_discard(&snapshot, level) else {
            return Ok(());
        };
        let id = hint.id;
        if hint.action != Action::Discard
            || self.lifecycle.wedged.contains(&id)
            || self.active().id == id
            || self.engine.pending_download(id)
        {
            return Ok(());
        }
        let Some(tab) = self.shell().tabs().iter().find(|tab| tab.id == id) else {
            return Ok(());
        };
        if tab.is_suspended
            || tab.is_pinned
            || tab.is_loading
            || tab.awaiting_safe_reset
            || tab.is_dirty_protected
            || tab.can_go_back
            || tab.can_go_forward
            || normalize_address(&tab.url).is_err()
        {
            return Ok(());
        }
        self.engine.send(id, Command::Discard)?;
        self.lifecycle.closing = Some((id, now));
        Ok(())
    }

    fn cancel_discard(&mut self, id: u64) -> Result<()> {
        if self.lifecycle.finish_discard(id) && self.lifecycle.user_close.remove(&id) {
            self.engine.send(id, Command::Close)?;
        }
        Ok(())
    }

    // Only CEF acknowledgement (or an authoritative overflow reconciliation)
    // turns a requested discard into a suspended shell entry.
    fn browser_closed(&mut self, id: u64) -> bool {
        self.finds.remove(&id);
        self.searches.remove(&id);
        if self.lifecycle.finish_discard(id) {
            if self.lifecycle.user_close.remove(&id) {
                self.lifecycle.forget(id);
                return self.session.shell_mut().close_tab(id);
            }
            if let Some(tab) = self.session.shell_mut().tab_mut(id) {
                tab.is_suspended = true;
                tab.is_loading = false;
                self.lifecycle.discarded.insert(id);
            }
            return false;
        }
        self.lifecycle.forget(id);
        self.session.shell_mut().close_tab(id)
    }

    pub fn poll(&mut self) -> Result<bool> {
        let events = self.engine.drain();
        let changed = !events.is_empty();
        let mut persist = false;
        let mut state_removed = false;
        let mut errors = Vec::new();
        // (tab, url, title) for each committed address, recorded after the event loop so the
        // history store is not borrowed while the tab shell is.
        let mut visits: Vec<(u64, String, String)> = Vec::new();

        // Preserve completion-before-close order. Collect errors so a bad
        // download cannot suppress a later close or state reconciliation.
        let mut deferred = Vec::new();
        for (id, event) in events {
            match event {
                Event::DiscardCancelled => {
                    if let Err(err) = self.cancel_discard(id) {
                        errors.push(err.to_string());
                    }
                }
                Event::Closed => {
                    if self.browser_closed(id) {
                        state_removed = true;
                        persist = true;
                    }
                }
                Event::Download { name, source, file } => {
                    if self
                        .shell()
                        .tabs()
                        .iter()
                        .any(|tab| tab.id == id && !tab.is_suspended)
                        && let Err(err) = self.download(&name, &source, file)
                    {
                        errors.push(format!("tab {id}: could not save download: {err}"));
                    }
                }
                other => deferred.push((id, other)),
            }
        }
        for (id, event) in deferred {
            if let Event::QueueOverflow = &event {
                self.notice = Some("CEF event queue overflow; browser state may be stale".into());
                // A dropped Find result can leave a search waiting for an
                // identifier that will never arrive. Release every wait so the
                // next query is sent cleanly instead of being deferred forever.
                for session in self.searches.values_mut() {
                    session.awaiting_id = false;
                    session.pending = None;
                }
                for bar in self.finds.values_mut() {
                    bar.awaiting_id = false;
                }
                match self.engine.list_open_tabs() {
                    Ok(open) => {
                        let stale: Vec<u64> = self
                            .shell()
                            .tabs()
                            .iter()
                            .filter(|tab| !tab.is_suspended && !open.contains(&tab.id))
                            .map(|tab| tab.id)
                            .collect();
                        for stale_id in stale {
                            state_removed |= self.browser_closed(stale_id);
                            persist = true;
                        }
                        let awaiting_reset: Vec<u64> = self
                            .shell()
                            .tabs()
                            .iter()
                            .filter(|tab| {
                                !tab.is_suspended
                                    && tab.awaiting_safe_reset
                                    && open.contains(&tab.id)
                            })
                            .map(|tab| tab.id)
                            .collect();
                        for reset_id in awaiting_reset {
                            if let Err(err) = self.engine.send(reset_id, Command::Navigate(BLANK)) {
                                errors.push(format!(
                                    "tab {reset_id}: could not reissue safe reset: {err}"
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        errors.push(format!(
                            "could not reconcile CEF tabs after overflow: {err}"
                        ));
                        let awaiting_reset: Vec<u64> = self
                            .shell()
                            .tabs()
                            .iter()
                            .filter(|tab| !tab.is_suspended && tab.awaiting_safe_reset)
                            .map(|tab| tab.id)
                            .collect();
                        for reset_id in awaiting_reset {
                            if let Err(err) = self.engine.send(reset_id, Command::Navigate(BLANK)) {
                                errors.push(format!(
                                    "tab {reset_id}: could not reissue safe reset: {err}"
                                ));
                            }
                        }
                    }
                }
                continue;
            }
            let Some(tab) = self.session.shell_mut().tab_mut(id) else {
                continue;
            };
            if tab.is_suspended {
                continue;
            }
            match event {
                Event::Closed | Event::DiscardCancelled => {
                    unreachable!("closed events are handled in the first pass")
                }
                Event::FindResult(request, identifier, result) => {
                    let Some(session) = self.searches.get_mut(&id) else {
                        continue;
                    };
                    if request != session.request {
                        continue;
                    }
                    if session.awaiting_id
                        && session
                            .last_id
                            .is_none_or(|last| identifier.wrapping_sub(last) > 0)
                    {
                        session.last_id = Some(identifier);
                        session.awaiting_id = false;
                        if let Some((query, repeat)) = session.pending.take() {
                            self.search(id, &query, repeat)?;
                            continue;
                        }
                        if let Some(bar) = self.finds.get_mut(&id)
                            && bar.awaiting_id
                        {
                            bar.awaiting_id = false;
                            bar.search_id = Some(identifier);
                        }
                    }
                    if let Some(bar) = self.finds.get_mut(&id)
                        && bar.search_id == Some(identifier)
                        && !result.is_empty()
                    {
                        bar.result = result;
                    }
                }
                Event::Blocked => self.notice = Some(crate::ui_state::BLOCKED.into()),
                Event::InvalidNavigation => {
                    tab.url = BLANK.into();
                    tab.awaiting_safe_reset = true;
                    tab.title.clear();
                    tab.is_loading = false;
                    tab.can_go_back = false;
                    tab.can_go_forward = false;
                    self.notice = Some(crate::ui_state::BLOCKED.into());
                    if let Err(err) = self.engine.send(id, Command::Navigate(BLANK)) {
                        errors.push(format!(
                            "tab {id}: could not reset blocked navigation: {err}"
                        ));
                    }
                    persist = true;
                }
                Event::QueueOverflow => {
                    self.notice =
                        Some("CEF event queue overflow; browser state may be stale".into())
                }
                Event::Download { .. } => unreachable!("handled in the first pass"),
                Event::Loading {
                    busy,
                    back,
                    forward,
                } => {
                    tab.is_loading = busy;
                    tab.can_go_back = back;
                    tab.can_go_forward = forward;
                }
                Event::Title(title) => {
                    tab.title = title
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_TAB_TITLE_BYTES / 4)
                        .collect();
                    persist = true;
                }
                Event::Address(url) => {
                    let Ok(address) = normalize_address(&url) else {
                        tab.url = BLANK.into();
                        tab.awaiting_safe_reset = true;
                        tab.title.clear();
                        tab.is_loading = false;
                        tab.can_go_back = false;
                        tab.can_go_forward = false;
                        self.notice = Some(crate::ui_state::BLOCKED.into());
                        if let Err(err) = self.engine.send(id, Command::Navigate(BLANK)) {
                            errors
                                .push(format!("tab {id}: could not reset invalid address: {err}"));
                        }
                        persist = true;
                        continue;
                    };
                    tab.url = address.clone();
                    if address == BLANK {
                        tab.awaiting_safe_reset = false;
                    }
                    visits.push((id, address.clone(), tab.title.clone()));
                    persist = true;
                }
            }
        }

        // Record one history visit per (tab, url) commit. Title-only updates and repeat
        // addresses for the same tab are skipped, and recording failures never fail poll.
        let open_ids: Vec<u64> = self.shell().tabs().iter().map(|tab| tab.id).collect();
        self.recorded.retain(|id, _| open_ids.contains(id));
        if let Some(history) = self.history.as_mut() {
            let now = unix_now();
            for (id, url, title) in visits {
                if !is_web_url(&url) || self.recorded.get(&id) == Some(&url) {
                    continue;
                }
                match history.record_visit(&url, &title, now) {
                    Ok(()) => {
                        self.recorded.insert(id, url);
                    }
                    Err(err) => {
                        // History is best-effort: a failed write must never fail the poll or
                        // drop the remaining visits.
                        eprintln!("tab {id}: could not record visit: {err}");
                    }
                }
            }
        }

        if state_removed {
            if self.shell().tabs().is_empty() {
                let id = self.session.shell_mut().open_tab(BLANK, "New tab");
                if let Err(err) = self.engine.send(id, Command::Open(BLANK)) {
                    self.session.shell_mut().close_tab(id);
                    let shell = self.session.shell_mut();
                    let retry_id = shell.open_tab(BLANK, "Retry");
                    let tab = shell.tab_mut(retry_id).unwrap();
                    tab.is_suspended = true;
                    tab.is_loading = false;
                    errors.push(format!("could not open replacement tab: {err}"));
                }
            } else if let Err(err) = self.focus_active() {
                errors.push(format!("could not focus active tab after close: {err}"));
            }
        }
        if persist && let Err(err) = self.checkpoint() {
            errors.push(format!("could not persist browser state: {err}"));
        }
        if !errors.is_empty() {
            let message = errors.join("; ");
            self.notice = Some(message.clone());
            return Err(message.into());
        }
        if changed && self.is_discarded(self.active().id) {
            self.activate(self.active().id)?;
        }
        self.observe(Instant::now(), &SystemPressure)?;
        Ok(changed)
    }

    pub fn extensions(&self) -> Vec<ExtensionRow<'_>> {
        match &self.session {
            Session::Human(rt) => rt
                .extensions()
                .entries()
                .values()
                .map(ExtensionRow::from)
                .collect(),
            Session::Ephemeral { .. } => vec![],
        }
    }
    fn registry(&mut self) -> Result<&mut ExtensionRegistry> {
        match &mut self.session {
            Session::Human(rt) => Ok(rt.extensions_mut()),
            _ => Err("Extensions disabled in ephemeral sessions".into()),
        }
    }
    pub fn stage_extension(&mut self, id: &str, src: &Path) -> Result<()> {
        self.registry()?.stage_for_review(id, src)?;
        Ok(())
    }
    pub fn approve_extension(&mut self, id: &str, digest: &str) -> Result<()> {
        if self.safe_mode() {
            return Err("Extensions disabled in Safe Mode".into());
        }
        self.registry()?.approve_quarantined_update(id, digest)?;
        Ok(())
    }
    pub fn reject_extension(&mut self, id: &str) -> Result<()> {
        self.block(id, true)
    }
    pub fn revoke_extension(&mut self, id: &str) -> Result<()> {
        self.block(id, false)
    }
    fn block(&mut self, id: &str, pending: bool) -> Result<()> {
        let reg = self.registry()?;
        let e = reg.entries().get(id).ok_or("Unknown extension")?.clone();
        if !matches!(
            (&e.state, pending),
            (InstallState::Active, false)
                | (InstallState::QuarantinedPendingHumanApproval(_), true)
        ) {
            return Err("Invalid extension decision".into());
        }
        reg.block_extension(id, &e.state, &e.sha256_digest)?;
        Ok(())
    }
    pub fn download(&mut self, filename: &str, source: &str, body: impl Read) -> Result<()> {
        let dir = self.launch().plan.user_data_dir.join("Downloads");
        self.downloads.save(&dir, filename, source, body)
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.engine.shutdown()?;
        match self.session {
            Session::Human(rt) => rt.shutdown_cleanly()?,
            Session::Ephemeral { launch, dir, .. } => {
                drop(launch);
                dir.close()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cef_host::{Command, Event};
    use std::{collections::VecDeque, io};

    #[derive(Default)]
    struct ScriptedEngine {
        events: VecDeque<(u64, Event)>,
        open: Vec<u64>,
        hosts: std::collections::HashMap<u64, String>,
        levels: std::collections::HashMap<String, i8>,
        fail_navigate: bool,
        downloading: bool,
        hold_discard: bool,
        pending: Option<u64>,
        download_checks: std::cell::Cell<usize>,
        find_commands: Vec<(u64, String)>,
        requests: usize,
        storage: std::path::PathBuf,
        opened_in: Vec<(u64, std::path::PathBuf)>,
    }

    impl BrowserEngineAdapter for ScriptedEngine {
        fn send_find(&mut self, tab: u64, command: Command<'_>, request: u64) -> io::Result<()> {
            let query = match command {
                Command::Find(q) | Command::RepeatFind(q, _) => q,
                Command::StopFinding => "",
                _ => unreachable!(),
            };
            self.find_commands.push((request, query.into()));
            self.send(tab, command)
        }
        fn zoom(&self, tab: u64) -> f64 {
            f64::from(*self.levels.get(&self.hosts[&tab]).unwrap_or(&0))
        }
        fn pending_download(&self, _: u64) -> bool {
            self.download_checks.set(self.download_checks.get() + 1);
            self.downloading
        }
        fn start(&mut self, launch: &PreparedCefLaunch) -> io::Result<()> {
            self.storage = launch.plan.user_data_dir.canonicalize()?;
            Ok(())
        }

        fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()> {
            if let Command::Open(url) | Command::Navigate(url) = command {
                self.hosts.insert(
                    tab,
                    url::Url::parse(url)
                        .unwrap()
                        .host_str()
                        .unwrap_or_default()
                        .into(),
                );
            }
            match command {
                Command::Zoom(level) => {
                    self.levels.insert(self.hosts[&tab].clone(), level);
                }
                Command::Open(url) => {
                    self.opened_in.push((tab, self.storage.clone()));
                    if !self.open.contains(&tab) {
                        self.open.push(tab);
                    }
                    self.events.push_back((tab, Event::Address(url.into())));
                }
                Command::Navigate(url) => {
                    if self.fail_navigate {
                        return Err(io::Error::other("scripted navigation failure"));
                    }
                    self.events.push_back((tab, Event::Address(url.into())));
                }
                Command::Close | Command::Discard => {
                    self.requests += 1;
                    if matches!(command, Command::Discard) && self.hold_discard {
                        self.pending = Some(tab);
                        return Ok(());
                    }
                    self.open.retain(|open_tab| *open_tab != tab);
                    self.events.push_back((tab, Event::Closed));
                }
                _ => {}
            }
            Ok(())
        }

        fn drain(&mut self) -> Vec<(u64, Event)> {
            if self.downloading
                && let Some(id) = self.pending.take()
            {
                self.events.push_back((id, Event::DiscardCancelled));
            }
            self.events.drain(..).collect()
        }

        fn list_open_tabs(&mut self) -> io::Result<Vec<u64>> {
            Ok(self.open.clone())
        }

        fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn page_commands_are_bounded_and_scoped_to_live_tabs() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let first = app.open_tab("https://example.com/a").unwrap();
        app.control(Command::Zoom(5)).unwrap();
        assert!(app.control(Command::Zoom(6)).is_err());
        assert!(app.control(Command::Zoom(-4)).is_err());
        assert!(app.control(Command::Find(&"x".repeat(257))).is_err());
        assert!(app.control(Command::RepeatFind("a\nb", true)).is_err());
        let second = app.open_tab("https://example.com/b").unwrap();
        assert_eq!(app.active_zoom(), 5.0);
        app.control(Command::Zoom(2)).unwrap();
        app.activate(first).unwrap();
        assert_eq!(app.active_zoom(), 2.0);
        app.control(Command::Navigate("https://other.example/"))
            .unwrap();
        assert_eq!(app.active_zoom(), 0.0);
        app.control(Command::Zoom(-2)).unwrap();
        app.activate(second).unwrap();
        assert_eq!(app.active_zoom(), 2.0);
        app.activate(first).unwrap();
        assert_eq!(app.active_zoom(), -2.0);
        app.shutdown().unwrap();
    }

    #[test]
    fn find_recovers_without_first_callback_and_survives_rollover() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let tab = app.open_tab(BLANK).unwrap();
        let deliver = |app: &mut Controller<ScriptedEngine>, request, id, label: &str| {
            app.engine
                .events
                .push_back((tab, Event::FindResult(request, id, label.into())));
            app.poll().unwrap();
        };
        app.finds.entry(tab).or_default().edit(Some("a"));
        app.control(Command::Find("a")).unwrap();
        let old = app.engine.find_commands[0].0;
        app.control(Command::Find("ab")).unwrap();
        app.finds.remove(&tab);
        app.control(Command::StopFinding).unwrap();
        assert_eq!(app.engine.find_commands[1].1, "");
        app.finds.entry(tab).or_default().edit(Some("b"));
        app.control(Command::Find("b")).unwrap();
        assert_eq!(app.engine.find_commands[2].1, "b");
        let current = app.engine.find_commands[2].0;
        deliver(&mut app, old, 17, "1/9");
        assert!(app.finds[&tab].result.is_empty());
        deliver(&mut app, current, i32::MAX, "1/2");
        assert_eq!(app.finds[&tab].result, "1/2");
        assert_eq!(app.engine.find_commands.len(), 3);
        app.control(Command::RepeatFind("b", true)).unwrap();
        let next = app.engine.find_commands[3].0;
        deliver(&mut app, next, i32::MIN, "2/2");
        assert_eq!(app.finds[&tab].result, "2/2");
        app.shutdown().unwrap();
    }

    #[test]
    fn find_overflow_releases_pending_search() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let tab = app.open_tab(BLANK).unwrap();
        app.finds.entry(tab).or_default().edit(Some("a"));
        app.control(Command::Find("a")).unwrap();
        let old = app.engine.find_commands[0].0;
        // A second edit while the first result is outstanding is deferred.
        app.control(Command::Find("ab")).unwrap();
        assert_eq!(app.engine.find_commands.len(), 1);
        app.engine.events.push_back((0, Event::QueueOverflow));
        app.poll().unwrap();
        assert!(app.searches[&tab].pending.is_none());
        assert!(!app.searches[&tab].awaiting_id);
        assert!(
            app.notice
                .as_deref()
                .is_some_and(|note| note.contains("overflow"))
        );
        // The released search dispatches immediately instead of staying blocked.
        app.finds.get_mut(&tab).unwrap().edit(Some("b"));
        app.control(Command::Find("ab")).unwrap();
        assert_eq!(app.engine.find_commands.len(), 2);
        assert_eq!(app.engine.find_commands[1].1, "ab");
        let current = app.engine.find_commands[1].0;
        assert_ne!(old, current);
        app.engine
            .events
            .push_back((tab, Event::FindResult(current, 4, "1/2".into())));
        app.poll().unwrap();
        assert_eq!(app.finds[&tab].result, "1/2");
        app.shutdown().unwrap();
    }

    #[test]
    fn closing_tab_mid_find_does_not_block_reopened_search() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let first = app.open_tab(BLANK).unwrap();
        app.finds.entry(first).or_default().edit(Some("a"));
        app.control(Command::Find("a")).unwrap();
        let old = app.engine.find_commands[0].0;
        app.close(first).unwrap();
        app.poll().unwrap();
        assert!(!app.searches.contains_key(&first));
        let second = app.open_tab(BLANK).unwrap();
        app.finds.entry(second).or_default().edit(Some("b"));
        app.control(Command::Find("b")).unwrap();
        let current = app.engine.find_commands[1].0;
        app.engine
            .events
            .push_back((first, Event::FindResult(old, 8, "1/8".into())));
        app.engine
            .events
            .push_back((second, Event::FindResult(current, 1, "1/1".into())));
        app.poll().unwrap();
        assert_eq!(app.finds[&second].result, "1/1");
        app.shutdown().unwrap();
    }

    #[test]
    fn delayed_find_results_across_edits_and_reopen() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let first = app.open_tab(BLANK).unwrap();
        let deliver = |app: &mut Controller<ScriptedEngine>, id, label: &str| {
            app.engine.events.push_back((
                first,
                Event::FindResult(app.searches[&first].request, id, label.into()),
            ));
            app.poll().unwrap();
        };
        app.finds.entry(first).or_default().edit(Some("a"));
        app.control(Command::Find("a")).unwrap();
        app.finds.get_mut(&first).unwrap().edit(Some("b"));
        app.control(Command::Find("ab")).unwrap();
        deliver(&mut app, 41, "1/9");
        assert!(app.finds[&first].result.is_empty());
        deliver(&mut app, 42, "");
        deliver(&mut app, 41, "2/9");
        assert!(app.finds[&first].result.is_empty());
        deliver(&mut app, 42, "1/2");
        assert_eq!(app.finds[&first].result, "1/2");
        app.finds.remove(&first);
        app.control(Command::StopFinding).unwrap();
        app.finds.entry(first).or_default().edit(Some("ab"));
        app.control(Command::Find("ab")).unwrap();
        deliver(&mut app, 42, "2/2");
        assert!(app.finds[&first].result.is_empty());
        deliver(&mut app, 47, "1/3");
        assert_eq!(app.finds[&first].result, "1/3");
        app.close(first).unwrap();
        app.poll().unwrap();
        assert!(!app.finds.contains_key(&first));
        assert!(!app.searches.contains_key(&first));
        app.shutdown().unwrap();
    }

    #[test]
    fn discard_waits_for_close_and_restores_in_original_profile() {
        let root = tempfile::tempdir().unwrap();
        let mut partitions = std::collections::HashSet::new();
        for kind in [ProfileKind::Human, ProfileKind::Ephemeral] {
            let mut app =
                Controller::boot(root.path(), kind, false, ScriptedEngine::default()).unwrap();
            let id = app.open_tab("https://example.org/path").unwrap();
            let (opened_id, storage) = app.engine.opened_in.last().unwrap().clone();
            assert_eq!(opened_id, id);
            assert!(partitions.insert(storage.clone()), "profiles share storage");
            let tab = app.session.shell_mut().tab_mut(id).unwrap();
            tab.title = "Keep me".into();
            tab.is_loading = false;
            let original = tab.clone();
            let active = app.open_tab(BLANK).unwrap();
            let mut snapshot =
                app.lifecycle
                    .snapshot(&original, active, Instant::now(), false, false, false);
            snapshot.idle_seconds = 4000;
            // Only the test supplies complete observations.
            snapshot.protections = Default::default();
            app.lifecycle.enabled = false;
            app.apply_discard(snapshot, MemoryPressure::Critical, Instant::now())
                .unwrap();
            assert!(app.engine.open.contains(&id));
            app.lifecycle.enabled = true;
            app.engine.downloading = true;
            app.apply_discard(snapshot, MemoryPressure::Critical, Instant::now())
                .unwrap();
            assert!(app.engine.open.contains(&id));
            app.engine.downloading = false;
            app.apply_discard(snapshot, MemoryPressure::Critical, Instant::now())
                .unwrap();
            assert!(!app.engine.open.contains(&id));
            assert!(!app.is_discarded(id));
            app.poll().unwrap();
            assert!(app.is_discarded(id));
            assert_eq!(app.active().id, active);
            app.activate(id).unwrap();
            assert!(!app.is_discarded(id));
            assert!(app.engine.open.contains(&id));
            assert_eq!(app.active().id, id);
            assert_eq!(app.active().title, original.title);
            assert_eq!(app.active().url, original.url);
            let opens: Vec<_> = app
                .engine
                .opened_in
                .iter()
                .filter(|(tab, _)| *tab == id)
                .cloned()
                .collect();
            assert_eq!(opens, [(id, storage.clone()), (id, storage)]);
            app.shutdown().unwrap();
        }
    }

    struct Critical;
    impl Pressure for Critical {
        fn read(&self) -> Option<MemoryPressure> {
            Some(MemoryPressure::Critical)
        }
    }

    fn candidate(root: &std::path::Path) -> (Controller<ScriptedEngine>, u64, Instant) {
        let mut app =
            Controller::boot(root, ProfileKind::Human, false, ScriptedEngine::default()).unwrap();
        let id = app.open_tab("https://example.org/").unwrap();
        app.open_tab(BLANK).unwrap();
        app.session.shell_mut().tab_mut(id).unwrap().is_loading = false;
        app.lifecycle = Lifecycle::new(true);
        app.lifecycle.observed_inactive = true;
        let now = Instant::now();
        app.observe(now, &Critical).unwrap();
        (app, id, now + std::time::Duration::from_secs(4000))
    }

    #[test]
    fn download_alone_blocks_discard() {
        let root = tempfile::tempdir().unwrap();
        let (mut app, id, now) = candidate(root.path());
        app.engine.downloading = true;
        app.engine.download_checks.set(0);
        app.observe(now, &Critical).unwrap();
        // The snapshot alone must veto, before the final bridge recheck.
        assert_eq!(app.engine.download_checks.get(), app.shell().tabs().len());
        assert_eq!(app.engine.requests, 0);
        assert!(app.engine.open.contains(&id));
        app.engine.downloading = false;
        app.observe(now + std::time::Duration::from_secs(6), &Critical)
            .unwrap();
        assert_eq!(app.engine.requests, 1);
    }

    #[test]
    fn download_during_discard_cancels_and_allows_retry() {
        let root = tempfile::tempdir().unwrap();
        let (mut app, id, now) = candidate(root.path());
        app.engine.hold_discard = true;
        app.observe(now, &Critical).unwrap();
        assert_eq!(app.engine.requests, 1);
        app.engine.downloading = true;
        app.poll().unwrap();
        assert!(app.lifecycle.closing.is_none());
        assert!(app.engine.downloading && app.engine.open.contains(&id));
        assert!(!app.is_discarded(id));
        app.engine.downloading = false;
        app.observe(now + std::time::Duration::from_secs(6), &Critical)
            .unwrap();
        assert_eq!(app.engine.requests, 2);
    }

    #[test]
    fn late_ack_preserves_discarded_tab() {
        let root = tempfile::tempdir().unwrap();
        let (mut app, id, now) = candidate(root.path());
        let original = app
            .shell()
            .tabs()
            .iter()
            .find(|t| t.id == id)
            .unwrap()
            .clone();
        app.engine.hold_discard = true;
        app.observe(now, &Critical).unwrap();
        app.observe(now + std::time::Duration::from_secs(10), &Critical)
            .unwrap();
        assert!(app.lifecycle.wedged.contains(&id));
        app.observe(now + std::time::Duration::from_secs(20), &Critical)
            .unwrap();
        assert_eq!(app.engine.requests, 1);
        assert_eq!(app.engine.pending.take(), Some(id));
        app.engine.open.retain(|tab| *tab != id);
        app.engine.events.push_back((id, Event::Closed));
        app.poll().unwrap();
        assert!(app.is_discarded(id));
        app.activate(id).unwrap();
        assert_eq!(app.active().id, id);
        assert_eq!(app.active().url, original.url);
        assert_eq!(app.active().title, original.title);
        assert_eq!(app.engine.opened_in.last().unwrap().1, app.engine.storage);
    }

    #[test]
    fn pending_user_close_coalesces_across_timeout() {
        let root = tempfile::tempdir().unwrap();
        let (mut app, id, now) = candidate(root.path());
        app.engine.hold_discard = true;
        app.observe(now, &Critical).unwrap();
        app.close(id).unwrap();
        app.observe(now + std::time::Duration::from_secs(10), &Critical)
            .unwrap();
        app.close(id).unwrap();
        assert_eq!(app.engine.requests, 1);
        assert_eq!(app.engine.pending.take(), Some(id));
        app.engine.open.retain(|tab| *tab != id);
        app.engine.events.push_back((id, Event::Closed));
        app.poll().unwrap();
        assert!(!app.shell().tabs().iter().any(|tab| tab.id == id));
    }

    #[test]
    fn restore_refuses_unsafe_or_invalid_urls() {
        let root = tempfile::tempdir().unwrap();
        let (mut app, id, now) = candidate(root.path());
        app.observe(now, &Critical).unwrap();
        app.poll().unwrap();
        assert!(app.is_discarded(id));
        let opens = app.engine.opened_in.len();
        for url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/plain,x",
            "https://[",
        ] {
            app.session.shell_mut().tab_mut(id).unwrap().url = url.into();
            assert!(app.activate(id).is_err(), "{url}");
            assert!(app.is_discarded(id));
            assert_eq!(app.engine.opened_in.len(), opens);
        }
    }

    #[test]
    fn pending_review_alone_blocks_discard() {
        let root = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        std::fs::write(
            src.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"Example","version":"1","permissions":["storage"]}"#,
        )
        .unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        app.stage_extension("example", src.path()).unwrap();
        let digest = app.extensions()[0].digest.to_owned();
        let id = app.active().id;
        app.open_tab(BLANK).unwrap();
        app.session.shell_mut().tab_mut(id).unwrap().is_loading = false;
        app.lifecycle = Lifecycle::new(true);
        app.lifecycle.observed_inactive = true;
        let now = Instant::now();
        app.observe(now, &Critical).unwrap();
        app.observe(now + std::time::Duration::from_secs(4000), &Critical)
            .unwrap();
        assert!(app.engine.open.contains(&id));
        assert_eq!(app.engine.requests, 0);
        assert_eq!(app.extensions()[0].status, "quarantined");
        assert_eq!(app.extensions()[0].digest, digest);
        app.shutdown().unwrap();
    }

    #[test]
    fn rejected_committed_address_clears_displayed_url_and_resets_tab() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        app.navigate("https://example.com/previous").unwrap();
        let id = app.active().id;
        app.engine
            .events
            .push_back((id, Event::Address("javascript:alert(1)".into())));

        app.poll().unwrap();

        assert_eq!(app.active().url, BLANK);
        assert_eq!(app.notice.as_deref(), Some(crate::ui_state::BLOCKED));
        app.shutdown().unwrap();
    }

    #[test]
    fn overflow_reissues_a_pending_reset_until_blank_commits() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let id = app.active().id;
        app.engine.events.push_back((id, Event::InvalidNavigation));
        app.engine.events.push_back((0, Event::QueueOverflow));

        app.poll().unwrap();
        assert!(app.active().awaiting_safe_reset);
        app.poll().unwrap();
        assert!(!app.active().awaiting_safe_reset);
        app.shutdown().unwrap();
    }

    #[test]
    fn overflow_reconciliation_keeps_suspended_tabs_without_native_browsers() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let suspended_id = app.session.shell_mut().open_tab(BLANK, "Suspended");
        let suspended = app.session.shell_mut().tab_mut(suspended_id).unwrap();
        suspended.is_suspended = true;
        suspended.is_loading = false;
        app.engine.events.push_back((0, Event::QueueOverflow));

        app.poll().unwrap();

        assert!(
            app.shell()
                .tabs()
                .iter()
                .any(|tab| tab.id == suspended_id && tab.is_suspended)
        );
        app.shutdown().unwrap();
    }

    #[test]
    fn completed_download_survives_close_in_same_batch() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let id = app.active().id;
        let path = root.path().join("partial");
        std::fs::write(&path, b"download").unwrap();
        app.engine.events.push_back((
            id,
            Event::Download {
                name: "valid.txt".into(),
                source: "https://example.com/file".into(),
                file: std::fs::File::open(path).unwrap(),
            },
        ));
        app.engine.events.push_back((id, Event::Closed));
        app.poll().unwrap();
        assert_eq!(app.downloads.notices().count(), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn secondary_event_errors_do_not_drop_later_closed_events() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Human,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        let first = app.active().id;
        let second = app.open_tab("https://example.com/second").unwrap();
        let third = app.open_tab("https://example.com/third").unwrap();
        let download_file = root.path().join("partial");
        std::fs::write(&download_file, b"download").unwrap();
        app.engine.fail_navigate = true;
        app.engine
            .events
            .push_back((first, Event::InvalidNavigation));
        app.engine.events.push_back((
            first,
            Event::Download {
                name: "../escape".into(),
                source: "https://example.com/file".into(),
                file: std::fs::File::open(download_file).unwrap(),
            },
        ));
        app.engine.events.push_back((second, Event::Closed));
        app.engine.events.push_back((third, Event::Closed));

        let result = app.poll();

        assert!(result.is_err());
        assert!(
            app.shell()
                .tabs()
                .iter()
                .all(|tab| tab.id != second && tab.id != third)
        );
        assert!(app.shell().tabs().iter().any(|tab| tab.id == first));
        app.shutdown().unwrap();
    }

    fn human(root: &std::path::Path) -> Controller<ScriptedEngine> {
        Controller::boot(root, ProfileKind::Human, false, ScriptedEngine::default()).unwrap()
    }

    fn ephemeral(root: &std::path::Path) -> Controller<ScriptedEngine> {
        Controller::boot(
            root,
            ProfileKind::Ephemeral,
            false,
            ScriptedEngine::default(),
        )
        .unwrap()
    }

    fn visit_count(app: &Controller<ScriptedEngine>, url: &str) -> u64 {
        app.history
            .as_ref()
            .unwrap()
            .list_recent(100)
            .into_iter()
            .find(|visit| visit.url == url)
            .map(|visit| visit.visit_count)
            .unwrap_or(0)
    }

    #[test]
    fn history_records_web_visit_on_commit() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        assert_eq!(app.history.as_ref().unwrap().len(), 1);
        assert_eq!(visit_count(&app, "https://example.com/a"), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn history_dedupes_repeat_commit_same_url() {
        // Mutation proof: dropping the per-tab dedupe makes visit_count 2.
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let id = app.open_tab("https://example.com/a").unwrap();
        app.engine
            .events
            .push_back((id, Event::Address("https://example.com/a".into())));
        app.poll().unwrap();
        assert_eq!(app.history.as_ref().unwrap().len(), 1);
        assert_eq!(visit_count(&app, "https://example.com/a"), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn history_dedupes_title_only_updates() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let id = app.open_tab("https://example.com/a").unwrap();
        app.engine
            .events
            .push_back((id, Event::Title("A page".into())));
        app.poll().unwrap();
        assert_eq!(visit_count(&app, "https://example.com/a"), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn history_records_new_url_in_same_tab() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        app.navigate("https://example.com/b").unwrap();
        assert_eq!(app.history.as_ref().unwrap().len(), 2);
        assert_eq!(visit_count(&app, "https://example.com/a"), 1);
        assert_eq!(visit_count(&app, "https://example.com/b"), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn history_skips_blank_and_about_pages() {
        // Mutation proof: removing the web-URL gate records `about:blank`.
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let id = app.active().id;
        app.engine
            .events
            .push_back((id, Event::Address(BLANK.into())));
        app.open_tab(BLANK).unwrap();
        assert!(app.history.as_ref().unwrap().is_empty());
        app.shutdown().unwrap();
    }

    #[test]
    fn history_counts_one_visit_per_tab_for_the_same_url() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        app.open_tab("https://example.com/a").unwrap();
        assert_eq!(visit_count(&app, "https://example.com/a"), 2);
        app.shutdown().unwrap();
    }

    #[test]
    fn history_skips_suspended_tabs() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let id = app
            .session
            .shell_mut()
            .open_tab("https://example.com/a", "Suspended");
        app.session.shell_mut().tab_mut(id).unwrap().is_suspended = true;
        app.engine
            .events
            .push_back((id, Event::Address("https://example.com/a".into())));
        app.poll().unwrap();
        assert!(app.history.as_ref().unwrap().is_empty());
        app.shutdown().unwrap();
    }

    #[test]
    fn human_history_survives_reboot() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        app.shutdown().unwrap();

        let app = human(root.path());
        let history = app.history.as_ref().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history.list_recent(10)[0].url, "https://example.com/a");
        app.shutdown().unwrap();
    }

    #[test]
    fn ephemeral_profile_writes_no_stores_to_disk() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Ephemeral,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        assert!(app.history.as_ref().unwrap().path().is_none());
        assert!(app.bookmarks.is_none());
        assert!(app.settings_store.as_ref().unwrap().is_ephemeral());
        app.open_tab("https://example.com/a").unwrap();
        // Ephemeral history is memory-only and deliberately records nothing.
        assert!(app.history.as_ref().unwrap().is_empty());
        assert_eq!(visit_count(&app, "https://example.com/a"), 0);
        for name in ["history.json", "bookmarks.json", "settings.json"] {
            assert!(!app.engine.storage.join(name).exists(), "{name} written");
        }
        app.shutdown().unwrap();
    }

    #[test]
    fn open_stores_tolerates_unreadable_profile_dir() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let (history, bookmarks, settings) = open_stores(ProfileKind::Human, &file);
        assert!(history.is_none());
        assert!(bookmarks.is_none());
        assert!(settings.is_none());
    }

    #[test]
    fn ephemeral_open_stores_are_memory_only() {
        let root = tempfile::tempdir().unwrap();
        let (history, bookmarks, settings) = open_stores(ProfileKind::Ephemeral, root.path());
        assert!(history.unwrap().path().is_none());
        assert!(bookmarks.is_none());
        assert!(settings.unwrap().is_ephemeral());
    }

    #[test]
    fn toggle_bookmark_adds_then_removes() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        assert!(!app.is_bookmarked());
        assert!(app.toggle_bookmark().unwrap());
        assert!(app.is_bookmarked());
        assert_eq!(app.bookmarks.as_ref().unwrap().len(), 1);
        assert!(!app.toggle_bookmark().unwrap());
        assert!(!app.is_bookmarked());
        assert!(app.bookmarks.as_ref().unwrap().is_empty());
        app.shutdown().unwrap();
    }

    #[test]
    fn toggle_bookmark_ignores_non_web_pages() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        assert_eq!(app.active().url, BLANK);
        assert!(!app.toggle_bookmark().unwrap());
        assert!(app.bookmarks.as_ref().unwrap().is_empty());
        app.shutdown().unwrap();
    }

    #[test]
    fn toggle_bookmark_without_store_is_a_noop() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Ephemeral,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        app.open_tab("https://example.com/a").unwrap();
        assert!(!app.toggle_bookmark().unwrap());
        assert!(!app.is_bookmarked());
        app.shutdown().unwrap();
    }

    #[test]
    fn bookmarks_survive_reboot() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/a").unwrap();
        assert!(app.toggle_bookmark().unwrap());
        app.shutdown().unwrap();

        let app = human(root.path());
        assert_eq!(app.bookmarks.as_ref().unwrap().len(), 1);
        app.shutdown().unwrap();
    }

    #[test]
    fn suggestions_include_history() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let id = app.open_tab("https://example.com/rust").unwrap();
        app.engine
            .events
            .push_back((id, Event::Title("Rust docs".into())));
        app.poll().unwrap();
        let suggestions = app.suggestions("rust");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].url, "https://example.com/rust");
        assert_eq!(suggestions[0].kind, crate::suggest::SuggestionKind::History);
        app.shutdown().unwrap();
    }

    #[test]
    fn suggestions_prefer_bookmarks_over_history() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.open_tab("https://example.com/rust").unwrap();
        assert!(app.toggle_bookmark().unwrap());
        let suggestions = app.suggestions("rust");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(
            suggestions[0].kind,
            crate::suggest::SuggestionKind::Bookmark
        );
        app.shutdown().unwrap();
    }

    #[test]
    fn suggestions_are_capped() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        {
            let store = app.bookmarks.as_mut().unwrap();
            for index in 0..(MAX_SUGGESTIONS + 4) {
                store
                    .add(&format!("https://example.com/{index}"), "Example", "")
                    .unwrap();
            }
        }
        assert_eq!(app.suggestions("example").len(), MAX_SUGGESTIONS);
        app.shutdown().unwrap();
    }

    #[test]
    fn suggestions_are_empty_without_stores() {
        let root = tempfile::tempdir().unwrap();
        let mut app = Controller::boot(
            root.path(),
            ProfileKind::Ephemeral,
            false,
            ScriptedEngine::default(),
        )
        .unwrap();
        app.open_tab("https://example.com/rust").unwrap();
        assert!(app.suggestions("rust").is_empty());
        app.shutdown().unwrap();
    }

    #[test]
    fn settings_default_for_a_fresh_profile() {
        let root = tempfile::tempdir().unwrap();
        let app = human(root.path());
        assert_eq!(app.settings(), Settings::default());
        app.shutdown().unwrap();
    }

    #[test]
    fn settings_survive_reboot() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.settings_store
            .as_mut()
            .unwrap()
            .update(|settings| settings.homepage = "https://example.com/home".into())
            .unwrap();
        app.shutdown().unwrap();

        let app = human(root.path());
        assert_eq!(app.settings().homepage, "https://example.com/home");
        app.shutdown().unwrap();
    }

    #[test]
    fn update_settings_writes_through_the_store() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        app.update_settings(|settings| settings.do_not_track = false)
            .unwrap();
        assert!(!app.settings().do_not_track);
        app.shutdown().unwrap();
    }

    #[test]
    fn update_settings_reports_validation_and_keeps_the_old_value() {
        let root = tempfile::tempdir().unwrap();
        let mut app = human(root.path());
        let error = app
            .update_settings(|settings| settings.homepage = "javascript:alert(1)".into())
            .unwrap_err();
        assert!(error.contains("invalid homepage"));
        assert_eq!(app.settings().homepage, Settings::default().homepage);
        app.shutdown().unwrap();
    }

    #[test]
    fn update_settings_stays_in_memory_for_an_ephemeral_profile() {
        let root = tempfile::tempdir().unwrap();
        let mut app = ephemeral(root.path());
        assert!(app.settings_ephemeral());
        app.update_settings(|settings| settings.tab_governor_enabled = true)
            .unwrap();
        assert!(app.settings().tab_governor_enabled);
        app.shutdown().unwrap();
    }
}
