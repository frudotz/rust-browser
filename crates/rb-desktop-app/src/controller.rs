use crate::Result;
use crate::cef_host::{BrowserEngineAdapter, Command, Event};
use crate::downloads::DownloadManager;
use crate::ephemeral::EphemeralSessionDir;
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

/// Owns the engine until shutdown, keeping its launch lease or ephemeral proxy alive.
pub struct Controller<E: BrowserEngineAdapter> {
    engine: E,
    session: Session,
    pub notice: Option<String>,
    pub downloads: DownloadManager,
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
        if let Err(err) = engine.start(session.launch()) {
            session.launch().cleanup()?;
            return Err(err.into());
        }
        let mut app = Self {
            session,
            engine,
            notice: None,
            downloads: DownloadManager::default(),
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
        self.session.shell_mut().activate_tab(id);
        self.poll()?;
        Ok(())
    }
    fn focus_active(&mut self) -> Result<()> {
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
        // A page may cancel a native close. Keep it until CEF acknowledges closure.
        self.engine.send(id, Command::Close)?;
        self.poll()?;
        Ok(())
    }
    fn remove(&mut self, id: u64) -> Result<()> {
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
    pub fn control(&mut self, command: Command<'_>) -> Result<()> {
        self.poll()?;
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
            Command::Back | Command::Forward | Command::Stop | Command::Reload => {}
            _ => return Err("Invalid navigation control".into()),
        }
        self.engine.send(self.active().id, command)?;
        self.poll()?;
        Ok(())
    }

    fn checkpoint(&self) -> Result<()> {
        if let Session::Human(rt) = &self.session {
            rt.persist_open_tabs()?;
        }
        Ok(())
    }

    pub fn poll(&mut self) -> Result<bool> {
        let events = self.engine.drain();
        let changed = !events.is_empty();
        let mut persist = false;
        for (id, event) in events {
            if let Event::QueueOverflow = &event {
                self.notice = Some("CEF event queue overflow; browser state may be stale".into());
                if let Ok(open) = self.engine.list_open_tabs() {
                    let stale: Vec<u64> = self
                        .shell()
                        .tabs()
                        .iter()
                        .filter(|tab| !open.contains(&tab.id))
                        .map(|tab| tab.id)
                        .collect();
                    for id in stale {
                        self.session.shell_mut().close_tab(id);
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
                Event::Closed => {
                    let _ = self.remove(id);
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
                    self.engine.send(id, Command::Navigate(BLANK))?;
                    persist = true;
                }
                Event::QueueOverflow => {
                    self.notice =
                        Some("CEF event queue overflow; browser state may be stale".into())
                }
                Event::Download { name, source, file } => self.download(&name, &source, file)?,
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
                        self.engine.send(id, Command::Navigate(BLANK))?;
                        persist = true;
                        continue;
                    };
                    tab.url = address.clone();
                    if address == BLANK {
                        tab.awaiting_safe_reset = false;
                    }
                    if address != BLANK
                        && let Session::Human(rt) = &self.session
                    {
                        rt.browsing_state().record_visit(&address, "")?;
                    }
                    persist = true;
                }
            }
        }
        if persist {
            self.checkpoint()?;
        }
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
    struct ScriptedEngine(VecDeque<(u64, Event)>);

    impl BrowserEngineAdapter for ScriptedEngine {
        fn start(&mut self, _: &PreparedCefLaunch) -> io::Result<()> {
            Ok(())
        }

        fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()> {
            if let Command::Open(url) | Command::Navigate(url) = command {
                self.0.push_back((tab, Event::Address(url.into())));
            }
            Ok(())
        }

        fn drain(&mut self) -> Vec<(u64, Event)> {
            self.0.drain(..).collect()
        }

        fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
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
            .0
            .push_back((id, Event::Address("javascript:alert(1)".into())));

        app.poll().unwrap();

        assert_eq!(app.active().url, BLANK);
        assert_eq!(app.notice.as_deref(), Some(crate::ui_state::BLOCKED));
        app.shutdown().unwrap();
    }
}
