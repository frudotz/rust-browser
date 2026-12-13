//! Engine boundary. History belongs to the engine, including redirects and in-page links.
use rb_desktop::launch::PreparedCefLaunch;
use std::collections::HashMap;
use std::io;

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Open(&'a str),
    Navigate(&'a str),
    Focus,
    Close,
    Back,
    Forward,
    Reload,
    Stop,
}

pub enum Event {
    Address(String),
    Title(String),
    Loading {
        busy: bool,
        back: bool,
        forward: bool,
    },
    Closed,
}

pub trait BrowserEngineAdapter {
    fn start(&mut self, launch: &PreparedCefLaunch) -> io::Result<()>;
    fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()>;
    fn drain(&mut self) -> Vec<(u64, Event)>;
    fn shutdown(&mut self) -> io::Result<()>;
}

#[derive(Default)]
struct History {
    entries: Vec<String>,
    cursor: usize,
}

/// No network or renderer. Commands produce the same event types as CEF callbacks.
#[derive(Default)]
pub struct MockEngineAdapter {
    history: HashMap<u64, History>,
    events: Vec<(u64, Event)>,
}

impl BrowserEngineAdapter for MockEngineAdapter {
    fn start(&mut self, _: &PreparedCefLaunch) -> io::Result<()> {
        Ok(())
    }

    fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()> {
        if matches!(command, Command::Open(_)) {
            self.history.insert(tab, History::default());
        }
        let h = self
            .history
            .get_mut(&tab)
            .ok_or_else(|| io::Error::other("No browser for tab"))?;
        match command {
            Command::Open(url) | Command::Navigate(url) => {
                h.entries.truncate(h.cursor + 1);
                h.entries.push(url.into());
                h.cursor = h.entries.len() - 1;
            }
            Command::Back if h.cursor > 0 => h.cursor -= 1,
            Command::Forward if h.cursor + 1 < h.entries.len() => h.cursor += 1,
            Command::Reload | Command::Stop => {}
            Command::Close => {
                self.history.remove(&tab);
                return Ok(());
            }
            _ => return Ok(()),
        }
        let loading = |busy| Event::Loading {
            busy,
            back: h.cursor > 0,
            forward: h.cursor + 1 < h.entries.len(),
        };
        if !matches!(command, Command::Stop) {
            self.events.push((tab, loading(true)));
            self.events
                .push((tab, Event::Address(h.entries[h.cursor].clone())));
            self.events.push((tab, Event::Title("Mock page".into())));
        }
        self.events.push((tab, loading(false)));
        Ok(())
    }
    fn drain(&mut self) -> Vec<(u64, Event)> {
        std::mem::take(&mut self.events)
    }
    fn shutdown(&mut self) -> io::Result<()> {
        *self = Self::default();
        Ok(())
    }
}
