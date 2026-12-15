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
    Discard,
    Back,
    Forward,
    Reload,
    Stop,
    Find(&'a str),
    RepeatFind(&'a str, bool),
    StopFinding,
    Zoom(i8),
}

pub enum Event {
    Address(String),
    Title(String),
    FindResult(u64, i32, String),
    Loading {
        busy: bool,
        back: bool,
        forward: bool,
    },
    Closed,
    DiscardCancelled,
    Blocked,
    InvalidNavigation,
    QueueOverflow,
    Download {
        name: String,
        source: String,
        file: std::fs::File,
    },
}

pub trait BrowserEngineAdapter {
    fn start(&mut self, launch: &PreparedCefLaunch) -> io::Result<()>;
    fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()>;
    fn send_find(&mut self, tab: u64, command: Command<'_>, _request: u64) -> io::Result<()> {
        self.send(tab, command)
    }
    fn zoom(&self, _tab: u64) -> f64 {
        0.0
    }
    fn pending_download(&self, _tab: u64) -> bool {
        true
    }
    fn drain(&mut self) -> Vec<(u64, Event)>;
    fn list_open_tabs(&mut self) -> io::Result<Vec<u64>> {
        Err(io::Error::other("authoritative tab listing unavailable"))
    }
    fn shutdown(&mut self) -> io::Result<()>;
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
const MAX_PENDING_EVENTS: usize = 1024;
#[cfg(all(feature = "gpui-window", target_os = "macos"))]
const MAX_EVENT_TEXT_BYTES: usize = 4096;

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Default)]
struct PendingEvents {
    events: Vec<(u64, Event)>,
    // Position of the single pending Find result for each (tab, request), so a
    // new result replaces the old one in place instead of scanning the queue.
    finds: HashMap<(u64, u64), usize>,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn update_kind(event: &Event) -> Option<u8> {
    match event {
        Event::Address(url) if url != "about:blank" => Some(0),
        Event::Address(_) => None,
        Event::Title(_) => Some(1),
        Event::Loading { .. } => Some(2),
        _ => None,
    }
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl PendingEvents {
    fn remove_at(&mut self, index: usize) {
        self.events.remove(index);
        self.finds.retain(|_, position| {
            if *position == index {
                return false;
            }
            if *position > index {
                *position -= 1;
            }
            true
        });
    }

    // Free one slot without losing lifecycle events: coalescable updates go
    // first, then a pending Find result. Blank-channel resets and closes stay.
    fn evict_one(&mut self) -> bool {
        if let Some(index) = self
            .events
            .iter()
            .position(|(_, queued)| update_kind(queued).is_some())
        {
            self.remove_at(index);
            return true;
        }
        if let Some(index) = self
            .events
            .iter()
            .position(|(_, queued)| matches!(queued, Event::FindResult(..)))
        {
            self.remove_at(index);
            return true;
        }
        false
    }
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn enqueue_event(queue: &mut PendingEvents, tab: u64, event: Event) -> bool {
    // Keep exactly one pending result per (tab, request). CEF reports progress
    // with ever-changing identifiers, so the identifier must not defeat this.
    if let Event::FindResult(request, _, label) = &event {
        let request = *request;
        if let Some(&index) = queue.finds.get(&(tab, request))
            && let Some((_, Event::FindResult(_, _, queued))) = queue.events.get_mut(index)
        {
            if !label.is_empty() {
                queued.clone_from(label);
            }
            return true;
        }
        if queue.events.len() >= MAX_PENDING_EVENTS {
            // Never grow the queue past the cap for Find results. Lifecycle
            // events keep priority; only this result is lost and the caller
            // raises a single recovery signal.
            return false;
        }
        queue.finds.insert((tab, request), queue.events.len());
        queue.events.push((tab, event));
        return true;
    }
    let mut overflowed = false;
    if let Some(kind) = update_kind(&event) {
        if let Some(index) = queue
            .events
            .iter()
            .position(|(id, queued)| *id == tab && update_kind(queued) == Some(kind))
        {
            queue.remove_at(index);
            overflowed = true;
        }
        if queue.events.len() >= MAX_PENDING_EVENTS {
            if !queue.evict_one() {
                return false;
            }
            overflowed = true;
        }
    } else if queue.events.len() >= MAX_PENDING_EVENTS {
        if !queue.evict_one() {
            return false;
        }
        overflowed = true;
    }
    queue.events.push((tab, event));
    !overflowed
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn drain_events(queue: &mut PendingEvents, overflowed: bool) -> Vec<(u64, Event)> {
    queue.finds.clear();
    let mut drained = std::mem::take(&mut queue.events);
    if overflowed {
        drained.push((0, Event::QueueOverflow));
    }
    drained
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(request: u64, id: i32, label: &str) -> Event {
        Event::FindResult(request, id, label.into())
    }

    #[test]
    fn find_updates_coalesce_to_one_entry_per_tab_and_search() {
        let mut queue = PendingEvents::default();
        for (tab, id, label) in [(1, 5, ""), (1, 6, "1/2"), (2, 5, "1/3"), (1, 5, "1/9")] {
            assert!(enqueue_event(&mut queue, tab, find(1, id, label)));
        }
        assert!(enqueue_event(&mut queue, 1, find(2, 5, "1/4")));
        assert_eq!(queue.events.len(), 3);
        assert!(matches!(&queue.events[0], (1, Event::FindResult(1, _, label)) if label == "1/9"));
    }

    #[test]
    fn find_burst_is_bounded_and_reports_a_single_overflow() {
        let mut queue = PendingEvents::default();
        for index in 0..MAX_PENDING_EVENTS / 2 {
            assert!(enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Title(format!("t{index}"))
            ));
        }
        // 4096 distinct identifiers for one (tab, search) must collapse into a
        // single pending entry instead of filling the queue.
        let mut overflowed = false;
        for id in 0..4096 {
            overflowed |= !enqueue_event(&mut queue, 7, find(3, id, "1/4096"));
        }
        assert!(!overflowed);
        assert_eq!(
            queue
                .events
                .iter()
                .filter(|(_, event)| matches!(event, Event::FindResult(..)))
                .count(),
            1
        );
        assert!(queue.events.len() < MAX_PENDING_EVENTS);
        // A flood of distinct searches still never grows past the cap.
        overflowed = false;
        for request in 0..4096 {
            overflowed |= !enqueue_event(&mut queue, 1, find(request, 1, "1/1"));
        }
        assert!(overflowed);
        assert_eq!(queue.events.len(), MAX_PENDING_EVENTS);
        // Lifecycle events survive at the cap by evicting a queued update.
        let _ = enqueue_event(&mut queue, 1, Event::Closed);
        assert_eq!(queue.events.len(), MAX_PENDING_EVENTS);
        let drained = drain_events(&mut queue, overflowed);
        assert_eq!(
            drained
                .iter()
                .filter(|(_, event)| matches!(event, Event::QueueOverflow))
                .count(),
            1
        );
        assert!(
            drained
                .iter()
                .any(|(id, event)| *id == 1 && matches!(event, Event::Closed))
        );
        assert!(queue.events.is_empty());
    }

    #[test]
    fn native_event_queue_preserves_closed_behind_update_overflow() {
        let mut queue = PendingEvents::default();
        let mut overflowed = false;
        for index in 0..MAX_PENDING_EVENTS * 2 {
            overflowed |= !enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Title(index.to_string()),
            );
            overflowed |= !enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Address(index.to_string()),
            );
            overflowed |= !enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Loading {
                    busy: index % 2 == 0,
                    back: false,
                    forward: false,
                },
            );
        }
        overflowed |= !enqueue_event(&mut queue, 1, Event::Closed);
        let drained = drain_events(&mut queue, overflowed);
        assert!(
            drained
                .iter()
                .any(|(id, event)| *id == 1 && matches!(event, Event::Closed))
        );
        assert!(matches!(drained.last(), Some((0, Event::QueueOverflow))));
        assert!(queue.events.is_empty());
    }

    #[test]
    fn native_event_queue_never_evicts_blank_reset_confirmation() {
        let mut queue = PendingEvents::default();
        let mut overflowed = false;
        for index in 0..MAX_PENDING_EVENTS {
            overflowed |= !enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Title(index.to_string()),
            );
        }
        overflowed |= !enqueue_event(&mut queue, 1, Event::Address("about:blank".into()));
        for index in 0..MAX_PENDING_EVENTS {
            overflowed |= !enqueue_event(
                &mut queue,
                index as u64 + 1,
                Event::Title(format!("replacement-{index}")),
            );
        }

        let drained = drain_events(&mut queue, overflowed);
        assert!(drained.iter().any(|(id, event)| {
            *id == 1 && matches!(event, Event::Address(url) if url == "about:blank")
        }));
    }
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
            Command::Close | Command::Discard => {
                self.history.remove(&tab);
                self.events.push((tab, Event::Closed));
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
    fn list_open_tabs(&mut self) -> io::Result<Vec<u64>> {
        Ok(self.history.keys().copied().collect())
    }
    fn shutdown(&mut self) -> io::Result<()> {
        *self = Self::default();
        Ok(())
    }
}

#[cfg(all(feature = "gpui-window", target_os = "macos"))]
pub(crate) mod native {
    use super::*;
    use crate::ui_state::normalize_address;
    use std::{
        cell::RefCell,
        ffi::{CStr, CString, c_char},
        path::PathBuf,
        rc::Rc,
    };

    // The CEF UI thread is the GPUI main thread. Queue callbacks separately because
    // CEF may invoke them synchronously inside a command while the view is borrowed.
    thread_local! {
        static FIND_REQUESTS: RefCell<HashMap<u64, u64>> = RefCell::new(HashMap::new());
        static EVENTS: RefCell<PendingEvents> = const {
            RefCell::new(PendingEvents {
                events: Vec::new(),
                finds: HashMap::new(),
            })
        };
        static EVENT_OVERFLOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static STAGING: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }
    unsafe extern "C" {
        fn rb_pending_download(tab: u64) -> i32;
        fn rb_terminating() -> i32;
        fn rb_start(
            argc: i32,
            argv: *mut *mut c_char,
            cache: *const c_char,
            temp: *const c_char,
            port: i32,
            user: *const c_char,
            pass: *const c_char,
        ) -> i32;
        fn rb_zoom(id: u64) -> f64;
        fn rb_command(id: u64, op: i32, url: *const c_char, level: i32) -> i32;
        fn rb_shutdown() -> i32;
        fn rb_list_open_tabs(out: *mut u64, capacity: usize) -> usize;
    }
    // All C strings are borrowed from the bridge for the duration of a callback.
    unsafe fn text(ptr: *const c_char, max_bytes: usize) -> String {
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        String::from_utf8_lossy(&bytes[..bytes.len().min(max_bytes)]).into_owned()
    }
    fn push_event(tab: u64, event: Event) {
        let queued = EVENTS.try_with(|events| {
            events
                .try_borrow_mut()
                .is_ok_and(|mut queue| enqueue_event(&mut queue, tab, event))
        });
        if !matches!(queued, Ok(true)) {
            let _ = EVENT_OVERFLOW.try_with(|flag| flag.set(true));
        }
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_allowed(url: *const c_char) -> i32 {
        i32::from(normalize_address(&unsafe { text(url, MAX_EVENT_TEXT_BYTES + 1) }).is_ok())
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_event(tab: u64, kind: i32, value: *const c_char, flags: i32) {
        let event = match kind {
            0 => Event::Address(unsafe { text(value, rb_storage::session::MAX_TAB_URL_BYTES + 1) }),
            1 => Event::Title(unsafe { text(value, rb_storage::session::MAX_TAB_TITLE_BYTES) }),
            2 => Event::Loading {
                busy: flags & 1 != 0,
                back: flags & 2 != 0,
                forward: flags & 4 != 0,
            },
            3 => {
                FIND_REQUESTS.with_borrow_mut(|requests| requests.remove(&tab));
                Event::Closed
            }
            4 => Event::Blocked,
            5 => Event::InvalidNavigation,
            6 => Event::DiscardCancelled,
            7 if !value.is_null() => {
                let Some(request) =
                    FIND_REQUESTS.with_borrow(|requests| requests.get(&tab).copied())
                else {
                    return;
                };
                Event::FindResult(request, flags, unsafe { text(value, 32) })
            }
            _ => return,
        };
        push_event(tab, event);
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_download(tab: u64, id: u32, name: *const c_char, url: *const c_char) {
        let Some(path) = STAGING.with_borrow(|dir| dir.as_ref().map(|p| p.join(id.to_string())))
        else {
            return;
        };
        let event = match std::fs::File::open(&path) {
            Ok(file) => Event::Download {
                name: unsafe { text(name, MAX_EVENT_TEXT_BYTES) },
                source: unsafe { text(url, MAX_EVENT_TEXT_BYTES + 1) },
                file,
            },
            Err(_) => Event::Blocked,
        };
        let _ = std::fs::remove_file(path);
        push_event(tab, event);
    }

    pub(crate) struct CefRuntimeAdapter {
        staging: Option<tempfile::TempDir>,
        smoke: bool,
        _main_thread: std::marker::PhantomData<Rc<()>>,
    }
    impl CefRuntimeAdapter {
        pub(crate) fn new(smoke: bool) -> io::Result<Self> {
            Ok(Self {
                staging: None,
                smoke,
                _main_thread: Default::default(),
            })
        }
    }
    fn success(ok: i32) -> io::Result<()> {
        if ok == 1 {
            Ok(())
        } else {
            Err(io::Error::other("CEF operation failed"))
        }
    }
    impl BrowserEngineAdapter for CefRuntimeAdapter {
        fn start(&mut self, launch: &PreparedCefLaunch) -> io::Result<()> {
            let plan = &launch.plan;
            let mut args = vec![CString::new(
                std::env::current_exe()?.as_os_str().as_encoded_bytes(),
            )?];
            for arg in &plan.args {
                args.push(CString::new(arg.as_bytes())?);
            }
            if self.smoke {
                // Only for the isolated throwaway native fixture. Never read a personal
                // Chromium Keychain item in an automated test.
                args.push(CString::new("--use-mock-keychain")?);
                args.push(CString::new("--disable-background-networking")?);
            }
            // Prevent Chrome from restoring persisted extensions outside the registry.
            if plan.verified_extension_dirs.is_empty() {
                args.push(CString::new("--disable-extensions")?);
            } else if let Some(dirs) = plan
                .args
                .iter()
                .find_map(|s| s.strip_prefix("--load-extension="))
            {
                args.push(CString::new(format!("--disable-extensions-except={dirs}"))?);
            }
            let argc = args.len() as i32;
            let mut ptrs: Vec<_> = args.iter_mut().map(|s| s.as_ptr().cast_mut()).collect();
            ptrs.push(std::ptr::null_mut());
            let cache = CString::new(plan.user_data_dir.as_os_str().as_encoded_bytes())?;
            let staging = if plan.profile_kind == rb_core::profile::ProfileKind::Ephemeral {
                let path = plan
                    .user_data_dir
                    .parent()
                    .ok_or_else(|| io::Error::other("ephemeral profile has no session parent"))?
                    .join("downloads");
                crate::ephemeral::verify_private_directory(&path)?;
                path
            } else {
                let dir = tempfile::tempdir()?;
                let path = dir.path().to_path_buf();
                self.staging = Some(dir);
                path
            };
            let temp = CString::new(staging.as_os_str().as_encoded_bytes())?;
            #[cfg(feature = "download-survival")]
            if self.smoke {
                println!("RB_STAGING {}", staging.display());
            }
            STAGING.set(Some(staging));
            let (port, user, pass) = launch
                .bound_proxy()
                .map(|proxy| {
                    let cred = proxy.credentials();
                    (proxy.addr().port(), cred.username(), cred.password())
                })
                .unwrap_or_default();
            let user = CString::new(user)?;
            let pass = CString::new(pass)?;
            // The bridge copies proxy credentials and CEF consumes argv during initialization.
            success(unsafe {
                rb_start(
                    argc,
                    ptrs.as_mut_ptr(),
                    cache.as_ptr(),
                    temp.as_ptr(),
                    port.into(),
                    user.as_ptr(),
                    pass.as_ptr(),
                )
            })
        }
        fn send(&mut self, tab: u64, command: Command<'_>) -> io::Result<()> {
            let (op, url) = match command {
                Command::Open(url) => (0, url),
                Command::Navigate(url) => (1, url),
                Command::Focus => (2, ""),
                Command::Close => (3, ""),
                Command::Discard => (8, ""),
                Command::Back => (4, ""),
                Command::Forward => (5, ""),
                Command::Reload => (6, ""),
                Command::Stop => (7, ""),
                Command::Find(query) => (9, query),
                Command::RepeatFind(query, true) => (10, query),
                Command::RepeatFind(query, false) => (11, query),
                Command::StopFinding => (12, ""),
                Command::Zoom(_) => (13, ""),
            };
            let level = if let Command::Zoom(level) = command {
                i32::from(level)
            } else {
                0
            };
            let url = CString::new(url)?;
            success(unsafe { rb_command(tab, op, url.as_ptr(), level) })
        }
        fn send_find(&mut self, tab: u64, command: Command<'_>, request: u64) -> io::Result<()> {
            // Chromium suppresses aborted sessions in FindTabHelper. Stamp callbacks
            // before queueing so already delivered replies cannot cross a restart.
            FIND_REQUESTS.with_borrow_mut(|requests| {
                if matches!(command, Command::StopFinding) {
                    requests.remove(&tab);
                } else {
                    requests.insert(tab, request);
                }
            });
            self.send(tab, command)
        }
        fn zoom(&self, tab: u64) -> f64 {
            unsafe { rb_zoom(tab) }
        }
        fn pending_download(&self, tab: u64) -> bool {
            // SAFETY: Called on the CEF UI thread with a scalar ID. The bridge checks membership.
            unsafe { rb_pending_download(tab) != 0 }
        }
        fn drain(&mut self) -> Vec<(u64, Event)> {
            if unsafe { rb_terminating() } != 0 {
                return Vec::new();
            }
            let overflowed = EVENT_OVERFLOW.replace(false);
            crate::blocking::report_errors();
            EVENTS.with_borrow_mut(|events| drain_events(events, overflowed))
        }
        fn list_open_tabs(&mut self) -> io::Result<Vec<u64>> {
            let count = unsafe { rb_list_open_tabs(std::ptr::null_mut(), 0) };
            let mut ids = vec![0; count];
            let written = unsafe { rb_list_open_tabs(ids.as_mut_ptr(), ids.len()) };
            ids.truncate(written);
            Ok(ids)
        }
        fn shutdown(&mut self) -> io::Result<()> {
            success(unsafe { rb_shutdown() })?;
            STAGING.set(None);
            self.staging.take();
            FIND_REQUESTS.take();
            EVENTS.take();
            EVENT_OVERFLOW.set(false);
            Ok(())
        }
    }
}
