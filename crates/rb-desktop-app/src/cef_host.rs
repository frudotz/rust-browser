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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FindResult {
    pub identifier: i32,
    pub count: i32,
    pub ordinal: i32,
    pub final_update: bool,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Default)]
struct FindSlots(HashMap<u64, FindSlot>);

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Default)]
struct FindSlot {
    request: Option<u64>,
    // Inclusive while receiving incremental updates, advanced on a new request.
    minimum_id: Option<i32>,
    received: bool,
    pending: Option<FindResult>,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl FindSlots {
    fn begin(&mut self, tab: u64, request: Option<u64>) {
        let slot = self.0.entry(tab).or_default();
        if slot.received {
            slot.minimum_id = slot.minimum_id.map(|id| id.wrapping_add(1));
        }
        slot.received = false;
        slot.request = request;
        slot.pending = None;
    }

    fn update(&mut self, tab: u64, result: FindResult) {
        let Some(slot) = self.0.get_mut(&tab) else {
            return;
        };
        if slot
            .minimum_id
            .is_some_and(|id| result.identifier.wrapping_sub(id) < 0)
        {
            return;
        }
        slot.minimum_id = Some(result.identifier);
        slot.received = true;
        if slot.request.is_some() {
            slot.pending = Some(result);
        }
    }

    fn drain(&mut self) -> Vec<(u64, u64, FindResult)> {
        self.0
            .iter_mut()
            .filter_map(|(&tab, slot)| Some((tab, slot.request?, slot.pending.take()?)))
            .collect()
    }

    fn close(&mut self, tab: u64) {
        self.0.remove(&tab);
    }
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
    fn drain_find(&mut self) -> Vec<(u64, u64, FindResult)> {
        Vec::new()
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
fn enqueue_event(events: &mut Vec<(u64, Event)>, tab: u64, event: Event) -> bool {
    let update_kind = |event: &Event| match event {
        Event::Address(url) if url != "about:blank" => Some(0),
        Event::Address(_) => None,
        Event::Title(_) => Some(1),
        Event::Loading { .. } => Some(2),
        _ => None,
    };
    let mut overflowed = false;
    if let Some(kind) = update_kind(&event) {
        if let Some(index) = events
            .iter()
            .position(|(id, queued)| *id == tab && update_kind(queued) == Some(kind))
        {
            events.remove(index);
            overflowed = true;
        }
        if events.len() >= MAX_PENDING_EVENTS - 1 {
            if let Some(index) = events
                .iter()
                .position(|(_, queued)| update_kind(queued).is_some())
            {
                events.remove(index);
                overflowed = true;
            } else {
                return false;
            }
        }
    } else if events.len() >= MAX_PENDING_EVENTS - 1
        && let Some(index) = events
            .iter()
            .position(|(_, queued)| update_kind(queued).is_some())
    {
        events.remove(index);
        overflowed = true;
    } else if update_kind(&event).is_none() && events.len() >= MAX_PENDING_EVENTS - 1 {
        overflowed = true;
    }
    events.push((tab, event));
    !overflowed
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn drain_events(events: &mut Vec<(u64, Event)>, overflowed: bool) -> Vec<(u64, Event)> {
    let mut drained = std::mem::take(events);
    if overflowed {
        drained.push((0, Event::QueueOverflow));
    }
    drained
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_blank_queue_preserves_order() {
        let mut events = Vec::new();
        let mut overflow = false;
        for tab in 0..1025 {
            overflow |= !enqueue_event(&mut events, tab, Event::Address("about:blank".into()));
        }
        overflow |= !enqueue_event(&mut events, 7, Event::Closed);
        overflow |= !enqueue_event(
            &mut events,
            8,
            Event::Download {
                name: "file".into(),
                source: "url".into(),
                file: tempfile::tempfile().unwrap(),
            },
        );
        let mut drained = drain_events(&mut events, overflow).into_iter();
        for tab in 0..1025 {
            assert!(
                matches!(drained.next(), Some((id, Event::Address(url))) if id == tab && url == "about:blank")
            );
        }
        assert!(matches!(drained.next(), Some((7, Event::Closed))));
        assert!(matches!(drained.next(), Some((8, Event::Download { .. }))));
        assert!(matches!(drained.next(), Some((0, Event::QueueOverflow))));
        assert!(drained.next().is_none());
    }

    fn result(identifier: i32) -> FindResult {
        FindResult {
            identifier,
            count: identifier,
            ordinal: identifier / 2,
            final_update: identifier % 2 == 0,
        }
    }

    #[test]
    fn find_latest_wins_in_both_orders() {
        for order in [[5, 6], [6, 5]] {
            let mut slots = FindSlots::default();
            slots.begin(7, Some(1));
            slots.update(7, result(5));
            slots.begin(7, Some(2));
            for id in order.into_iter().cycle().take(4096) {
                slots.update(7, result(id));
            }
            assert_eq!(slots.0.len(), 1);
            assert_eq!(slots.drain(), vec![(7, 2, result(6))]);
            slots.update(7, result(5));
            assert!(slots.drain().is_empty());
            slots.update(7, result(i32::MAX));
            slots.update(7, result(i32::MIN));
            slots.update(7, result(i32::MAX));
            assert_eq!(slots.drain(), vec![(7, 2, result(i32::MIN))]);
        }
    }

    #[test]
    fn find_restart_rejects_unread_and_replayed_results() {
        let mut slots = FindSlots::default();
        slots.begin(7, Some(1));
        slots.update(7, result(5));
        slots.begin(7, None);
        slots.begin(7, Some(2));
        slots.update(7, result(5));
        assert!(slots.drain().is_empty());
        slots.update(
            7,
            FindResult {
                final_update: false,
                ..result(6)
            },
        );
        slots.update(7, result(6));
        assert_eq!(slots.drain(), vec![(7, 2, result(6))]);
    }

    #[test]
    fn find_close_clears_slot() {
        let mut slots = FindSlots::default();
        slots.begin(7, Some(1));
        slots.update(7, result(5));
        slots.close(7);
        slots.update(7, result(6));
        assert!(slots.0.is_empty());
    }

    #[test]
    fn native_event_queue_preserves_closed_behind_update_overflow() {
        let mut events = Vec::new();
        let mut overflowed = false;
        for index in 0..MAX_PENDING_EVENTS * 2 {
            overflowed |= !enqueue_event(
                &mut events,
                index as u64 + 1,
                Event::Title(index.to_string()),
            );
            overflowed |= !enqueue_event(
                &mut events,
                index as u64 + 1,
                Event::Address(index.to_string()),
            );
            overflowed |= !enqueue_event(
                &mut events,
                index as u64 + 1,
                Event::Loading {
                    busy: index % 2 == 0,
                    back: false,
                    forward: false,
                },
            );
        }
        overflowed |= !enqueue_event(&mut events, 1, Event::Closed);
        let drained = drain_events(&mut events, overflowed);
        assert!(
            drained
                .iter()
                .any(|(id, event)| *id == 1 && matches!(event, Event::Closed))
        );
        assert!(matches!(drained.last(), Some((0, Event::QueueOverflow))));
        assert!(events.is_empty());
    }

    #[test]
    fn native_event_queue_never_evicts_blank_reset_confirmation() {
        let mut events = Vec::new();
        let mut overflowed = false;
        for index in 0..MAX_PENDING_EVENTS {
            overflowed |= !enqueue_event(
                &mut events,
                index as u64 + 1,
                Event::Title(index.to_string()),
            );
        }
        overflowed |= !enqueue_event(&mut events, 1, Event::Address("about:blank".into()));
        for index in 0..MAX_PENDING_EVENTS {
            overflowed |= !enqueue_event(
                &mut events,
                index as u64 + 1,
                Event::Title(format!("replacement-{index}")),
            );
        }

        let drained = drain_events(&mut events, overflowed);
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
        static FIND_SLOTS: RefCell<FindSlots> = RefCell::new(FindSlots::default());
        static EVENTS: RefCell<Vec<(u64,Event)>> = const { RefCell::new(Vec::new()) };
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
        EVENTS.with_borrow_mut(|events| {
            if !enqueue_event(events, tab, event) {
                EVENT_OVERFLOW.set(true);
            }
        });
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_allowed(url: *const c_char) -> i32 {
        i32::from(normalize_address(&unsafe { text(url, MAX_EVENT_TEXT_BYTES + 1) }).is_ok())
    }
    #[unsafe(no_mangle)]
    extern "C" fn rb_find_result(
        tab: u64,
        identifier: i32,
        count: i32,
        ordinal: i32,
        final_update: i32,
    ) {
        FIND_SLOTS.with_borrow_mut(|slots| {
            slots.update(
                tab,
                FindResult {
                    identifier,
                    count,
                    ordinal,
                    final_update: final_update != 0,
                },
            )
        });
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
                FIND_SLOTS.with_borrow_mut(|slots| slots.close(tab));
                Event::Closed
            }
            4 => Event::Blocked,
            5 => Event::InvalidNavigation,
            6 => Event::DiscardCancelled,
            _ => Event::Blocked,
        };
        push_event(tab, event);
    }
    #[test]
    fn native_close_removes_find_state_before_poll() {
        FIND_SLOTS.with_borrow_mut(|slots| slots.begin(7, Some(1)));
        rb_find_result(7, 6, 12, 3, 1);
        rb_find_result(7, 5, 99, 4, 0);
        assert!(EVENTS.with_borrow(Vec::is_empty));
        assert_eq!(
            FIND_SLOTS.with_borrow_mut(FindSlots::drain),
            vec![(
                7,
                1,
                FindResult {
                    identifier: 6,
                    count: 12,
                    ordinal: 3,
                    final_update: true,
                }
            )]
        );
        rb_find_result(7, 6, 12, 4, 1);
        // SAFETY: Closed has no text payload.
        unsafe { rb_event(7, 3, std::ptr::null(), 0) };
        assert!(FIND_SLOTS.with_borrow(|slots| slots.0.is_empty()));
        assert!(matches!(EVENTS.take().as_slice(), [(7, Event::Closed)]));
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
            // CEF may call back synchronously. Invalidate unread results before dispatch.
            let active = !matches!(command, Command::StopFinding);
            FIND_SLOTS.with_borrow_mut(|slots| slots.begin(tab, active.then_some(request)));
            self.send(tab, command)
        }
        fn drain_find(&mut self) -> Vec<(u64, u64, FindResult)> {
            FIND_SLOTS.with_borrow_mut(FindSlots::drain)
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
            FIND_SLOTS.take();
            EVENTS.take();
            EVENT_OVERFLOW.set(false);
            Ok(())
        }
    }
}
