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
    Blocked,
    Download {
        name: String,
        source: String,
        file: std::fs::File,
    },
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
        static EVENTS: RefCell<Vec<(u64,Event)>> = const { RefCell::new(Vec::new()) };
        static STAGING: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }
    unsafe extern "C" {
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
        fn rb_command(id: u64, op: i32, url: *const c_char) -> i32;
        fn rb_shutdown() -> i32;
    }
    // All C strings are borrowed from the bridge for the duration of a callback.
    unsafe fn text(ptr: *const c_char) -> String {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_allowed(url: *const c_char) -> i32 {
        i32::from(normalize_address(&unsafe { text(url) }).is_ok())
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_event(tab: u64, kind: i32, value: *const c_char, flags: i32) {
        let event = match kind {
            0 => Event::Address(unsafe { text(value) }),
            1 => Event::Title(unsafe { text(value) }),
            2 => Event::Loading {
                busy: flags & 1 != 0,
                back: flags & 2 != 0,
                forward: flags & 4 != 0,
            },
            3 => Event::Closed,
            _ => Event::Blocked,
        };
        EVENTS.with_borrow_mut(|events| events.push((tab, event)));
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn rb_download(tab: u64, id: u32, name: *const c_char, url: *const c_char) {
        let Some(path) = STAGING.with_borrow(|dir| dir.as_ref().map(|p| p.join(id.to_string())))
        else {
            return;
        };
        let event = match std::fs::File::open(&path) {
            Ok(file) => Event::Download {
                name: unsafe { text(name) },
                source: unsafe { text(url) },
                file,
            },
            Err(_) => Event::Blocked,
        };
        let _ = std::fs::remove_file(path);
        EVENTS.with_borrow_mut(|events| events.push((tab, event)));
    }

    pub(crate) struct CefRuntimeAdapter {
        staging: tempfile::TempDir,
        smoke: bool,
        _main_thread: std::marker::PhantomData<Rc<()>>,
    }
    impl CefRuntimeAdapter {
        pub(crate) fn new(smoke: bool) -> io::Result<Self> {
            Ok(Self {
                staging: tempfile::tempdir()?,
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
            let temp = CString::new(self.staging.path().as_os_str().as_encoded_bytes())?;
            STAGING.set(Some(self.staging.path().into()));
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
                Command::Back => (4, ""),
                Command::Forward => (5, ""),
                Command::Reload => (6, ""),
                Command::Stop => (7, ""),
            };
            let url = CString::new(url)?;
            success(unsafe { rb_command(tab, op, url.as_ptr()) })
        }
        fn drain(&mut self) -> Vec<(u64, Event)> {
            if unsafe { rb_terminating() } != 0 {
                return Vec::new();
            }
            EVENTS.take()
        }
        fn shutdown(&mut self) -> io::Result<()> {
            success(unsafe { rb_shutdown() })?;
            STAGING.set(None);
            EVENTS.take();
            Ok(())
        }
    }
}
