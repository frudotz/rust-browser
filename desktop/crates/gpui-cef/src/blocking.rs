//! Opt-in subresource blocking for the CEF backends (macOS and Windows).
//!
//! A port of `crates/rb-desktop-app/src/blocking.rs` and the matching glue in
//! its C++ bridge, reusing the permissive `rb-net-proxy` adblock engine.
//! Default OFF: enabled only by `RB_CEF_FILTER_LIST=<adblock-format list>`.
//! TODO: a user setting (enabled flag + list path) feeding [`initialize`],
//! with the environment variable still winning, as in the reference.
//!
//! Invariants kept from the reference:
//! * The engine is built once, before CEF starts its IO thread, and is never
//!   reloaded; only CEF's IO thread matches against it.
//! * Main-frame navigations are never blocked (resource types 0 and 19, and
//!   navigations of a main frame); WebSocket is matched only by URL scheme.
//! * Opaque initiators (`""` / `"null"`) are matched with an empty source,
//!   and only after walking the frame ancestry to a web main frame without
//!   crossing a privileged scheme (design option B: every URL read is charged
//!   to a process-wide budget of 32 reads per second; over budget => allow).
//! * Fail closed in the sense of the reference: any error, panic, bad UTF-8 or
//!   oversized input leaves the request ALLOWED and is counted, never blocks.
//! * The list file is read without blocking on FIFOs, regular files only,
//!   bounded in size and line count; a bad list disables filtering.

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use rb_net_proxy::filter::ContentFilter;

const READ_LIMIT: usize = 32;
const MAX_URL: usize = 16384;
const MAX_ORIGIN: usize = 2048;
const MAX_FRAMES: u32 = 64;

/// Charge each ancestor URL read separately. A process-wide window bounds
/// bursts spread over many frames without retaining frame identities.
#[derive(Default)]
struct FrameReads {
    timestamps: [Option<Instant>; READ_LIMIT],
    oldest: usize,
}

impl FrameReads {
    fn permit(&mut self, now: Instant) -> bool {
        let slot = &mut self.timestamps[self.oldest];
        if slot.is_some_and(|then| now.duration_since(then) < Duration::from_secs(1)) {
            return false;
        }
        *slot = Some(now);
        self.oldest = (self.oldest + 1) % READ_LIMIT;
        true
    }
}

fn permit_frame_read() -> bool {
    static READS: OnceLock<Mutex<FrameReads>> = OnceLock::new();
    READS
        .get_or_init(Default::default)
        .try_lock()
        .is_ok_and(|mut reads| reads.permit(Instant::now()))
}

static FILTER: OnceLock<ContentFilter> = OnceLock::new();
static BLOCKED: AtomicU64 = AtomicU64::new(0);
static ALLOWED: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);

/// Reads `RB_CEF_FILTER_LIST` and builds the engine. Call once, before
/// `cef::initialize`. Any failure leaves filtering off.
pub(crate) fn initialize() {
    initialize_from(std::env::var_os("RB_CEF_FILTER_LIST").map(Into::into));
}

fn initialize_from(path: Option<std::path::PathBuf>) {
    let Some(path) = path else {
        return;
    };
    match catch_unwind(|| load_list(&path)) {
        Ok(Some(filter)) => {
            let _ = FILTER.set(filter);
            log::info!("gpui-cef: content filter enabled from {}", path.display());
        }
        _ => log::warn!("gpui-cef: content filter initialization failed, continuing without"),
    }
}

pub(crate) fn enabled() -> bool {
    FILTER.get().is_some()
}

/// `(blocked, allowed)` once enabled.
#[allow(dead_code)]
pub(crate) fn counts() -> Option<(u64, u64)> {
    FILTER
        .get()
        .map(|_| (BLOCKED.load(Relaxed), ALLOWED.load(Relaxed)))
}

/// Drain from a non-IO thread so logging cannot stall network callbacks.
#[allow(dead_code)]
pub(crate) fn report_errors() {
    let errors = ERRORS.swap(0, Relaxed);
    if errors != 0 {
        log::warn!("gpui-cef: content filter allowed {errors} requests after errors");
    }
}

/// Only trusted lists. Input limits do not bound engine construction time.
fn load_list(path: &std::path::Path) -> Option<ContentFilter> {
    use std::io::Read;
    const MAX: u64 = 8 * 1024 * 1024;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Opening a FIFO without a writer must not block forever.
        options.custom_flags(if cfg!(target_os = "macos") { 0x4 } else { 0x800 });
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut rules = String::new();
    if file.take(MAX + 1).read_to_string(&mut rules).ok()? > MAX as usize
        || rules.lines().count() > 200_000
        || rules.trim().is_empty()
    {
        return None;
    }
    Some(ContentFilter::from_rules(rules.lines()))
}

/// CEF 158 `cef_resource_type_t` numbering. 0 is the main frame and 19 the
/// navigation preload main frame: never blocked.
fn decide(
    filter: &ContentFilter,
    url: &str,
    origin: &str,
    kind: i32,
    method: &str,
) -> Result<bool, ()> {
    if matches!(kind, 0 | 19) {
        return Ok(false);
    }
    let web = |s: &str| s.starts_with("https://") || s.starts_with("http://");
    // The caller verified web ancestry for opaque initiators; adblock treats
    // an empty source as third-party with no source hostname.
    let origin = match origin {
        "" | "null" => "",
        other => other,
    };
    if !origin.is_empty() && !web(origin) {
        return Ok(false);
    }
    let ty = if url.starts_with("ws://") || url.starts_with("wss://") {
        "websocket"
    } else if !web(url) {
        return Ok(false);
    } else {
        match kind {
            1 | 20 => "subdocument",
            2 => "stylesheet",
            3 | 9 | 10 | 15 => "script",
            4 | 12 => "image",
            5 => "font",
            7 | 17 => "object",
            8 => "media",
            13 => "xhr",
            14 => "ping",
            16 => "csp_report",
            _ => "other",
        }
    };
    filter
        .try_is_blocked(url, origin, ty, method)
        .map_err(|_| ())
}

fn guarded(check: impl FnOnce() -> Result<bool, ()>) -> bool {
    let block = match catch_unwind(AssertUnwindSafe(check)) {
        Ok(Ok(value)) => value,
        _ => {
            ERRORS.fetch_add(1, Relaxed);
            false
        }
    };
    if block { &BLOCKED } else { &ALLOWED }.fetch_add(1, Relaxed);
    block
}

/// What the ancestry walk needs from a frame; implemented for `cef::Frame`.
pub(crate) trait FrameLike: Sized {
    fn is_main(&self) -> bool;
    /// Copies the whole URL, which is why each call is charged to the budget.
    fn url(&self) -> String;
    fn parent(&self) -> Option<Self>;
}

/// An opaque initiator carries no site. Walk the frame chain without
/// borrowing a parent URL as the request source; reject privileged schemes
/// anywhere in the chain and require a web main frame.
fn opaque_web_frame<F: FrameLike>(frame: &F, permit: &mut impl FnMut() -> bool) -> bool {
    let mut current: Option<F> = None;
    for depth in 0..MAX_FRAMES {
        let node = current.as_ref().unwrap_or(frame);
        if !permit() {
            return false;
        }
        let url = node.url();
        let starts = |scheme: &str| url.starts_with(scheme);
        let web = starts("https://") || starts("http://");
        let child =
            web || url.is_empty() || starts("about:") || starts("data:") || starts("blob:");
        if node.is_main() {
            return web;
        }
        if !child || depth + 1 >= MAX_FRAMES {
            return false;
        }
        match node.parent() {
            Some(parent) => current = Some(parent),
            None => return false,
        }
    }
    false
}

/// The full decision for one request, from already-extracted values.
fn should_block<F: FrameLike>(
    filter: &ContentFilter,
    frame: Option<&F>,
    is_navigation: bool,
    initiator: &str,
    url: impl FnOnce() -> String,
    method: impl FnOnce() -> String,
    kind: i32,
    permit: &mut impl FnMut() -> bool,
) -> bool {
    let opaque = matches!(initiator, "" | "null");
    let main_navigation = is_navigation && frame.is_none_or(FrameLike::is_main);
    if main_navigation || (opaque && !frame.is_some_and(|f| opaque_web_frame(f, permit))) {
        return false;
    }
    guarded(|| {
        let initiator = if opaque { "" } else { initiator };
        if initiator.len() > MAX_ORIGIN {
            return Err(());
        }
        let (url, method) = (url(), method());
        if url.len() > MAX_URL || method.len() > 64 {
            return Err(());
        }
        decide(filter, &url, initiator, kind, &method)
    })
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod cef_glue {
    use super::*;
    use cef::{rc::Rc as _, *};

    impl FrameLike for Frame {
        fn is_main(&self) -> bool {
            ImplFrame::is_main(self) != 0
        }
        fn url(&self) -> String {
            CefStringUtf16::from(&ImplFrame::url(self)).to_string()
        }
        fn parent(&self) -> Option<Self> {
            ImplFrame::parent(self)
        }
    }

    wrap_resource_request_handler! {
        struct CancelResource;

        impl ResourceRequestHandler {
            /// Only requests that matched receive this handler.
            fn on_before_resource_load(
                &self,
                _browser: Option<&mut Browser>,
                _frame: Option<&mut Frame>,
                _request: Option<&mut Request>,
                _callback: Option<&mut Callback>,
            ) -> ReturnValue {
                ReturnValue::CANCEL
            }
        }
    }

    /// Call from `RequestHandler::resource_request_handler`. Returns a handler
    /// that cancels the request when it matches; `None` otherwise (including
    /// when blocking is off). Runs on CEF's IO thread.
    pub(crate) fn resource_request_handler(
        frame: Option<&Frame>,
        request: Option<&Request>,
        is_navigation: bool,
        initiator: Option<&CefString>,
    ) -> Option<ResourceRequestHandler> {
        let filter = FILTER.get()?;
        let request = request?;
        let initiator = initiator.map(ToString::to_string).unwrap_or_default();
        let block = should_block(
            filter,
            frame,
            is_navigation,
            &initiator,
            || CefStringUtf16::from(&request.url()).to_string(),
            || CefStringUtf16::from(&request.method()).to_string(),
            *request.resource_type().as_ref() as i32,
            &mut permit_frame_read,
        );
        block.then(CancelResource::new)
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(crate) use cef_glue::resource_request_handler;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const AD: &str = "https://ads.example.com/banner";
    const SITE: &str = "https://news.example.org";

    #[derive(Clone)]
    struct Fake {
        url: String,
        main: bool,
        parent: Option<Box<Fake>>,
        reads: std::rc::Rc<Cell<u32>>,
    }
    impl FrameLike for Fake {
        fn is_main(&self) -> bool {
            self.main
        }
        fn url(&self) -> String {
            self.reads.set(self.reads.get() + 1);
            self.url.clone()
        }
        fn parent(&self) -> Option<Self> {
            self.parent.as_deref().cloned()
        }
    }
    fn chain(urls: &[&str]) -> Fake {
        // urls[0] is the main frame; the last is the requesting frame.
        let reads = std::rc::Rc::new(Cell::new(0));
        let mut frame: Option<Fake> = None;
        for (i, url) in urls.iter().enumerate() {
            frame = Some(Fake {
                url: (*url).into(),
                main: i == 0,
                parent: frame.map(Box::new),
                reads: reads.clone(),
            });
        }
        frame.unwrap()
    }
    fn allow_all() -> impl FnMut() -> bool {
        || true
    }

    fn block(
        filter: &ContentFilter,
        frame: Option<&Fake>,
        nav: bool,
        initiator: &str,
        url: &str,
        kind: i32,
    ) -> bool {
        should_block(
            filter,
            frame,
            nav,
            initiator,
            || url.into(),
            || "GET".into(),
            kind,
            &mut allow_all(),
        )
    }

    #[test]
    fn blocked_and_allowed() {
        let filter = ContentFilter::from_rules(["||ads.example.com^$script,third-party"]);
        let f = chain(&[SITE]);
        assert!(block(&filter, Some(&f), false, SITE, AD, 3));
        assert!(!block(&filter, Some(&f), false, SITE, AD, 4)); // wrong type
        assert!(!block(&filter, Some(&f), false, SITE, "https://ok.example/x", 3));
        assert!(!block(&filter, Some(&f), false, "https://ads.example.com", AD, 3));
    }

    #[test]
    fn main_frame_navigation_and_internal_never_blocked() {
        let filter = ContentFilter::from_rules(["banner"]);
        let f = chain(&[SITE]);
        assert!(!block(&filter, Some(&f), true, SITE, AD, 0));
        assert!(!block(&filter, Some(&f), true, SITE, AD, 19));
        assert!(!block(&filter, Some(&f), true, SITE, AD, 3)); // main-frame nav
        assert!(!block(&filter, None, true, SITE, AD, 3));
        let sub = chain(&[SITE, "https://x.example/f"]);
        assert!(block(&filter, Some(&sub), true, SITE, AD, 1)); // subframe nav
        for internal in ["chrome://banner", "devtools://banner", "data:,banner"] {
            assert!(!block(&filter, Some(&f), false, SITE, internal, 3));
            assert!(!block(&filter, Some(&f), false, internal, AD, 3));
        }
    }

    #[test]
    fn websocket_matched_only_by_explicit_rule() {
        let filter = ContentFilter::from_rules(["/rb-ad.js$script", "/rb-ws$websocket"]);
        let f = chain(&[SITE]);
        assert!(block(&filter, Some(&f), false, SITE, "wss://ads.example.com/rb-ws", 6));
        assert!(!block(&filter, Some(&f), false, SITE, "wss://ads.example.com/other", 6));
    }

    #[test]
    fn opaque_context_matrix() {
        for initiator in ["", "null"] {
            for (rule, expected) in [
                ("banner", true),
                ("banner$image", true),
                ("banner$script", false),
                ("banner$~third-party", false),
                ("banner$domain=news.example.org", false),
            ] {
                let filter = ContentFilter::from_rules([rule]);
                let f = chain(&[SITE]);
                assert_eq!(block(&filter, Some(&f), false, initiator, AD, 4), expected);
                assert!(!block(&filter, Some(&f), false, initiator, SITE, 4));
            }
        }
    }

    #[test]
    fn opaque_requires_web_ancestry() {
        let filter = ContentFilter::from_rules(["banner"]);
        let ok = chain(&[SITE, "about:blank", "data:text/html,x", "blob:https://a/1", ""]);
        assert!(block(&filter, Some(&ok), false, "null", AD, 4));
        for bad in [
            chain(&["chrome://settings", "about:blank"]),
            chain(&[SITE, "chrome-extension://x/p.html", "about:blank"]),
            chain(&[SITE, "devtools://x", "about:blank"]),
            chain(&["file:///x", "about:blank"]),
        ] {
            assert!(!block(&filter, Some(&bad), false, "", AD, 4));
        }
        assert!(!block(&filter, None, false, "", AD, 4));
        // A non-opaque web initiator does not need a frame walk.
        assert!(block(&filter, None, false, SITE, AD, 4));
    }

    #[test]
    fn opaque_walk_is_depth_bounded() {
        let filter = ContentFilter::from_rules(["banner"]);
        let mut urls = vec![SITE];
        urls.extend(std::iter::repeat_n("about:blank", 100));
        let deep = chain(&urls);
        assert!(!block(&filter, Some(&deep), false, "", AD, 4));
        assert!(deep.reads.get() <= MAX_FRAMES);
    }

    #[test]
    fn budget_exceeded_allows() {
        let filter = ContentFilter::from_rules(["banner"]);
        let f = chain(&[SITE, "about:blank"]);
        let mut n = 0;
        let mut one_read = || {
            n += 1;
            n <= 1
        };
        let blocked = should_block(
            &filter,
            Some(&f),
            false,
            "",
            || AD.into(),
            || "GET".into(),
            4,
            &mut one_read,
        );
        assert!(!blocked, "second read denied => allowed, not blocked");
        assert!(block(&filter, Some(&f), false, "", AD, 4));
    }

    #[test]
    fn frame_reads_expire_individually_without_extending_on_denial() {
        let mut reads = FrameReads::default();
        let start = Instant::now();
        assert!(reads.permit(start));
        for _ in 1..32 {
            assert!(reads.permit(start + Duration::from_millis(500)));
        }
        for _ in 0..1000 {
            assert!(!reads.permit(start + Duration::from_millis(999)));
        }
        assert!(reads.permit(start + Duration::from_secs(1)));
        assert!(!reads.permit(start + Duration::from_secs(1)));
    }

    #[test]
    fn parse_error_and_oversize_fail_open() {
        let filter = ContentFilter::from_rules(["banner"]);
        assert!(filter.is_blocked("https://", SITE, "script", "GET"));
        assert_eq!(decide(&filter, "https://", SITE, 3, "GET"), Err(()));
        let f = chain(&[SITE]);
        assert!(!block(&filter, Some(&f), false, SITE, "https://", 3));
        let long = format!("https://ads.example.com/banner{}", "a".repeat(MAX_URL));
        assert!(!block(&filter, Some(&f), false, SITE, &long, 3));
        assert!(!guarded(|| panic!("injected engine panic")));
        assert!(guarded(|| Ok(true)));
    }

    #[test]
    fn load_list_validates() {
        let dir = std::env::temp_dir().join(format!("gpui-cef-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_list(&dir.join("missing")).is_none());
        let empty = dir.join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        assert!(load_list(&empty).is_none());
        assert!(load_list(&dir).is_none()); // directory
        let ok = dir.join("ok");
        std::fs::write(&ok, "banner").unwrap();
        assert!(load_list(&ok).unwrap().is_blocked(AD, SITE, "image", "GET"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_fifo_without_writer() {
        let dir = std::env::temp_dir().join(format!("gpui-cef-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        std::thread::spawn(move || tx.send(load_list(&p).is_none()).unwrap());
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }
}
