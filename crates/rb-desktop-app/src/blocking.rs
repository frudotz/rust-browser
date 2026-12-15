//! Process lifetime matches CEF. Build before starting IO, never reload or
//! share this engine with proxy workers. Only CEF IO performs matching.
use rb_net_proxy::filter::ContentFilter;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

// Charge each ancestor separately. A process-wide window also bounds bursts
// spread across many frames, without retaining frame identities or decisions.
const READ_LIMIT: usize = 32;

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

#[unsafe(no_mangle)]
extern "C" fn rb_permit_frame_read() -> i32 {
    static READS: OnceLock<std::sync::Mutex<FrameReads>> = OnceLock::new();
    i32::from(
        READS
            .get_or_init(Default::default)
            .try_lock()
            .is_ok_and(|mut reads| reads.permit(Instant::now())),
    )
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
    for _ in 1..32 {
        assert!(reads.permit(start + Duration::from_millis(1500)));
    }
    assert!(!reads.permit(start + Duration::from_millis(1500)));
}

static FILTER: OnceLock<ContentFilter> = OnceLock::new();
static BLOCKED: AtomicU64 = AtomicU64::new(0);
static ALLOWED: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);

#[cfg(all(feature = "gpui-window", target_os = "macos"))]
pub(crate) fn initialize(settings: &rb_storage::settings::Settings) {
    let Some(path) = resolve_filter_path(std::env::var_os("RB_CEF_FILTER_LIST"), settings) else {
        return;
    };
    let loaded = catch_unwind(|| load_list(path.as_ref()));
    if let Ok(Some(filter)) = loaded {
        let _ = FILTER.set(filter);
    } else {
        eprintln!("CEF content filter initialization failed, continuing without filtering");
    }
}

// The environment variable always wins so operators keep the documented override. Settings
// apply only when they explicitly enable blocking, and still pass the same load validation.
fn resolve_filter_path(
    env: Option<std::ffi::OsString>,
    settings: &rb_storage::settings::Settings,
) -> Option<std::path::PathBuf> {
    if let Some(env) = env {
        return Some(env.into());
    }
    if settings.content_blocking_enabled {
        return settings.content_blocking_list_path.clone();
    }
    None
}

// Only use trusted lists. Input limits do not bound engine construction or matching work.
#[cfg(unix)]
fn load_list(path: &std::path::Path) -> Option<ContentFilter> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    const MAX: u64 = 8 * 1024 * 1024;
    let mut rules = String::new();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file()
        || file.take(MAX + 1).read_to_string(&mut rules).ok()? > MAX as usize
        || rules.lines().count() > 200_000
        || rules.trim().is_empty()
    {
        return None;
    }
    Some(ContentFilter::from_rules(rules.lines()))
}

pub(crate) fn counts() -> Option<(u64, u64)> {
    FILTER
        .get()
        .map(|_| (BLOCKED.load(Relaxed), ALLOWED.load(Relaxed)))
}

// Drain on the UI thread so logging cannot stall network callbacks.
pub(crate) fn report_errors() {
    let errors = ERRORS.swap(0, Relaxed);
    if errors != 0 {
        eprintln!("CEF content filter failed open for {errors} requests");
    }
}

#[unsafe(no_mangle)]
extern "C" fn rb_filter_enabled() -> i32 {
    i32::from(FILTER.get().is_some())
}

// CEF 158 cef_resource_type_t. Include navigation preload variants.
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
    // The bridge verifies web ancestry for opaque initiators. adblock treats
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

fn guarded(check: impl FnOnce() -> Result<bool, ()>) -> i32 {
    let block = match catch_unwind(AssertUnwindSafe(check)) {
        Ok(Ok(value)) => value,
        _ => {
            ERRORS.fetch_add(1, Relaxed);
            false
        }
    };
    if block { &BLOCKED } else { &ALLOWED }.fetch_add(1, Relaxed);
    i32::from(block)
}

// SAFETY: bridge lends CEF UTF-16 buffers for this call only.
#[unsafe(no_mangle)]
unsafe extern "C" fn rb_filter_request(
    url: *const u16,
    n: usize,
    origin: *const u16,
    m: usize,
    method: *const u16,
    k: usize,
    kind: i32,
) -> i32 {
    guarded(|| {
        let decode = |p: *const u16, len: usize, max: usize| {
            if p.is_null() || len > max {
                return Err(());
            }
            String::from_utf16(unsafe { std::slice::from_raw_parts(p, len) }).map_err(|_| ())
        };
        decide(
            FILTER.get().ok_or(())?,
            &decode(url, n, 16384)?,
            &decode(origin, m, 2048)?,
            kind,
            &decode(method, k, 64)?,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const AD: &str = "https://ads.example.com/banner";
    const SITE: &str = "https://news.example.org";

    #[test]
    fn type_and_party_matrix() {
        let filter = ContentFilter::from_rules([
            "||ads.example.com^$script,third-party",
            "||ads.example.com^$subdocument",
            "||ads.example.com^$image,~third-party",
        ]);
        for (kind, external, local) in [
            (3, true, false),
            (4, false, true),
            (1, true, true),
            (20, true, true),
            (13, false, false),
        ] {
            for (site, expected) in [(SITE, external), ("https://www.example.com", local)] {
                assert_eq!(
                    decide(&filter, AD, site, kind, "GET"),
                    Ok(expected),
                    "{kind} {site}"
                );
            }
        }
    }

    #[test]
    fn exemptions_override_matching_rules() {
        let filter = ContentFilter::from_rules(["banner"]);
        let check = |url, site, kind| decide(&filter, url, site, kind, "GET");
        assert_eq!(check(AD, SITE, 3), Ok(true));
        for kind in [0, 19] {
            assert_eq!(check(AD, SITE, kind), Ok(false));
        }
        for internal in [
            "chrome://banner",
            "chrome-extension://banner",
            "devtools://banner",
            "about:banner",
            "data:,banner",
        ] {
            assert_eq!(check(internal, SITE, 3), Ok(false));
            assert_eq!(check(AD, internal, 3), Ok(false));
        }
    }

    #[test]
    fn opaque_web_matrix() {
        for origin in ["", "null"] {
            for (rule, expected) in [
                ("banner", true),
                ("banner$image", true),
                ("banner$script", false),
                ("banner$~third-party", false),
                ("banner$third-party", true),
                ("banner$domain=news.example.org", false),
            ] {
                let filter = ContentFilter::from_rules([rule]);
                assert_eq!(
                    decide(&filter, AD, origin, 4, "GET"),
                    Ok(expected),
                    "{origin:?} {rule}"
                );
                assert_eq!(decide(&filter, SITE, origin, 4, "GET"), Ok(false));
                assert_eq!(decide(&filter, AD, origin, 0, "GET"), Ok(false));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_fifo_without_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name remains NUL-terminated and live through mkfifo.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(load_list(&path).is_none()).unwrap());
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        let regular = dir.path().join("regular");
        std::fs::write(&regular, "banner").unwrap();
        assert!(
            load_list(&regular)
                .unwrap()
                .is_blocked(AD, SITE, "image", "GET")
        );
    }

    #[test]
    fn parse_error_preserves_proxy_policy() {
        let filter = ContentFilter::from_rules(["banner"]);
        assert!(filter.is_blocked("https://", SITE, "script", "GET"));
        assert_eq!(decide(&filter, "https://", SITE, 3, "GET"), Err(()));
        assert_eq!(guarded(|| decide(&filter, "https://", SITE, 3, "GET")), 0);
    }

    #[test]
    fn ffi_decodes_fixture_and_bounds_inputs() {
        assert_eq!(rb_filter_enabled(), 0);
        assert!(counts().is_none());
        assert!(
            FILTER
                .set(ContentFilter::from_rules([
                    "/rb-ad.js$script",
                    "/rb-ws$websocket"
                ]))
                .is_ok()
        );
        let origin: Vec<_> = "http://127.0.0.1:8080".encode_utf16().collect();
        let method: Vec<_> = "GET".encode_utf16().collect();
        let check = |url: &[u16], kind| unsafe {
            rb_filter_request(
                url.as_ptr(),
                url.len(),
                origin.as_ptr(),
                origin.len(),
                method.as_ptr(),
                method.len(),
                kind,
            )
        };
        for (url, kind, expected) in [
            ("http://127.0.0.1:8080/rb-ad.js", 3, 1),
            ("ws://127.0.0.1:8080/rb-ws", 6, 1),
            ("http://127.0.0.1:8080/rb-control", 13, 0),
        ] {
            assert_eq!(
                check(&url.encode_utf16().collect::<Vec<_>>(), kind),
                expected
            );
        }
        assert_eq!(check(&[0xd800], 3), 0);
        assert_eq!(check(&vec![65; 16385], 3), 0);
        let (blocked, allowed) = counts().unwrap();
        assert!(blocked >= 2 && allowed >= 3);
        report_errors();
    }

    fn settings(enabled: bool, path: Option<&str>) -> rb_storage::settings::Settings {
        rb_storage::settings::Settings {
            content_blocking_enabled: enabled,
            content_blocking_list_path: path.map(std::path::PathBuf::from),
            ..Default::default()
        }
    }

    #[test]
    fn filter_path_precedence_table() {
        let env = || Some(std::ffi::OsString::from("/env/list"));
        assert_eq!(
            resolve_filter_path(env(), &settings(true, Some("/settings/list"))),
            Some(std::path::PathBuf::from("/env/list"))
        );
        assert_eq!(
            resolve_filter_path(env(), &settings(false, None)),
            Some(std::path::PathBuf::from("/env/list"))
        );
        assert_eq!(
            resolve_filter_path(None, &settings(true, Some("/settings/list"))),
            Some(std::path::PathBuf::from("/settings/list"))
        );
        assert_eq!(resolve_filter_path(None, &settings(true, None)), None);
        assert_eq!(
            resolve_filter_path(None, &settings(false, Some("/settings/list"))),
            None
        );
        assert_eq!(resolve_filter_path(None, &settings(false, None)), None);
    }

    // Mutation proof: reversing precedence so settings win must fail this test.
    #[test]
    fn mutation_proof_env_beats_enabled_settings() {
        assert_eq!(
            resolve_filter_path(
                Some(std::ffi::OsString::from("/env/list")),
                &settings(true, Some("/settings/list"))
            ),
            Some(std::path::PathBuf::from("/env/list"))
        );
    }

    // Mutation proof: dropping the enabled check must fail this test.
    #[test]
    fn mutation_proof_disabled_flag_ignores_settings_path() {
        assert_eq!(
            resolve_filter_path(None, &settings(false, Some("/settings/list"))),
            None
        );
        assert_eq!(
            resolve_filter_path(None, &settings(true, Some("/settings/list"))),
            Some(std::path::PathBuf::from("/settings/list"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_settings_path_fails_open() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.list");
        let resolved = resolve_filter_path(None, &settings(true, missing.to_str()));
        assert_eq!(resolved.as_deref(), Some(missing.as_path()));
        assert!(load_list(resolved.as_ref().unwrap()).is_none());
        let empty = dir.path().join("empty.list");
        std::fs::write(&empty, "  \n").unwrap();
        assert!(load_list(&empty).is_none());
    }

    #[test]
    fn ephemeral_defaults_leave_blocking_off() {
        assert_eq!(
            resolve_filter_path(None, &rb_storage::settings::Settings::default()),
            None
        );
    }

    #[test]
    fn panic_stays_inside_ffi_boundary() {
        extern "C" fn injected() -> i32 {
            guarded(|| panic!("injected engine panic"))
        }
        assert_eq!(injected(), 0);
        assert_eq!(guarded(|| Ok(true)), 1);
        assert_eq!(guarded(|| Ok(false)), 0);
    }
}
