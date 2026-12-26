/// Process-wide browser runtime settings.
#[derive(Clone, Debug)]
pub struct RuntimeOptions {
    /// `--remote-debugging-port`. When set, Chrome DevTools can attach at
    /// `http://127.0.0.1:<port>`. macOS (CEF) only.
    pub remote_debugging_port: Option<u16>,
    /// Where CEF keeps its cache. `None` means in-memory / throwaway.
    pub cache_path: Option<std::path::PathBuf>,
    /// Log to stderr.
    pub log_to_stderr: bool,
    /// Where CEF writes its log file. Chromium CHECK failures land here, which
    /// makes this the first place to look when the process dies without a
    /// Rust-side panic.
    pub log_file: Option<std::path::PathBuf>,
    /// Turn on Chromium's extension system: opens the private control line
    /// [`crate::extensions`] goes through. macOS (CEF) only.
    pub extensions_enabled: bool,
    /// Unpacked extensions to load at startup, before the first page opens,
    /// so their content scripts reach it. Chromium forgets extensions between
    /// launches, so this is how they come back.
    pub extensions: Vec<std::path::PathBuf>,
    /// Keep cookies encrypted with a secret in the macOS Keychain. Without it
    /// they are protected by a fixed key, which is only fit for development:
    /// the Keychain ties the secret to the app's signature, so an unsigned
    /// build would prompt on every launch.
    pub use_keychain: bool,
    /// The Keychain item the secret is kept in, as its service and account
    /// names. `None` leaves Chromium's own, "Chromium Safe Storage", which
    /// every unbranded Chromium on the Mac shares: where another app made it
    /// first, macOS asks the user whether this one may read it. macOS (CEF)
    /// only, and only with `use_keychain`.
    pub keychain_item: Option<(String, String)>,
    /// Where downloads go. `None` means `~/Downloads`.
    pub download_dir: Option<std::path::PathBuf>,
    /// Languages to spell check, like `en-US`. Empty leaves it to Chromium.
    pub spellcheck_languages: Vec<String>,
    /// Languages to ask websites for, most preferred first. Empty leaves it to
    /// Chromium. macOS (CEF) only.
    pub accept_languages: Vec<String>,
    /// Keep the switches the browser process was started with from Chromium,
    /// as CEF's `command_line_args_disabled`. Whoever launches the app can
    /// otherwise pass `--remote-debugging-port` or `--load-extension` and read
    /// every session in the profile, which is why Chrome 136 stopped taking
    /// them for its default profile. What this crate sets itself in
    /// `on_before_command_line_processing` still applies, child processes
    /// still get the switches Chromium hands them, and plain addresses still
    /// reach a copy that is already running. macOS (CEF) only.
    pub ignore_command_line: bool,
    /// Honour the `GPUI_CEF_NO_SANDBOX`, `GPUI_CEF_FAKE_MEDIA` and
    /// `GPUI_CEF_INPUT_TRACE` environment variables. Off unless asked for:
    /// they turn off the sandbox, fake the camera and microphone, and print
    /// every key pressed. macOS (CEF) only.
    pub dev_switches: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            remote_debugging_port: None,
            cache_path: None,
            log_to_stderr: cfg!(debug_assertions),
            log_file: None,
            extensions_enabled: false,
            extensions: Vec::new(),
            use_keychain: false,
            keychain_item: None,
            download_dir: None,
            spellcheck_languages: Vec::new(),
            accept_languages: Vec::new(),
            ignore_command_line: false,
            dev_switches: false,
        }
    }
}

/// What is left of the browser process's command line once its switches are
/// ignored (see [`RuntimeOptions::ignore_command_line`]): the addresses a
/// second launch hands to the copy already running. Anything that starts with
/// a dash is left out, even after a `--`, since the running copy parses the
/// list again and would take it for a switch.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) fn plain_arguments(argv: &[String]) -> Vec<String> {
    argv.iter()
        .skip(1)
        .filter(|argument| !argument.is_empty() && !argument.starts_with('-'))
        .cloned()
        .collect()
}

/// Which engine a page is shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Engine {
    /// Chromium, as every page is unless told otherwise.
    #[default]
    Chromium,
    /// WebKit, the engine macOS has of its own, for what Chromium cannot
    /// play here: video under DRM, which WebKit plays with FairPlay. Only
    /// with [`WebviewOptions::windowed`]. A plainer page: it has its own
    /// sign-ins, in WebKit's store for the application, and no extensions,
    /// and most of what a Chromium page can be asked for does nothing.
    /// macOS only; elsewhere, and where there is no window to put it in, the
    /// page is Chromium's after all.
    WebKit,
}

/// Settings for a single webview.
#[derive(Clone, Debug)]
pub struct WebviewOptions {
    /// The URL to open first.
    pub url: String,
    /// The engine to show it in.
    pub engine: Engine,
    /// Make the page background transparent, so gpui shows through.
    pub transparent: bool,
    /// Upper bound on the off-screen frame rate. macOS (CEF) only.
    pub frame_rate: i32,
    /// Receive frames through a shared GPU texture (IOSurface). macOS (CEF) only.
    ///
    /// **Off by default, because stock gpui cannot draw these frames** (It
    /// Browser's vendored gpui is patched to, and turns this on).
    /// gpui's `surface()` hard-codes NV12
    /// (`kCVPixelFormatType_420YpCbCr8BiPlanarFullRange`) and draws the Y and
    /// CbCr planes through a YUV-to-RGB shader — it exists for Zed's screen
    /// sharing. CEF hands out BGRA, so passing it straight through trips an
    /// `assert_eq!` in `metal_renderer.rs`.
    ///
    /// Adding a BGRA branch to gpui closes the gap and makes this path
    /// zero-copy; everything up to that point (CEF to IOSurface to
    /// `CVPixelBuffer` to gpui) is verified working. Only set this to `true`
    /// when running against a gpui that has such a branch.
    ///
    /// When `false`, CEF drives itself at `frame_rate` and hands over BGRA that
    /// is copied on the CPU — roughly 3.9MB per frame at 1200x820.
    pub accelerated: bool,
    /// Round the page's corners by this many logical pixels.
    ///
    /// A parent's `overflow_hidden()` clips to a rectangle only, so a page in
    /// a rounded container has to round its own corners to match. Applies to
    /// CPU-copied frames, and to accelerated ones on a gpui whose surfaces
    /// support corner radii.
    pub corner_radius: f32,
    /// Let CEF render into its own native view inside the window, the way
    /// Chrome renders a tab, instead of off-screen. macOS (CEF) only.
    ///
    /// Scrolling, resizing, input and IME are then Chromium's own, which is
    /// as smooth as Chrome. The trade-off: gpui cannot draw over the page,
    /// because the page is a native view above gpui's layer.
    pub windowed: bool,
    /// In windowed mode, keystrokes the application handles itself (in gpui
    /// binding syntax, like `cmd-t`). Keys go to the page's own view there, so
    /// these are taken from it before the page sees them and dispatched to
    /// gpui. Anything else (`cmd-c`, `cmd-v`, ...) stays with the page.
    pub reserved_shortcuts: Vec<String>,
    /// Builds the page's right-click menu. `None` keeps Chromium's. macOS
    /// (CEF) only.
    pub context_menu: Option<crate::ContextMenuBuilder>,
    /// The folder of a profile of its own: separate cookies, logins and site
    /// data. It has to sit directly in [`RuntimeOptions::cache_path`]: CEF's
    /// documentation says any child folder, but anywhere deeper it logs an
    /// error and keeps the data in memory, so sign-ins would quietly vanish at
    /// quit. Wait for [`crate::profile_ready`] before using it. `None` uses
    /// the main one. macOS (CEF) only.
    pub profile: Option<std::path::PathBuf>,
    /// Whether the application shows this page's
    /// [`PageRequest`](crate::PageRequest)s. If not, CEF deals with them
    /// itself: its own window for an `alert()`, no sign-in at all.
    pub answers_requests: bool,
    /// Keep the page's data in memory, gone when it closes: a private window.
    /// Wins over `profile`. macOS (CEF) only.
    pub ephemeral: bool,
    /// Where an `ephemeral` page keeps its data, so the pages of one private
    /// window see each other's logins. Without it the page keeps to itself.
    pub ephemeral_store: Option<crate::EphemeralStore>,
    /// Start out hidden, as a page in a background tab: it loads but shows
    /// nothing until [`crate::Webview::set_hidden`] says so.
    pub hidden: bool,
    /// Take messages only from the script at this address, for a page whose
    /// messages are trusted. Anything running in a page can write to its
    /// console, and a page can be navigated to something else, but the
    /// engine reports which script wrote each line, and only a page from that
    /// script's folder counts. `None` takes them all.
    /// macOS (CEF) only.
    pub message_source: Option<String>,
}

impl Default for WebviewOptions {
    fn default() -> Self {
        Self {
            url: "about:blank".into(),
            engine: Engine::Chromium,
            transparent: false,
            frame_rate: 60,
            accelerated: false,
            corner_radius: 0.,
            windowed: false,
            reserved_shortcuts: Vec::new(),
            context_menu: None,
            answers_requests: false,
            profile: None,
            ephemeral: false,
            ephemeral_store: None,
            hidden: false,
            message_source: None,
        }
    }
}

impl WebviewOptions {
    /// Just a URL, everything else left at its default.
    pub fn url(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Default::default()
        }
    }
}

/// A cookie to put in the browser's store, for [`crate::Runtime::set_cookies`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieSpec {
    /// A URL the cookie belongs to, such as `https://github.com/`; the store
    /// checks the cookie against it.
    pub url: String,
    pub name: String,
    pub value: String,
    /// The domain, with a leading dot for a domain cookie; empty for a
    /// host-only cookie.
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// Seconds since the Unix epoch; `None` for a session cookie.
    pub expires: Option<i64>,
    pub same_site: SameSite,
}

/// A cookie's `SameSite` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    #[default]
    Unspecified,
    None,
    Lax,
    Strict,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(list: &[&str]) -> Vec<String> {
        list.iter().map(|argument| argument.to_string()).collect()
    }

    #[test]
    fn the_command_line_is_honoured_and_dev_switches_are_not_unless_asked() {
        let options = RuntimeOptions::default();
        assert!(!options.ignore_command_line);
        assert!(!options.dev_switches);
    }

    #[test]
    fn only_addresses_survive_an_ignored_command_line() {
        assert_eq!(
            plain_arguments(&argv(&[
                "/Applications/App.app/Contents/MacOS/app",
                "--remote-debugging-port=9222",
                "https://example.com/",
                "-no-sandbox",
                "--load-extension",
                "/tmp/evil",
                "--",
                "--user-data-dir=/tmp/x",
                "",
                "/Users/me/page.html",
            ])),
            // `/tmp/evil` is a value to `--load-extension` only to Chromium,
            // which never sees that switch: alone it is a file to open.
            argv(&["https://example.com/", "/tmp/evil", "/Users/me/page.html"])
        );
        assert!(plain_arguments(&argv(&["app"])).is_empty());
        assert!(plain_arguments(&[]).is_empty());
    }
}
