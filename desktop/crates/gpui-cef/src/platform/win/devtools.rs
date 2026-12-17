//! Windows CEF DevTools lifecycle (`RuntimeStyle::ALLOY`).
//!
//! Opens CEF DevTools in-process via `BrowserHost::show_dev_tools` in a
//! separate top-level popup window (`WindowInfo::set_as_popup`) owned by the
//! inspected browser. Never enables `--remote-debugging-port` or relaxes the
//! Chromium sandbox.

use cef::{rc::Rc as _, *};

use super::pump;

/// Maximum characters of the inspected page URL included in the DevTools
/// window title.
const MAX_TITLE_URL_CHARS: usize = 80;

/// Queued DevTools open/inspect request flushed on the Windows CEF message
/// pump outside GPUI's `Window`/`App` borrows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingDevTools {
    Open,
    InspectAt(i32, i32),
}

/// Formats the title bar text for a DevTools popup window inspecting `page_url`.
pub(crate) fn devtools_window_title(page_url: &str) -> String {
    let single_line: String = page_url.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.is_empty() {
        return "DevTools".to_string();
    }
    match single_line.char_indices().nth(MAX_TITLE_URL_CHARS) {
        Some((end, _)) => format!("DevTools - {}…", &single_line[..end]),
        None => format!("DevTools - {single_line}"),
    }
}

wrap_life_span_handler! {
    struct DevToolsLifeSpanHandler;

    impl LifeSpanHandler {
        fn on_after_created(&self, _browser: Option<&mut Browser>) {
            pump::note_browser_opened();
        }

        /// DevTools runs in its own top-level popup window, so returning `0`
        /// allows Win32 to close only the DevTools window without affecting
        /// any GPUI browser window.
        fn do_close(&self, _browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            0
        }

        fn on_before_close(&self, _browser: Option<&mut Browser>) {
            pump::note_browser_closed();
        }
    }
}

wrap_client! {
    struct DevToolsClient {
        life_span: LifeSpanHandler,
    }

    impl Client {
        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(self.life_span.clone())
        }
    }
}

/// Opens (or focuses) an in-process CEF DevTools popup window for `host`,
/// optionally inspecting the element at view coordinates `inspect_at`.
///
/// Must be called on the UI thread outside GPUI's `Window`/`App` borrows.
pub(crate) fn open(host: &BrowserHost, page_url: &str, inspect_at: Option<(i32, i32)>) {
    let title = devtools_window_title(page_url);
    let mut window_info =
        WindowInfo::default().set_as_popup(cef::sys::HWND(std::ptr::null_mut()), &title);
    window_info.runtime_style = RuntimeStyle::ALLOY;

    let mut client = DevToolsClient::new(DevToolsLifeSpanHandler::new());
    let settings = BrowserSettings::default();
    let point = inspect_at.map(|(x, y)| Point { x, y });

    log::info!(
        "gpui-cef (win): show_dev_tools title={title:?} inspect_at={inspect_at:?} has_existing={}",
        host.has_dev_tools() != 0
    );
    host.show_dev_tools(
        Some(&window_info),
        Some(&mut client),
        Some(&settings),
        point.as_ref(),
    );
    pump::schedule(0);
}

/// Closes any DevTools window associated with `host`.
pub(crate) fn close(host: &BrowserHost) {
    if host.has_dev_tools() != 0 {
        log::info!("gpui-cef (win): close_dev_tools");
        host.close_dev_tools();
        pump::schedule(0);
    }
}

/// Returns true if `host` currently has an open DevTools window.
pub(crate) fn is_open(host: &BrowserHost) -> bool {
    host.has_dev_tools() != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devtools_title_handles_empty_short_and_long_urls() {
        assert_eq!(devtools_window_title(""), "DevTools");
        assert_eq!(devtools_window_title("   \n\t "), "DevTools");
        assert_eq!(
            devtools_window_title("https://example.com/page"),
            "DevTools - https://example.com/page"
        );
        let long = format!("https://example.com/{}", "a".repeat(200));
        let title = devtools_window_title(&long);
        assert!(title.starts_with("DevTools - https://example.com/"));
        assert!(title.ends_with('…'));
        assert!(title.chars().count() <= "DevTools - ".len() + MAX_TITLE_URL_CHARS + 1);
    }
}
