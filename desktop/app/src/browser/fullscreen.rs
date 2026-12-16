//! A page taking the whole window, as a video does: the sidebar and the
//! page's margins go, and the window goes fullscreen unless it already is.
//! Nothing is changed that has to be put back: the sidebar's own state stays
//! as it was, and simply does not count while this lasts.
//!
//! With the sidebar and the address gone, a page could draw a browser of its
//! own, address and all. So each time a page goes fullscreen a card says for
//! a few seconds whose page it is, and how to leave.

use std::time::{Duration, Instant};

use gpui::{prelude::*, AnyElement, Context, Task, Window};

use super::{notice, BrowserWindow};
use crate::url::display_host;

/// How often to look at whether the window is still fullscreen. gpui has no
/// event for it, and it is not settled at the last resize it sees.
const WATCH: Duration = Duration::from_millis(250);
/// How long macOS takes to go fullscreen. It ignores a toggle until then.
const WINDOW_TRANSITION: Duration = Duration::from_secs(1);
/// How long the card naming the page stays up.
const NOTICE_FOR: Duration = Duration::from_secs(4);

pub(super) struct PageFullscreen {
    tab: u64,
    window: WindowFullscreen,
    since: Instant,
    /// Who the page is, while the card saying so is up.
    notice: Option<String>,
    _watch: Task<()>,
    _notice_timer: Task<()>,
}

/// Who a page at `url` is, as the card names it: its host, as the address
/// shows it, or what it is if it has none.
fn whose(url: &str) -> String {
    let url = url.strip_prefix("blob:").unwrap_or(url);
    let scheme = url
        .split_once(':')
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    let host = match scheme.as_deref() {
        Some("http" | "https") => display_host(url),
        _ => String::new(),
    };
    match scheme.as_deref() {
        _ if !host.is_empty() => host,
        Some("file") => "A file on this Mac".into(),
        _ => "This page".into(),
    }
}

/// How the window has gone along with a page going fullscreen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowFullscreen {
    /// It was fullscreen before the page was, and stays so after.
    already: bool,
    /// It has been seen fullscreen since.
    reached: bool,
}

impl WindowFullscreen {
    fn new(already: bool) -> Self {
        Self {
            already,
            reached: already,
        }
    }

    /// Takes in whether the window is fullscreen now, and says whether that
    /// means it has left, which the page has to follow. Until it has got
    /// there it cannot have left: it may not have started.
    fn left(&mut self, fullscreen: bool) -> bool {
        let left = self.reached && !fullscreen;
        self.reached |= fullscreen;
        left
    }

    /// Whether the window is fullscreen because of the page alone.
    fn owed_back(&self, fullscreen: bool) -> bool {
        !self.already && fullscreen
    }
}

impl BrowserWindow {
    pub(super) fn is_page_fullscreen(&self) -> bool {
        self.links.fullscreen.is_some()
    }

    pub(super) fn on_page_fullscreen(
        &mut self,
        tab_id: u64,
        fullscreen: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let holder = self.links.fullscreen.as_ref().map(|state| state.tab);
        if !fullscreen {
            if holder == Some(tab_id) {
                self.leave_page_fullscreen(window, cx);
            }
            return;
        }
        if holder.is_some() {
            return;
        }
        // Only the page showing can have the window.
        if self.active != Some(tab_id) {
            self.exit_page_fullscreen(tab_id, cx);
            return;
        }
        let already = window.is_fullscreen();
        if !already {
            window.toggle_fullscreen();
        }
        let url = self
            .tab_webview(tab_id)
            .map(|webview| webview.read(cx).url())
            .unwrap_or_default();
        self.links.fullscreen = Some(PageFullscreen {
            tab: tab_id,
            window: WindowFullscreen::new(already),
            since: Instant::now(),
            notice: Some(whose(&url)),
            _notice_timer: cx.spawn(async move |this, cx| {
                cx.background_executor().timer(NOTICE_FOR).await;
                this.update(cx, |this, cx| {
                    if let Some(state) = this.links.fullscreen.as_mut() {
                        state.notice = None;
                        cx.notify();
                    }
                })
                .ok();
            }),
            _watch: cx.spawn_in(window, async move |this, cx| loop {
                cx.background_executor().timer(WATCH).await;
                let watching = this.update_in(cx, |this, window, cx| {
                    this.watch_window_fullscreen(window, cx)
                });
                if watching.is_err() {
                    break;
                }
            }),
        });
        cx.notify();
    }

    /// The card that names a page that has just gone fullscreen.
    pub(super) fn render_fullscreen_notice(&self) -> Option<AnyElement> {
        let who = self.links.fullscreen.as_ref()?.notice.as_ref()?;
        Some(
            notice::card(
                "fullscreen-notice",
                "world",
                notice::text(
                    format!("{who} is full screen"),
                    Some("Press Esc to exit".into()),
                ),
                Vec::new(),
            )
            .into_any_element(),
        )
    }

    /// The window left fullscreen by some other way, like its green button:
    /// the page goes with it.
    fn watch_window_fullscreen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let fullscreen = window.is_fullscreen();
        let Some(state) = self.links.fullscreen.as_mut() else {
            return;
        };
        if state.window.left(fullscreen) {
            let tab = state.tab;
            self.links.fullscreen = None;
            self.exit_page_fullscreen(tab, cx);
            cx.notify();
        }
    }

    /// Everything back as it was, the window included. The sidebar's state
    /// was never touched, so it only has to count again.
    fn leave_page_fullscreen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.links.fullscreen.take() else {
            return;
        };
        if state.window.owed_back(window.is_fullscreen()) {
            match WINDOW_TRANSITION.checked_sub(state.since.elapsed()) {
                None => window.toggle_fullscreen(),
                Some(wait) => cx
                    .spawn_in(window, async move |this, cx| {
                        cx.background_executor().timer(wait).await;
                        this.update_in(cx, |this, window, _| {
                            if !this.is_page_fullscreen() && window.is_fullscreen() {
                                window.toggle_fullscreen();
                            }
                        })
                        .ok();
                    })
                    .detach(),
            }
        }
        cx.notify();
    }

    fn exit_page_fullscreen(&self, tab_id: u64, cx: &mut Context<Self>) {
        let page = self.all_tabs().find(|tab| tab.id == tab_id);
        if let Some(webview) = page.and_then(|tab| tab.webview.as_ref()) {
            webview.read(cx).exit_fullscreen();
        }
    }

    /// A fullscreen page that is no longer showing, because another tab was
    /// picked or it was closed, gives the window back. Runs on every render
    /// of the window.
    pub(super) fn sync_page_fullscreen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.links.fullscreen.as_ref().map(|state| state.tab) else {
            return;
        };
        if self.active == Some(tab) {
            return;
        }
        // Not from inside rendering: CEF may run the message loop.
        cx.defer_in(window, move |this, window, cx| {
            this.exit_page_fullscreen(tab, cx);
            this.leave_page_fullscreen(window, cx);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_notice_names_the_site_as_the_address_does() {
        assert_eq!(whose("https://www.youtube.com/watch?v=1"), "youtube.com");
        assert_eq!(
            whose("https://accounts.google.com.evil.tld/login"),
            "accounts.google.com.evil.tld"
        );
        assert_eq!(whose("https://bank.com@evil.tld/"), "evil.tld");
        assert_eq!(whose("blob:https://evil.tld/1234"), "evil.tld");
        assert_eq!(whose("file:///Users/a/movie.html"), "A file on this Mac");
        assert_eq!(whose("about:blank"), "This page");
        assert_eq!(whose("data:text/html,<h1>Hi"), "This page");
        assert_eq!(whose(""), "This page");
    }

    #[test]
    fn a_window_on_its_way_to_fullscreen_has_not_left_it() {
        let mut window = WindowFullscreen::new(false);
        assert!(!window.left(false));
        assert!(!window.left(false));
        assert!(!window.left(true));
    }

    #[test]
    fn leaving_macos_fullscreen_ends_the_page_fullscreen() {
        let mut window = WindowFullscreen::new(false);
        window.left(true);
        assert!(!window.left(true));
        assert!(window.left(false));
    }

    #[test]
    fn a_window_that_was_fullscreen_before_can_leave_too() {
        let mut window = WindowFullscreen::new(true);
        assert!(!window.left(true));
        assert!(window.left(false));
    }

    #[test]
    fn a_window_stays_as_it_was_found() {
        assert!(WindowFullscreen::new(false).owed_back(true));
        assert!(!WindowFullscreen::new(true).owed_back(true));
        // Already out, by some other way.
        assert!(!WindowFullscreen::new(false).owed_back(false));
    }
}
