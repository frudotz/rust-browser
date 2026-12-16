//! Sharing a screen or a window.
//!
//! CEF has no picker: `getDisplayMedia` gets the main display, always. So
//! `page_scripts/display_capture.js` asks here first, the picker below lets
//! the user choose, and the page then captures that source by id through
//! `getUserMedia`. While it does, the sidebar shows a Stop Sharing control.
//!
//! That control goes when the engine says the page's video capture has
//! ended, never on the page's word. The engine's word is about all video, so a
//! call's camera keeps the control up, and using it then reloads the page.
//!
//! CEF does not tell the app which source a page asks for, only that it asks
//! for one. So choosing a source sets aside one strip-free screen request for
//! that tab and site, and the script has to arm it right before it asks for
//! the source: the app answers `armed`, and only the first screen request
//! the engine reports after that, within a second, gets through. The script
//! keeps hold of everything it calls from the moment it loads, so nothing the
//! page does later can step in between and change what it asks for. Any other
//! desktop capture, the page's own included, goes through the strip. What
//! still cannot be checked here is the source id in the request itself: that
//! takes a change to CEF (`patches/cef/drafts/README-screen-source.md`).

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use gpui::{
    div, img, point, prelude::*, px, rgb, rgba, size, AnyElement, App, Bounds, Context, ElementId,
    Entity, FocusHandle, FontWeight, ImageSource, KeyDownEvent, MouseButton, ObjectFit,
    RenderImage, SharedString, Window, WindowBackgroundAppearance, WindowBounds, WindowHandle,
    WindowKind, WindowOptions,
};
use gpui_cef::{MediaPermissions, Webview};
use serde_json::{json, Value};

use super::{
    close_overlay,
    page_events::{channel_trusts, open_channel},
    BrowserWindow,
};
use crate::{
    page_channel::{is_page_id, open_envelope, origin_of, reply_script},
    screen_capture::{self, Source, SourceKind},
    style::*,
    url::display_host,
};

/// What the script's messages start with, among a page's.
pub(super) const PREFIX: &str = "orbit-share:";
const RECEIVER: &str = "__orbitDisplayCapture";
/// How long a chosen source waits for the page to start capturing it.
const TICKET_LIFETIME: Duration = Duration::from_secs(10);
/// How long an armed ticket waits for the engine to report the script's
/// request. It is asked for straight after, so this is plenty.
const ARMED_LIFETIME: Duration = Duration::from_secs(1);
/// How long a page gets to stop by itself before it is reloaded, which always
/// works: Stop Sharing must not depend on the page's cooperation.
const STOP_GRACE: Duration = Duration::from_secs(2);
const SHARE_RED: u32 = 0xff6b6b;
const PICKER_WIDTH: f32 = 620.;
const PICKER_HEIGHT: f32 = 500.;
const CARD_WIDTH: f32 = 180.;
const CARD_PICTURE_HEIGHT: f32 = 108.;
/// Where to go in System Settings to allow Screen Recording.
const PRIVACY_SETTINGS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";

#[derive(Debug, PartialEq, Eq)]
enum Message {
    Hello,
    /// The token arrived: a new document is up in the tab.
    Ready,
    Pick {
        id: String,
    },
    /// The script is about to ask for the chosen source.
    Capturing {
        id: String,
    },
    /// The chosen source could not be captured.
    Failed {
        id: String,
    },
}

/// Reads a message from a page, and the token it quotes. `None` for anything
/// malformed.
fn parse(text: &str) -> Option<(Message, Option<String>)> {
    let envelope = open_envelope(text)?;
    let id = || {
        envelope
            .body
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| is_page_id(id))
            .map(str::to_string)
    };
    let message = match envelope.kind.as_str() {
        "hello" => Message::Hello,
        "ready" => Message::Ready,
        "pick" => Message::Pick { id: id()? },
        "capturing" => Message::Capturing { id: id()? },
        "failed" => Message::Failed { id: id()? },
        _ => return None,
    };
    Some((message, envelope.token))
}

/// Which tabs are sharing, and which may start without another prompt.
#[derive(Default)]
struct ShareState {
    /// Tabs a source was just chosen for, when, and for which site.
    tickets: HashMap<u64, Ticket>,
    active: BTreeMap<u64, Share>,
    shares: u64,
}

/// A tab sharing, as far as the app knows.
#[derive(Clone, Copy)]
pub(super) struct Share {
    number: u64,
    /// The engine has reported video from the page since it started.
    live: bool,
}

/// A source picked for a site, which lets one screen request of that site's
/// through without the strip, once the script has armed it.
struct Ticket {
    chosen: Instant,
    /// The origin the picker was opened for, as `origin_of` writes it.
    origin: String,
    armed: Option<Armed>,
}

/// When a ticket was armed, and the newest request the tab had by then:
/// whatever was already waiting was not the script's.
#[derive(Clone, Copy)]
struct Armed {
    at: Instant,
    after: u64,
}

impl ShareState {
    fn source_chosen(&mut self, tab: u64, origin: &str, now: Instant) {
        let origin = origin.to_string();
        self.tickets.insert(
            tab,
            Ticket {
                chosen: now,
                origin,
                armed: None,
            },
        );
    }

    /// The script in `tab`, at `origin`, is about to ask for the source that
    /// was chosen. `newest` is the newest request the tab has waiting. Says
    /// whether there was a ticket to arm: one, chosen not long ago for this
    /// site, and not armed before.
    fn arm(&mut self, tab: u64, origin: &str, newest: u64, now: Instant) -> bool {
        let Some(ticket) = self.tickets.get_mut(&tab) else {
            return false;
        };
        let fits = ticket.armed.is_none()
            && now.duration_since(ticket.chosen) < TICKET_LIFETIME
            && origin_of(origin).as_deref() == Some(ticket.origin.as_str());
        if fits {
            ticket.armed = Some(Armed {
                at: now,
                after: newest,
            });
        } else {
            self.tickets.remove(&tab);
        }
        fits
    }

    /// Which of `requests`, the screen requests `tab` has waiting, was
    /// already answered in the picker. Only one that came after the ticket
    /// was armed, from the site the picker named, and only if it is the only
    /// one: two at once could be the page's and the script's, and nothing
    /// tells them apart. The ticket is spent on the first look at a new
    /// request, whatever the answer; earlier ones are left to the strip.
    fn take_ticket(&mut self, tab: u64, requests: &[(u64, String)], now: Instant) -> Option<u64> {
        let ticket = self.tickets.get(&tab)?;
        let armed = ticket.armed?;
        if now.duration_since(armed.at) >= ARMED_LIFETIME {
            self.tickets.remove(&tab);
            return None;
        }
        let mut new = requests.iter().filter(|(id, _)| *id > armed.after);
        let (id, origin) = new.next()?;
        let alone = new.next().is_none();
        let ticket = self.tickets.remove(&tab)?;
        (alone && origin_of(origin).as_deref() == Some(ticket.origin.as_str())).then_some(*id)
    }

    fn started(&mut self, tab: u64) {
        self.shares += 1;
        let live = self.active.get(&tab).is_some_and(|share| share.live);
        let number = self.shares;
        self.active.insert(tab, Share { number, live });
    }

    /// The tab has nothing to share any more, or never got as far.
    fn ended(&mut self, tab: u64) {
        self.tickets.remove(&tab);
        self.active.remove(&tab);
    }

    /// What the engine says about video from `tab`, the one thing here a page
    /// cannot fake. Says whether that ended a share.
    fn video_reported(&mut self, tab: u64, video: bool) -> bool {
        let Some(share) = self.active.get_mut(&tab) else {
            return false;
        };
        if video {
            share.live = true;
            return false;
        }
        let ended = share.live;
        if ended {
            self.ended(tab);
        }
        ended
    }

    /// Drops a share that never came to anything.
    fn expire(&mut self, tab: u64, number: u64) -> bool {
        let stale = self
            .active
            .get(&tab)
            .is_some_and(|share| share.number == number && !share.live);
        if stale {
            self.ended(tab);
        }
        stale
    }

    /// Takes in a share from a tab that came from another window.
    fn adopt(&mut self, tab: u64, share: Share) -> u64 {
        self.shares += 1;
        let number = self.shares;
        self.active.insert(tab, Share { number, ..share });
        number
    }

    fn share_of(&self, tab: u64) -> Option<u64> {
        self.active.get(&tab).map(|share| share.number)
    }
}

struct OpenPicker {
    window: WindowHandle<SharePicker>,
    tab: u64,
    request: String,
    /// The site that asked, which the picker names.
    origin: String,
}

/// One window's sharing.
#[derive(Default)]
pub(super) struct Sharing {
    state: ShareState,
    picker: Option<OpenPicker>,
}

/// Answers a script's hello with its token.
fn say_hello(webview: &Entity<Webview>, origin: &str, cx: &mut App) {
    let token = open_channel(webview, origin, cx);
    let reply = reply_script(RECEIVER, &json!({ "token": token }));
    webview.read(cx).eval(&reply);
}

/// Hands `reply` to the page's script, with the token that tells it the
/// reply is the app's: the page can call the script's receiver too, and must
/// not get to say which source was picked.
fn reply_to_share(webview: &Entity<Webview>, mut reply: Value, cx: &mut App) {
    let Some(origin) = origin_of(&webview.read(cx).url()) else {
        return;
    };
    reply["token"] = Value::String(open_channel(webview, &origin, cx));
    webview.read(cx).eval(&reply_script(RECEIVER, &reply));
}

/// See [`super::page_events::wants_a_tab`].
pub(super) fn wants_a_tab(webview: &Entity<Webview>, text: &str, cx: &mut App) -> bool {
    let (Some((message, token)), Some(origin)) = (parse(text), origin_of(&webview.read(cx).url()))
    else {
        return false;
    };
    if message == Message::Hello {
        say_hello(webview, &origin, cx);
        return false;
    }
    message != Message::Ready && channel_trusts(webview, token.as_deref(), &origin, cx)
}

impl BrowserWindow {
    /// Lets a chosen source through without a strip, and notices a tab going
    /// away with its capture.
    pub(super) fn watch_sharing(
        tab_id: u64,
        webview: &Entity<Webview>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.observe(webview, move |this, webview, cx| {
            let video = webview.read(cx).media_access().camera;
            if this.sharing.state.video_reported(tab_id, video) {
                cx.notify();
            }
            let page = webview.read(cx);
            let screen: Vec<(u64, String)> = page
                .permission_requests()
                .into_iter()
                .filter(|request| is_screen_only(&request.wants))
                .map(|request| (request.id, request.origin))
                .collect();
            if screen.is_empty() {
                return;
            }
            let chosen = this
                .sharing
                .state
                .take_ticket(tab_id, &screen, Instant::now());
            if let Some(id) = chosen {
                page.answer_permission(id, true);
                this.share_started(tab_id, cx);
            }
        })
        .detach();
        let handle = window.window_handle().downcast::<BrowserWindow>();
        cx.observe_release(webview, move |this, _, cx| {
            this.sharing.state.ended(tab_id);
            this.close_picker_of(tab_id, cx);
            if let Some(handle) = handle {
                this.forget_notifications(tab_id, handle, cx);
            }
            cx.notify();
        })
        .detach();
    }

    /// The user allowed the screen in the strip: the way in when the script
    /// fell back on the original `getDisplayMedia`, or was not there at all.
    pub(super) fn on_screen_allowed(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        self.share_started(tab_id, cx);
    }

    fn share_started(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        self.sharing.state.started(tab_id);
        if let Some(number) = self.sharing.state.share_of(tab_id) {
            self.expire_share(tab_id, number, cx);
        }
        cx.notify();
    }

    /// A share the engine never reports was refused or failed on the way, so
    /// there is nothing to stop.
    fn expire_share(&self, tab_id: u64, number: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(TICKET_LIFETIME).await;
            this.update(cx, |this, cx| {
                if this.sharing.state.expire(tab_id, number) {
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    /// Lets go of a tab going to another window. A picker open for it is
    /// turned down: the page would have to answer to a window it has left.
    pub(super) fn share_leaving(
        &mut self,
        tab_id: u64,
        webview: Option<&Entity<Webview>>,
        cx: &mut App,
    ) -> Option<Share> {
        let picker = self.sharing.picker.take_if(|open| open.tab == tab_id);
        if let Some(open) = picker {
            if let Some(webview) = webview {
                let reply = json!({ "id": open.request, "event": "cancelled" });
                reply_to_share(webview, reply, cx);
            }
            close_overlay(open.window.into(), cx);
        }
        let share = self.sharing.state.active.get(&tab_id).copied();
        self.sharing.state.ended(tab_id);
        share
    }

    /// The other end of [`Self::share_leaving`].
    pub(super) fn share_arrived(&mut self, tab_id: u64, share: Share, cx: &mut Context<Self>) {
        let number = self.sharing.state.adopt(tab_id, share);
        self.expire_share(tab_id, number, cx);
    }

    /// A message from a page's capture script.
    pub(super) fn on_share_message(
        &mut self,
        tab_id: u64,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Some((message, token)), Some(webview)) = (parse(text), self.tab_webview(tab_id))
        else {
            return;
        };
        let Some(origin) = origin_of(&webview.read(cx).url()) else {
            return;
        };
        if message == Message::Hello {
            say_hello(&webview, &origin, cx);
            return;
        }
        if !channel_trusts(&webview, token.as_deref(), &origin, cx) {
            return;
        }
        match message {
            Message::Hello => {}
            // Nothing set aside for the last document is for this one. If it
            // was sharing, the engine will say when that has ended.
            Message::Ready => {
                self.sharing.state.tickets.remove(&tab_id);
                self.close_picker_of(tab_id, cx);
            }
            Message::Pick { id } => {
                // Only the page in front of the user may interrupt, and only
                // one at a time.
                let allowed = self.active == Some(tab_id)
                    && window.is_window_active()
                    && self.sharing.picker.is_none();
                let opened = allowed && self.open_picker(tab_id, &id, &origin, window, cx);
                let event = if opened { "opened" } else { "refused" };
                reply_to_share(&webview, json!({ "id": id, "event": event }), cx);
            }
            // The script asks for the source as soon as it hears back, and
            // nothing waiting before now was its request.
            Message::Capturing { id } => {
                let newest = webview
                    .read(cx)
                    .permission_requests()
                    .iter()
                    .map(|request| request.id)
                    .max()
                    .unwrap_or(0);
                let armed = self
                    .sharing
                    .state
                    .arm(tab_id, &origin, newest, Instant::now());
                let event = if armed { "armed" } else { "refused" };
                reply_to_share(&webview, json!({ "id": id, "event": event }), cx);
            }
            // Any share already running goes on, and one that never started
            // expires.
            Message::Failed { id } => {
                self.sharing.state.tickets.remove(&tab_id);
                reply_to_share(&webview, json!({ "id": id, "event": "retry" }), cx);
            }
        }
        cx.notify();
    }

    fn open_picker(
        &mut self,
        tab_id: u64,
        request: &str,
        origin: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(browser) = window.window_handle().downcast::<BrowserWindow>() else {
            return false;
        };
        let has_access = screen_capture::has_access();
        if !has_access {
            screen_capture::request_access();
        }
        let sources = if has_access {
            screen_capture::sources()
        } else {
            Vec::new()
        };
        let parent = window.bounds();
        let panel = size(px(PICKER_WIDTH), px(PICKER_HEIGHT));
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds {
                origin: point(
                    parent.origin.x + (parent.size.width - panel.width) / 2.,
                    parent.origin.y + (parent.size.height - panel.height) / 2.,
                ),
                size: panel,
            })),
            titlebar: None,
            focus: true,
            show: true,
            kind: WindowKind::PopUp,
            is_movable: true,
            is_resizable: false,
            is_minimizable: false,
            display_id: window.display(cx).map(|display| display.id()),
            window_background: WindowBackgroundAppearance::Transparent,
            ..Default::default()
        };
        let host = SharedString::from(display_host(origin));
        let request = request.to_string();
        let asked = request.clone();
        let opened = cx.open_window(options, move |window, cx| {
            cx.new(|cx| {
                SharePicker::new(
                    browser, tab_id, request, host, has_access, sources, window, cx,
                )
            })
        });
        match opened {
            Ok(handle) => {
                self.sharing.picker = Some(OpenPicker {
                    window: handle,
                    tab: tab_id,
                    request: asked,
                    origin: origin.to_string(),
                });
                true
            }
            Err(error) => {
                log::error!("could not open the share picker: {error}");
                false
            }
        }
    }

    fn close_picker_of(&mut self, tab_id: u64, cx: &mut App) {
        if self
            .sharing
            .picker
            .as_ref()
            .is_some_and(|open| open.tab == tab_id)
        {
            if let Some(open) = self.sharing.picker.take() {
                close_overlay(open.window.into(), cx);
            }
        }
    }

    /// The picker closed, on `source` or on nothing.
    fn on_picked(
        &mut self,
        tab_id: u64,
        request: &str,
        source: Option<SourceKind>,
        cx: &mut Context<Self>,
    ) {
        let picker = self.sharing.picker.take();
        let Some(webview) = self.tab_webview(tab_id) else {
            return;
        };
        let reply = match (source, picker) {
            (Some(source), Some(picker)) if picker.tab == tab_id => {
                self.sharing
                    .state
                    .source_chosen(tab_id, &picker.origin, Instant::now());
                json!({ "id": request, "event": "picked", "source": source.media_id() })
            }
            _ => json!({ "id": request, "event": "cancelled" }),
        };
        reply_to_share(&webview, reply, cx);
    }

    /// Stops a tab's capture: by asking the page, whose script holds the
    /// tracks, and by reloading it if the share is still up after that.
    fn stop_sharing(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        let (Some(webview), Some(share)) = (
            self.tab_webview(tab_id),
            self.sharing.state.share_of(tab_id),
        ) else {
            return;
        };
        reply_to_share(&webview, json!({ "stop": true }), cx);
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(STOP_GRACE).await;
            this.update(cx, |this, cx| {
                if this.sharing.state.share_of(tab_id) == Some(share) {
                    webview.read(cx).reload();
                    this.show_toast("The page kept sharing, so it was reloaded.", cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// A lasting row per tab sharing, in any space, above the space switcher.
    pub(super) fn render_sharing(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let rows: Vec<_> = self
            .all_tabs()
            .filter(|tab| self.sharing.state.share_of(tab.id).is_some())
            .map(|tab| self.render_share_row(tab.id, &tab.url(cx), cx))
            .collect();
        (!rows.is_empty()).then(|| {
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .gap_1()
                .py_1()
                .children(rows)
                .into_any_element()
        })
    }

    fn render_share_row(&self, tab_id: u64, url: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let host = display_host(url);
        div()
            .id(ElementId::NamedInteger("share".into(), tab_id))
            .flex()
            .items_center()
            .gap_2()
            .h(px(34.))
            .pl_2()
            .pr_1()
            .rounded(px(8.))
            .bg(rgba(0xff6b6b24))
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(move |this, _, window, cx| this.activate(tab_id, window, cx)))
            .child(icon("screen-share", rgb(SHARE_RED)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_xs()
                    .text_color(rgba(colors().text))
                    .child(SharedString::from(format!("Sharing with {host}"))),
            )
            .child(
                div()
                    .id(ElementId::NamedInteger("stop-share".into(), tab_id))
                    .flex_shrink_0()
                    .px_2()
                    .py(px(3.))
                    .rounded(px(6.))
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(SHARE_RED))
                    .hover(|style| style.bg(rgba(0xff6b6b33)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.stop_sharing(tab_id, cx);
                    }))
                    .child("Stop"),
            )
    }
}

fn is_screen_only(wants: &MediaPermissions) -> bool {
    wants.screen && !wants.camera && !wants.microphone
}

/// Where the user chooses what to share. It floats in a window of its own,
/// since nothing in the browser window can cover a page.
pub(super) struct SharePicker {
    browser: WindowHandle<BrowserWindow>,
    tab: u64,
    request: String,
    host: SharedString,
    has_access: bool,
    sources: Vec<Source>,
    thumbnails: HashMap<usize, Arc<RenderImage>>,
    selected: Option<usize>,
    focus: FocusHandle,
}

impl SharePicker {
    #[allow(clippy::too_many_arguments)]
    fn new(
        browser: WindowHandle<BrowserWindow>,
        tab: u64,
        request: String,
        host: SharedString,
        has_access: bool,
        sources: Vec<Source>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let kinds: Vec<SourceKind> = sources.iter().map(|source| source.kind).collect();
        // One by one, so that the list is usable right away and fills in.
        cx.spawn(async move |this, cx| {
            for (index, kind) in kinds.into_iter().enumerate() {
                let picture = cx
                    .background_spawn(async move { screen_capture::thumbnail(kind) })
                    .await;
                let Some(picture) = picture.and_then(render_thumbnail) else {
                    continue;
                };
                let open = this.update(cx, |this, cx| {
                    this.thumbnails.insert(index, picture);
                    cx.notify();
                });
                if open.is_err() {
                    break;
                }
            }
        })
        .detach();
        Self {
            browser,
            tab,
            request,
            host,
            has_access,
            sources,
            thumbnails: HashMap::new(),
            selected: None,
            focus,
        }
    }

    fn finish(&mut self, share: bool, window: &mut Window, cx: &mut Context<Self>) {
        let source = self
            .selected
            .filter(|_| share)
            .and_then(|index| self.sources.get(index))
            .map(|source| source.kind);
        let (tab, request) = (self.tab, std::mem::take(&mut self.request));
        self.browser
            .update(cx, |browser, _, cx| {
                browser.on_picked(tab, &request, source, cx)
            })
            .ok();
        window.remove_window();
    }

    fn on_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        match event.keystroke.key.as_str() {
            "escape" => self.finish(false, window, cx),
            "enter" if self.selected.is_some() => self.finish(true, window, cx),
            _ => {}
        }
    }

    fn render_section(
        &self,
        title: &'static str,
        wanted: fn(&SourceKind) -> bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let cards: Vec<_> = self
            .sources
            .iter()
            .enumerate()
            .filter(|(_, source)| wanted(&source.kind))
            .map(|(index, source)| self.render_card(index, source, cx))
            .collect();
        (!cards.is_empty()).then(|| {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba(colors().text_dim))
                        .child(title),
                )
                .child(div().flex().flex_wrap().gap_2().children(cards))
                .into_any_element()
        })
    }

    fn render_card(
        &self,
        index: usize,
        source: &Source,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let selected = self.selected == Some(index);
        let picture = self.thumbnails.get(&index).cloned();
        div()
            .id(("source", index))
            .flex()
            .flex_col()
            .gap_1()
            .w(px(CARD_WIDTH))
            .p_1()
            .rounded(px(8.))
            .border_1()
            .border_color(rgba(if selected {
                colors().accent
            } else {
                0x00000000
            }))
            .cursor_pointer()
            .hover(|style| style.bg(rgba(colors().glass_hover)))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(move |this, _, _, cx| {
                this.selected = Some(index);
                cx.notify();
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w_full()
                    .h(px(CARD_PICTURE_HEIGHT))
                    .rounded(px(6.))
                    .overflow_hidden()
                    .bg(rgba(colors().glass))
                    .map(|frame| match picture {
                        Some(picture) => frame.child(
                            img(ImageSource::Render(picture))
                                .size_full()
                                .object_fit(ObjectFit::Contain),
                        ),
                        None => frame.child(icon(
                            if matches!(source.kind, SourceKind::Screen(_)) {
                                "screen-share"
                            } else {
                                "world"
                            },
                            rgba(colors().text_dim),
                        )),
                    }),
            )
            .child(
                div()
                    .truncate()
                    .text_xs()
                    .text_color(rgba(colors().text))
                    .child(SharedString::from(source.name.clone())),
            )
    }

    fn render_button(
        &self,
        id: &'static str,
        label: &'static str,
        primary: bool,
        on_click: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_3()
            .py(px(5.))
            .rounded(px(8.))
            .text_sm()
            .cursor_pointer()
            .when(primary, |button| {
                button
                    .bg(rgba(colors().accent))
                    .text_color(rgba(colors().on_accent))
                    .font_weight(FontWeight::MEDIUM)
                    .hover(|style| style.opacity(0.9))
            })
            .when(!primary, |button| {
                button
                    .text_color(rgba(colors().text_dim))
                    .hover(|style| style.bg(rgba(colors().glass_hover)))
            })
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(move |this, _, window, cx| on_click(this, window, cx)))
            .child(label)
    }

    /// What the user sees until macOS lets Orbit look at the screen. Nothing
    /// can be listed before that, and capturing would give the page a blank
    /// picture.
    fn render_no_access(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .justify_center()
            .gap_2()
            .px_4()
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba(colors().text))
                    .child(concat!(
                        crate::brand::short_name!(),
                        " needs Screen Recording permission"
                    )),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgba(colors().text_dim))
                    .child(concat!(
                        "Turn on ",
                        crate::brand::name!(),
                        " in Privacy & Security, then reopen ",
                        crate::brand::short_name!(),
                        "."
                    )),
            )
            .child(div().flex().pt_2().child(self.render_button(
                "open-settings",
                "Open System Settings",
                true,
                |_, _, cx| cx.open_url(PRIVACY_SETTINGS),
                cx,
            )))
    }
}

impl Render for SharePicker {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let list = div()
            .id("share-sources")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .overflow_y_scroll()
            .children(self.render_section(
                "Screens",
                |kind| matches!(kind, SourceKind::Screen(_)),
                cx,
            ))
            .children(self.render_section(
                "Windows",
                |kind| matches!(kind, SourceKind::Window(_)),
                cx,
            ));
        floating_glass()
            .id("share-picker")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded(px(14.))
            .overflow_hidden()
            .on_mouse_down(MouseButton::Left, window_drag_handle)
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba(colors().text))
                    .child(SharedString::from(format!(
                        "Choose what to share with {}",
                        self.host
                    ))),
            )
            .map(|panel| {
                if self.has_access {
                    panel.child(list)
                } else {
                    panel.child(self.render_no_access(cx))
                }
            })
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .justify_end()
                    .gap_1()
                    .child(self.render_button(
                        "cancel-share",
                        "Cancel",
                        false,
                        |this, window, cx| this.finish(false, window, cx),
                        cx,
                    ))
                    .when(self.has_access, |row| {
                        row.child(
                            div()
                                .when(self.selected.is_none(), |button| button.opacity(0.5))
                                .child(self.render_button(
                                    "confirm-share",
                                    "Share",
                                    true,
                                    |this, window, cx| {
                                        if this.selected.is_some() {
                                            this.finish(true, window, cx);
                                        }
                                    },
                                    cx,
                                )),
                        )
                    }),
            )
    }
}

fn render_thumbnail(picture: screen_capture::Thumbnail) -> Option<Arc<RenderImage>> {
    let frame = image::RgbaImage::from_raw(picture.width, picture.height, picture.bgra)?;
    Some(Arc::new(RenderImage::new(vec![image::Frame::new(frame)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pick_reads_back_from_its_message() {
        let (message, token) = parse(r#"{"kind":"pick","id":"r0","token":"t"}"#).unwrap();
        assert_eq!(message, Message::Pick { id: "r0".into() });
        assert_eq!(token.as_deref(), Some("t"));
    }

    #[test]
    fn a_request_id_only_gets_through_if_it_is_a_plain_name() {
        assert!(parse(r#"{"kind":"pick"}"#).is_none());
        assert!(parse(r#"{"kind":"pick","id":"');alert(1)//"}"#).is_none());
        assert!(parse(r#"{"kind":"failed","id":7}"#).is_none());
        assert!(parse(r#"{"kind":"share everything"}"#).is_none());
    }

    const MEET: &str = "https://meet.google.com/";

    fn screen(id: u64, origin: &str) -> (u64, String) {
        (id, origin.to_string())
    }

    #[test]
    fn a_capturing_message_reads_back_too() {
        let (message, _) = parse(r#"{"kind":"capturing","id":"r1","token":"t"}"#).unwrap();
        assert_eq!(message, Message::Capturing { id: "r1".into() });
    }

    #[test]
    fn an_armed_source_lets_the_next_request_through_once() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        assert!(state.arm(1, MEET, 4, now));
        assert_eq!(state.take_ticket(2, &[screen(5, MEET)], now), None);
        assert_eq!(state.take_ticket(1, &[screen(5, MEET)], now), Some(5));
        assert_eq!(state.take_ticket(1, &[screen(6, MEET)], now), None);
    }

    #[test]
    fn a_chosen_source_does_nothing_until_it_is_armed() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        // The page asking for itself, between the pick and the script.
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], now), None);
        // That request stays the strip's once the script arms the ticket.
        assert!(state.arm(1, MEET, 1, now));
        assert_eq!(
            state.take_ticket(1, &[screen(1, MEET), screen(2, MEET)], now),
            Some(2)
        );
    }

    #[test]
    fn a_ticket_is_armed_once() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        assert!(state.arm(1, MEET, 0, now));
        assert!(!state.arm(1, MEET, 0, now));
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], now), None);
    }

    #[test]
    fn two_new_requests_at_once_both_go_to_the_strip() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        state.arm(1, MEET, 0, now);
        let both = [screen(1, MEET), screen(2, MEET)];
        assert_eq!(state.take_ticket(1, &both, now), None);
        assert_eq!(state.take_ticket(1, &both[1..], now), None);
    }

    #[test]
    fn an_armed_ticket_lasts_a_second() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        state.arm(1, MEET, 0, now);
        let late = now + ARMED_LIFETIME;
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], late), None);
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], now), None);
    }

    #[test]
    fn a_chosen_source_is_only_for_the_site_it_was_chosen_for() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        assert!(!state.arm(1, "https://ads.example/", 0, now));
        // And the ticket is spent: the real site has to ask again.
        assert!(!state.arm(1, MEET, 0, now));
        state.source_chosen(1, MEET, now);
        state.arm(1, MEET, 0, now);
        let frame = [screen(1, "https://ads.example/")];
        assert_eq!(state.take_ticket(1, &frame, now), None);
        assert_eq!(state.take_ticket(1, &[screen(2, MEET)], now), None);
    }

    #[test]
    fn the_engine_s_spelling_of_the_origin_still_matches() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        assert!(state.arm(1, "https://Meet.Google.com/call", 0, now));
        let request = [screen(1, "https://Meet.Google.com")];
        assert_eq!(state.take_ticket(1, &request, now), Some(1));
    }

    #[test]
    fn a_page_without_a_chosen_source_goes_through_the_strip() {
        let mut state = ShareState::default();
        let now = Instant::now();
        assert!(!state.arm(1, MEET, 0, now));
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], now), None);
    }

    #[test]
    fn a_chosen_source_does_not_wait_forever() {
        let mut state = ShareState::default();
        let chosen = Instant::now();
        state.source_chosen(1, MEET, chosen);
        assert!(!state.arm(1, MEET, 0, chosen + TICKET_LIFETIME));
    }

    #[test]
    fn a_failed_attempt_takes_its_way_through_the_strip_with_it() {
        let mut state = ShareState::default();
        let now = Instant::now();
        state.source_chosen(1, MEET, now);
        state.arm(1, MEET, 0, now);
        state.ended(1);
        assert_eq!(state.take_ticket(1, &[screen(1, MEET)], now), None);
    }

    #[test]
    fn only_the_engine_ends_a_share() {
        let mut state = ShareState::default();
        state.started(1);
        // Reported before the capture has got going.
        assert!(!state.video_reported(1, false));
        assert!(state.share_of(1).is_some());
        assert!(!state.video_reported(1, true));
        assert!(state.video_reported(1, false));
        assert_eq!(state.share_of(1), None);
    }

    #[test]
    fn a_share_that_never_went_live_expires_but_a_live_one_does_not() {
        let mut state = ShareState::default();
        state.started(1);
        let number = state.share_of(1).unwrap();
        state.video_reported(1, true);
        assert!(!state.expire(1, number));
        assert!(state.share_of(1).is_some());
        state.started(2);
        let number = state.share_of(2).unwrap();
        assert!(state.expire(2, number));
    }

    #[test]
    fn a_second_try_does_not_forget_the_first_share_is_live() {
        let mut state = ShareState::default();
        state.started(1);
        state.video_reported(1, true);
        state.started(1);
        let number = state.share_of(1).unwrap();
        assert!(!state.expire(1, number));
    }

    #[test]
    fn a_share_can_move_to_another_window() {
        let mut from = ShareState::default();
        from.started(1);
        from.video_reported(1, true);
        let share = from.active[&1];
        let mut to = ShareState::default();
        to.adopt(7, share);
        assert!(to.video_reported(7, false));
    }

    #[test]
    fn a_new_share_is_not_mistaken_for_the_one_being_stopped() {
        let mut state = ShareState::default();
        state.started(1);
        let stopping = state.share_of(1);
        state.ended(1);
        assert_eq!(state.share_of(1), None);
        state.started(1);
        assert_ne!(state.share_of(1), stopping);
    }

    #[test]
    fn only_a_plain_screen_request_can_use_a_chosen_source() {
        let screen = MediaPermissions {
            screen: true,
            ..Default::default()
        };
        assert!(is_screen_only(&screen));
        assert!(!is_screen_only(&MediaPermissions {
            camera: true,
            ..screen
        }));
        assert!(!is_screen_only(&MediaPermissions::default()));
    }
}
