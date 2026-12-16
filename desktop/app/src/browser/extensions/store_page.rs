//! The Chrome Web Store's install button, made to work.
//!
//! `page_scripts/web_store.js` puts a button of its own over the store's
//! greyed one, and it is the only way in from the store. Pressing it asks for
//! the extension the tab shows: the hub fetches it and checks it as any
//! other, and then the user is asked, as Chrome asks, in a prompt over the
//! page that nothing in the page can reach (`install_prompt.rs`). The page
//! can only ask, from the store, for the extension its address already names,
//! and only for a real click in the tab in front. What the button shows is
//! sent from here, with the color of the tab's space for its shimmer.

use std::collections::HashMap;

use gpui::{App, Context, Entity, Window};
use gpui_cef::Webview;
use serde_json::{json, Value};

use super::{hub_for, install_prompt::OpenPrompt, Hub, Offer};
use crate::{
    browser::{
        page_events::{channel_trusts, open_channel},
        BrowserWindow,
    },
    extensions::{self, is_extension_id, store_id},
    page_channel::{open_envelope, origin_of, reply_script},
};

/// What the script's messages start with, among a page's.
pub(in crate::browser) const PREFIX: &str = "orbit-store:";
const RECEIVER: &str = "__orbitWebStore";
/// The store's origins, as [`origin_of`] writes them.
const STORE_ORIGINS: [&str; 2] = [
    "https://chromewebstore.google.com/",
    "https://chrome.google.com/",
];

#[derive(Debug, PartialEq, Eq)]
enum Message {
    Hello,
    /// The token arrived: a new document is up in the tab.
    Ready,
    /// The page shows this extension now, and the button for it.
    Page {
        id: String,
    },
    Add {
        id: String,
    },
}

fn parse(text: &str) -> Option<(Message, Option<String>)> {
    let envelope = open_envelope(text)?;
    let id = || {
        envelope
            .body
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| is_extension_id(id))
            .map(str::to_string)
    };
    let message = match envelope.kind.as_str() {
        "hello" => Message::Hello,
        "ready" => Message::Ready,
        "page" => Message::Page { id: id()? },
        "add" => Message::Add { id: id()? },
        _ => return None,
    };
    Some((message, envelope.token))
}

/// What the button says about an extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ButtonState {
    Available,
    /// Being fetched, or put in place once accepted.
    Adding,
    /// Waiting on the user, in the prompt over the page.
    Confirm,
    Added,
    Failed,
}

impl ButtonState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Adding => "adding",
            Self::Confirm => "confirm",
            Self::Added => "added",
            Self::Failed => "failed",
        }
    }
}

/// What a button was last told: its state, and its space's color, as RGB.
type Told = (ButtonState, u32);

/// The store pages in a window whose script has the button up, by tab: the
/// extension each shows, and what its button was last told.
#[derive(Default)]
pub(in crate::browser) struct StorePages {
    pub(super) pages: HashMap<u64, (String, Option<Told>)>,
    /// The question before adding, while it is open.
    pub(super) prompt: Option<OpenPrompt>,
}

impl Hub {
    /// What the button on `id`'s page should say.
    pub(super) fn button_state(&self, id: &str) -> ButtonState {
        let asked = self.store_request.as_deref() == Some(id);
        let is_it = |target: &std::path::Path| extensions::folder_key(target) == id;
        match &self.offer {
            Some(Offer::Fetching) if asked => ButtonState::Adding,
            Some(Offer::Ready { items, .. })
                if asked && items.iter().any(|item| is_it(&item.target)) =>
            {
                ButtonState::Confirm
            }
            Some(Offer::Failed(_)) if asked => ButtonState::Failed,
            _ if self.installing.iter().any(|key| key == id) => ButtonState::Adding,
            _ if self.has(id) => ButtonState::Added,
            _ => ButtonState::Available,
        }
    }

    /// The button on `id`'s page was pressed. Nothing happens while another
    /// extension waits on the user: its offer is not this page's to replace.
    fn add_from_store_page(&mut self, id: String, cx: &mut Context<Self>) {
        if self.has(&id) || self.installing.contains(&id) {
            return;
        }
        match &self.offer {
            None => {}
            Some(Offer::Failed(_)) => self.dismiss_offer(cx),
            Some(_) => return,
        }
        self.fetch_from_store(id, true, cx);
    }
}

/// Answers a script's hello with its token.
fn say_hello(webview: &Entity<Webview>, origin: &str, cx: &mut App) {
    let token = open_channel(webview, origin, cx);
    let reply = reply_script(RECEIVER, &json!({ "token": token }));
    webview.read(cx).eval(&reply);
}

impl BrowserWindow {
    /// A message from a store page's button. Only the store's own origin is
    /// heard, whatever the message says.
    pub(in crate::browser) fn on_store_message(
        &mut self,
        tab_id: u64,
        text: &str,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let (Some((message, token)), Some(webview)) = (parse(text), self.tab_webview(tab_id))
        else {
            return;
        };
        let url = webview.read(cx).url();
        let Some(origin) =
            origin_of(&url).filter(|origin| STORE_ORIGINS.contains(&origin.as_str()))
        else {
            return;
        };
        if message == Message::Hello {
            say_hello(&webview, &origin, cx);
            return;
        }
        if !channel_trusts(&webview, token.as_deref(), &origin, cx) {
            return;
        }
        // The address is the app's to read: an id it does not name is not
        // the page's to ask about.
        let shown = store_id(&url);
        match message {
            Message::Hello => {}
            Message::Ready => {
                self.store_pages.pages.remove(&tab_id);
            }
            Message::Page { id } => {
                if shown.as_deref() != Some(id.as_str()) {
                    return;
                }
                self.store_pages.pages.insert(tab_id, (id, None));
                self.sync_store_buttons(cx);
            }
            Message::Add { id } => {
                let pressed = shown.as_deref() == Some(id.as_str())
                    && self.active == Some(tab_id)
                    && window.is_window_active();
                // Whatever comes of it, the button hears where things stand:
                // it already shows the press. Even in a window the tab came
                // to since it said hello.
                if pressed {
                    self.store_pages.pages.insert(tab_id, (id.clone(), None));
                    if let Some(hub) = self.space_hub(cx) {
                        hub.update(cx, |hub, cx| hub.add_from_store_page(id, cx));
                    }
                } else if let Some(page) = self.store_pages.pages.get_mut(&tab_id) {
                    page.1 = None;
                }
                self.sync_store_buttons(cx);
            }
        }
    }

    /// Tells each store page's button what it should say now, where that has
    /// changed. A page gone, or gone to another extension, is let go.
    pub(in crate::browser) fn sync_store_buttons(&mut self, cx: &mut Context<Self>) {
        if self.store_pages.pages.is_empty() {
            return;
        }
        let pages: Vec<_> = self
            .store_pages
            .pages
            .iter()
            .map(|(tab_id, (id, told))| (*tab_id, id.clone(), *told))
            .collect();
        for (tab_id, id, told) in pages {
            let tab = self.all_tabs().find(|tab| tab.id == tab_id);
            let page = tab.and_then(|tab| Some((tab.webview.clone()?, tab.profile.clone())));
            let Some((webview, profile)) = page.filter(|(webview, _)| {
                store_id(&webview.read(cx).url()).as_deref() == Some(id.as_str())
            }) else {
                self.store_pages.pages.remove(&tab_id);
                continue;
            };
            // The tab's own profile's: a space can have extensions of its own.
            let state = hub_for(profile.as_deref(), cx)
                .map_or(ButtonState::Available, |hub| hub.read(cx).button_state(&id));
            // Bright whatever the mode: the button is black or white by the
            // store's page, and the space's color is the light on it.
            let color = self.space_of(tab_id).theme.glow();
            if told != Some((state, color)) {
                self.store_pages
                    .pages
                    .insert(tab_id, (id.clone(), Some((state, color))));
                let reply = json!({
                    "id": id,
                    "state": state.as_str(),
                    "color": format!("#{color:06x}"),
                });
                webview.read(cx).eval(&reply_script(RECEIVER, &reply));
            }
        }
    }

    /// The space `tab_id` is in, the current one if none.
    pub(super) fn space_of(&self, tab_id: u64) -> &crate::browser::Space {
        let has_it = |space: &&crate::browser::Space| {
            space
                .tabs
                .iter()
                .chain(&space.favorites)
                .any(|tab| tab.id == tab_id)
        };
        self.spaces
            .iter()
            .find(has_it)
            .unwrap_or_else(|| self.space())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "ddkjiahejlhfcafbddmgiahcphecmpfh";

    #[test]
    fn only_an_extension_id_is_asked_about() {
        let add = format!(r#"{{"kind":"add","id":"{ID}","token":"t"}}"#);
        assert_eq!(
            parse(&add),
            Some((Message::Add { id: ID.into() }, Some("t".into())))
        );
        assert!(parse(r#"{"kind":"add","id":"../../etc"}"#).is_none());
        assert!(parse(r#"{"kind":"add"}"#).is_none());
        assert!(parse(r#"{"kind":"install","id":"x"}"#).is_none());
    }

    #[test]
    fn the_store_is_known_by_its_origin() {
        for url in [
            "https://chromewebstore.google.com/detail/x/abc",
            "https://chrome.google.com/webstore/detail/abc",
        ] {
            let origin = origin_of(url).unwrap();
            assert!(STORE_ORIGINS.contains(&origin.as_str()), "{url}");
        }
        let elsewhere = origin_of("https://chromewebstore.google.com.evil.example/").unwrap();
        assert!(!STORE_ORIGINS.contains(&elsewhere.as_str()));
    }
}
