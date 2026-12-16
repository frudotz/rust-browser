//! Web notifications. Alloy-style pages have none, so
//! `page_scripts/notifications.js` stands in for `Notification` and asks here.
//!
//! This is the part that needs no window: reading what pages ask for, and
//! keeping track of what is on screen and where a click on it should go.
//! `browser/notifications.rs` connects it to tabs, `system` to macOS.
//!
//! Only pages that are open can notify. A service worker's push with the page
//! closed needs a push service, which Orbit does not have.

use std::collections::VecDeque;

use serde_json::Value;

use crate::page_channel::{is_page_id, is_secure, open_envelope};

pub mod system;

/// What the script's messages start with, among a page's.
pub const PREFIX: &str = "orbit-notify:";
/// The function the script takes replies at.
pub const RECEIVER: &str = "__orbitNotifications";

/// Longer than any banner shows, and the rest is a page's to waste.
const MAX_TITLE: usize = 256;
const MAX_BODY: usize = 1024;
const MAX_TAG: usize = 128;
/// How many notifications are remembered for a click to find, across every
/// page. macOS keeps them far from forever anyway.
const MAX_DELIVERIES: usize = 256;

/// What a site may do, as `Notification.permission` puts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Default,
    Granted,
    Denied,
}

impl Permission {
    /// `remembered` is the user's answer for `origin`, if they gave one. An
    /// insecure page, or something that is no site at all, gets a no here as
    /// it would in Chrome.
    pub fn of(origin: Option<&str>, remembered: Option<bool>) -> Self {
        match (origin, remembered) {
            (Some(origin), _) if !is_secure(origin) => Self::Denied,
            (None, _) | (_, Some(false)) => Self::Denied,
            (_, Some(true)) => Self::Granted,
            (_, None) => Self::Default,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Granted => "granted",
            Self::Denied => "denied",
        }
    }
}

/// One thing a page wants shown, cleaned of what it should not contain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: String,
    pub title: String,
    pub body: String,
    pub tag: String,
    pub silent: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    Hello,
    /// The token arrived: a new document is up in the tab.
    Ready,
    Ask,
    Show(Notice),
    Close {
        id: String,
    },
}

/// Reads a message from a page, and the token it quotes. `None` for anything
/// malformed.
pub fn parse(text: &str) -> Option<(Message, Option<String>)> {
    let envelope = open_envelope(text)?;
    let id = || {
        envelope
            .body
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| is_page_id(id))
            .map(str::to_string)
    };
    let text = |name: &str, limit: usize| {
        envelope
            .body
            .get(name)
            .and_then(Value::as_str)
            .map(|text| clean(text, limit))
    };
    let message = match envelope.kind.as_str() {
        "hello" => Message::Hello,
        "ready" => Message::Ready,
        "ask" => Message::Ask,
        "show" => Message::Show(Notice {
            id: id()?,
            title: text("title", MAX_TITLE)?,
            body: text("body", MAX_BODY).unwrap_or_default(),
            tag: text("tag", MAX_TAG).unwrap_or_default(),
            silent: envelope
                .body
                .get("silent")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }),
        "close" => Message::Close { id: id()? },
        _ => return None,
    };
    Some((message, envelope.token))
}

/// Cuts `text` to `limit` characters and takes out what could change how the
/// rest reads: control characters, and the marks that reorder text, which
/// could turn the words around a site's name.
fn clean(text: &str, limit: usize) -> String {
    let reorders = |c: char| matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars()
        .filter(|c| !reorders(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(limit)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The name macOS knows a notification by. The same tag from the same site
/// gets the same name, which is what makes the new one replace the old, in
/// any of that site's tabs.
pub fn system_id(origin: &str, notice: &Notice) -> String {
    if notice.tag.is_empty() {
        format!("{origin}#id:{}", notice.id)
    } else {
        format!("{origin}#tag:{}", notice.tag)
    }
}

/// A notification on screen, and the page it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery<T> {
    pub system_id: String,
    /// What the page calls it.
    pub page_id: String,
    pub target: T,
}

/// What is on screen. `T` says where a click goes.
#[derive(Debug)]
pub struct Deliveries<T> {
    list: VecDeque<Delivery<T>>,
}

impl<T> Default for Deliveries<T> {
    fn default() -> Self {
        Self {
            list: VecDeque::new(),
        }
    }
}

impl<T: PartialEq> Deliveries<T> {
    /// Keeps `delivery`, returning the one it replaces on screen.
    pub fn add(&mut self, delivery: Delivery<T>) -> Option<Delivery<T>> {
        let replaced = self.take(&delivery.system_id);
        if self.list.len() == MAX_DELIVERIES {
            self.list.pop_front();
        }
        self.list.push_back(delivery);
        replaced
    }

    pub fn take(&mut self, system_id: &str) -> Option<Delivery<T>> {
        let index = self
            .list
            .iter()
            .position(|delivery| delivery.system_id == system_id)?;
        self.list.remove(index)
    }

    /// Finds a notification by what `target`'s page calls it. Nothing can
    /// reach another page's this way, whatever id it claims.
    pub fn take_from_page(&mut self, target: &T, page_id: &str) -> Option<Delivery<T>> {
        let index = self
            .list
            .iter()
            .position(|delivery| delivery.target == *target && delivery.page_id == page_id)?;
        self.list.remove(index)
    }

    /// The system's name for a notification, while it is on screen.
    pub fn find(&self, system_id: &str) -> Option<&Delivery<T>> {
        self.list
            .iter()
            .find(|delivery| delivery.system_id == system_id)
    }

    /// What `from` showed now belongs to `to`, a page that changed windows.
    pub fn move_to(&mut self, from: &T, to: T)
    where
        T: Clone,
    {
        for delivery in &mut self.list {
            if delivery.target == *from {
                delivery.target = to.clone();
            }
        }
    }

    /// Lets go of everything `target` showed, returning it.
    pub fn take_all(&mut self, target: &T) -> Vec<Delivery<T>> {
        let (gone, kept) = std::mem::take(&mut self.list)
            .into_iter()
            .partition(|delivery| delivery.target == *target);
        self.list = kept;
        gone.into()
    }
}

/// Which macOS API delivers, once macOS has answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Center {
    /// `UNUserNotificationCenter`.
    Modern,
    /// `NSUserNotificationCenter`, for builds the modern one turns away: it
    /// wants a properly signed app, which an ad-hoc build is not.
    Legacy,
    /// Neither: the user said no in macOS.
    None,
}

impl Center {
    /// `failed` is `UNUserNotificationCenter` refusing to even ask, as
    /// opposed to the user saying no, which nothing should go around.
    pub fn after_asking(granted: bool, failed: bool) -> Self {
        match (granted, failed) {
            (true, _) => Self::Modern,
            (false, true) => Self::Legacy,
            (false, false) => Self::None,
        }
    }
}

/// What macOS needs to show one notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemNotice {
    pub id: String,
    pub title: String,
    /// Shown under the title. It comes from the tab's address, so a page
    /// cannot pass for another site.
    pub site: String,
    pub body: String,
    /// Groups a site's notifications in Notification Center.
    pub group: String,
    pub silent: bool,
}

/// Notifications held until macOS has said which way they go. Authorization
/// is asked for once, on the first one.
#[derive(Debug, Default)]
pub enum Gate<T> {
    #[default]
    Closed,
    Asking(Vec<T>),
    Open(Center),
}

/// What to do with something handed to a [`Gate`].
#[derive(Debug, PartialEq, Eq)]
pub enum Passed<T> {
    /// Send it, through this center.
    Send(T, Center),
    /// It is waiting. If this is true, it is the first: ask macOS now.
    Held { ask: bool },
}

impl<T> Gate<T> {
    pub fn pass(&mut self, item: T) -> Passed<T> {
        match self {
            Self::Open(center) => Passed::Send(item, *center),
            Self::Asking(held) => {
                held.push(item);
                Passed::Held { ask: false }
            }
            Self::Closed => {
                *self = Self::Asking(vec![item]);
                Passed::Held { ask: true }
            }
        }
    }

    /// Starts asking without anything to show yet, returning whether to ask
    /// macOS: a site was just allowed, so the system prompt belongs now.
    pub fn open_early(&mut self) -> bool {
        let closed = matches!(self, Self::Closed);
        if closed {
            *self = Self::Asking(Vec::new());
        }
        closed
    }

    /// macOS answered. Returns what was waiting for it.
    pub fn decide(&mut self, center: Center) -> Vec<T> {
        match std::mem::replace(self, Self::Open(center)) {
            Self::Asking(held) => held,
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "https://mail.google.com/";

    #[test]
    fn a_page_that_changed_windows_keeps_what_it_showed() {
        let mut deliveries = Deliveries::default();
        deliveries.add(Delivery {
            system_id: "a".into(),
            page_id: "n1".into(),
            target: 1,
        });
        deliveries.move_to(&1, 2);
        assert_eq!(
            deliveries.find("a").map(|delivery| delivery.target),
            Some(2)
        );
    }

    fn delivery(system_id: &str, page_id: &str, target: u32) -> Delivery<u32> {
        Delivery {
            system_id: system_id.into(),
            page_id: page_id.into(),
            target,
        }
    }

    fn notice(id: &str, tag: &str) -> Notice {
        Notice {
            id: id.into(),
            title: String::new(),
            body: String::new(),
            tag: tag.into(),
            silent: false,
        }
    }

    #[test]
    fn a_notification_reads_back_from_its_message() {
        let text = r#"{"kind":"show","token":"t","id":"n1","title":"Hi","body":"There","tag":"x","silent":true}"#;
        let (message, token) = parse(text).unwrap();
        assert_eq!(token.as_deref(), Some("t"));
        assert_eq!(
            message,
            Message::Show(Notice {
                id: "n1".into(),
                title: "Hi".into(),
                body: "There".into(),
                tag: "x".into(),
                silent: true,
            })
        );
    }

    #[test]
    fn only_a_title_and_an_id_are_needed() {
        let (message, _) = parse(r#"{"kind":"show","id":"n1","title":"Hi"}"#).unwrap();
        let Message::Show(notice) = message else {
            panic!("not a notification");
        };
        assert_eq!((notice.body.as_str(), notice.silent), ("", false));
    }

    #[test]
    fn a_notification_without_a_title_or_a_usable_id_is_dropped() {
        assert!(parse(r#"{"kind":"show","id":"n1"}"#).is_none());
        assert!(parse(r#"{"kind":"show","title":"Hi"}"#).is_none());
        assert!(parse(r#"{"kind":"show","id":"a'b","title":"Hi"}"#).is_none());
        assert!(parse(r#"{"kind":"show","id":"n1","title":7}"#).is_none());
        assert!(parse(r#"{"kind":"close"}"#).is_none());
        assert!(parse(r#"{"kind":"launch"}"#).is_none());
    }

    #[test]
    fn a_long_title_is_cut_short() {
        let text = format!(
            r#"{{"kind":"show","id":"n","title":"{}"}}"#,
            "é".repeat(MAX_TITLE * 2)
        );
        let Some((Message::Show(notice), _)) = parse(&text) else {
            panic!("not a notification");
        };
        assert_eq!(notice.title.chars().count(), MAX_TITLE);
    }

    #[test]
    fn nothing_in_the_text_can_rearrange_it() {
        assert_eq!(clean("  a\u{202e}b\u{2066}c\nd\u{0}e ", 100), "abc d e");
    }

    #[test]
    fn the_answer_decides_on_a_secure_site() {
        let site = Some(SITE);
        assert_eq!(Permission::of(site, None), Permission::Default);
        assert_eq!(Permission::of(site, Some(true)), Permission::Granted);
        assert_eq!(Permission::of(site, Some(false)), Permission::Denied);
    }

    #[test]
    fn an_insecure_page_or_no_site_is_refused_whatever_was_remembered() {
        let insecure = Some("http://example.com/");
        assert_eq!(Permission::of(insecure, Some(true)), Permission::Denied);
        assert_eq!(Permission::of(None, Some(true)), Permission::Denied);
    }

    #[test]
    fn the_same_tag_from_the_same_site_shares_a_name() {
        assert_eq!(
            system_id(SITE, &notice("a", "mail")),
            system_id(SITE, &notice("b", "mail"))
        );
        assert_ne!(
            system_id(SITE, &notice("a", "mail")),
            system_id("https://evil.example/", &notice("a", "mail"))
        );
    }

    #[test]
    fn a_tag_cannot_pose_as_an_untagged_notification() {
        assert_ne!(
            system_id(SITE, &notice("a", "")),
            system_id(SITE, &notice("b", "id:a"))
        );
    }

    #[test]
    fn untagged_notifications_each_get_their_own_name() {
        assert_ne!(
            system_id(SITE, &notice("a", "")),
            system_id(SITE, &notice("b", ""))
        );
    }

    #[test]
    fn a_replacement_says_what_it_replaced() {
        let mut deliveries = Deliveries::default();
        assert_eq!(deliveries.add(delivery("tag", "one", 1)), None);
        let replaced = deliveries.add(delivery("tag", "two", 2));
        assert_eq!(replaced, Some(delivery("tag", "one", 1)));
        assert_eq!(deliveries.find("tag"), Some(&delivery("tag", "two", 2)));
    }

    #[test]
    fn a_page_can_only_reach_its_own_notifications() {
        let mut deliveries = Deliveries::default();
        deliveries.add(delivery("a", "n1", 1));
        assert_eq!(deliveries.take_from_page(&2, "n1"), None);
        assert_eq!(
            deliveries.take_from_page(&1, "n1"),
            Some(delivery("a", "n1", 1))
        );
    }

    #[test]
    fn a_page_flooding_notifications_stays_bounded() {
        let mut deliveries = Deliveries::default();
        for index in 0..MAX_DELIVERIES + 10 {
            deliveries.add(delivery(&index.to_string(), "n", 1));
        }
        assert_eq!(deliveries.list.len(), MAX_DELIVERIES);
        assert!(deliveries.find("0").is_none());
        assert!(deliveries.find(&(MAX_DELIVERIES + 9).to_string()).is_some());
    }

    #[test]
    fn a_closing_tab_lets_go_of_only_its_own() {
        let mut deliveries = Deliveries::default();
        deliveries.add(delivery("a", "n1", 1));
        deliveries.add(delivery("b", "n2", 2));
        assert_eq!(deliveries.take_all(&1), vec![delivery("a", "n1", 1)]);
        assert!(deliveries.find("a").is_none());
        assert!(deliveries.find("b").is_some());
    }

    #[test]
    fn a_build_macos_turns_away_falls_back_but_a_user_who_said_no_does_not() {
        assert_eq!(Center::after_asking(true, false), Center::Modern);
        assert_eq!(Center::after_asking(false, true), Center::Legacy);
        assert_eq!(Center::after_asking(false, false), Center::None);
    }

    #[test]
    fn macos_is_asked_once_and_what_came_first_waits_for_the_answer() {
        let mut gate = Gate::default();
        assert_eq!(gate.pass(1), Passed::Held { ask: true });
        assert_eq!(gate.pass(2), Passed::Held { ask: false });
        assert_eq!(gate.decide(Center::Legacy), vec![1, 2]);
        assert_eq!(gate.pass(3), Passed::Send(3, Center::Legacy));
    }

    #[test]
    fn allowing_a_site_asks_macos_before_anything_is_shown() {
        let mut gate = Gate::default();
        assert!(gate.open_early());
        assert!(!gate.open_early());
        assert_eq!(gate.pass(1), Passed::Held { ask: false });
        assert_eq!(gate.decide(Center::Modern), vec![1]);
        assert!(!gate.open_early());
    }
}
