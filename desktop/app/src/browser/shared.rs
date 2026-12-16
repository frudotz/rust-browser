//! Spaces, with their pins and favorites, which every window shows alike.
//!
//! There is one document, in a gpui global and in the preferences file. Each
//! window keeps its own tabs built from it, with their own pages, and Today
//! stays its own. The window that changes something saves the document and
//! publishes it; the others bring their tabs in line, keeping the pages they
//! have loaded. A pin is known by its space and URL, a space by its id.

use std::collections::{HashMap, HashSet};

use gpui::{App, Context, EntityId, Global, Window};

use super::{profiles::same, session::last_shown_space, BrowserWindow, Space, Tab};
use crate::prefs::{SavedPin, SavedSpace};

/// The shared document.
pub struct SharedSpaces {
    spaces: Vec<SavedSpace>,
    /// The window that made the last change, which has it already.
    from: Option<EntityId>,
    /// The space that showed when Orbit last saved, for the first window of a
    /// launch with no session to go by.
    saved_current: usize,
}

impl Global for SharedSpaces {}

impl SharedSpaces {
    /// Whether there is a space with this id.
    pub(super) fn has(id: u64, cx: &App) -> bool {
        let shared = cx.try_global::<Self>();
        shared.is_some_and(|shared| shared.spaces.iter().any(|space| space.id == id))
    }

    /// Every space's id and name, in sidebar order.
    pub(super) fn names(cx: &App) -> Vec<(u64, String)> {
        let spaces = cx.try_global::<Self>().map(|shared| shared.spaces.iter());
        let named = spaces.into_iter().flatten();
        named.map(|space| (space.id, space.name.clone())).collect()
    }

    /// What the last run saved. There is always a space to show.
    pub(super) fn load() -> Self {
        let (mut spaces, saved_current) = crate::prefs::spaces();
        if spaces.is_empty() {
            spaces.push(SavedSpace {
                id: crate::prefs::new_space_id(),
                name: "Personal".into(),
                icon: String::new(),
                theme: crate::style::theme_preset(0),
                pins: Vec::new(),
                favorites: Vec::new(),
                folders: Vec::new(),
                pins_collapsed: false,
                profile: None,
            });
        }
        Self {
            spaces,
            from: None,
            saved_current,
        }
    }
}

/// What holds a list of pins: a space by id, and whether it is the space's
/// favorites rather than its pins.
type Owner = (u64, bool);

/// A place in a list of the document, and what goes there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// This window's tab already has that pin.
    Keep(u64),
    /// This window has no such tab yet.
    Add,
}

#[derive(Debug, PartialEq, Eq)]
struct Reconciled {
    /// For each list in the document, its slots in order.
    lists: Vec<Vec<Slot>>,
    /// This window's pinned tabs that are in the document no more.
    gone: Vec<u64>,
}

/// Matches a window's pinned tabs, as `(tab id, url)` by owner, to the lists in
/// the document. A tab stays with the pin in the same place if there is one;
/// otherwise a pin that moved takes its tab along from wherever it was. Each
/// tab matches once, so a URL pinned twice stays pinned twice.
fn reconcile(local: &[(Owner, Vec<(u64, &str)>)], wanted: &[(Owner, Vec<&str>)]) -> Reconciled {
    let mut free: Vec<(Owner, u64, &str)> = local
        .iter()
        .flat_map(|(owner, tabs)| tabs.iter().map(|(id, url)| (*owner, *id, *url)))
        .collect();
    let mut lists: Vec<Vec<Slot>> = wanted
        .iter()
        .map(|(_, urls)| vec![Slot::Add; urls.len()])
        .collect();
    let mut claim = |in_place: bool| {
        for ((owner, urls), slots) in wanted.iter().zip(&mut lists) {
            for (url, slot) in urls.iter().zip(slots) {
                if *slot != Slot::Add {
                    continue;
                }
                let found = free
                    .iter()
                    .position(|(from, _, tab)| tab == url && (!in_place || from == owner));
                if let Some(found) = found {
                    *slot = Slot::Keep(free.remove(found).1);
                }
            }
        }
    };
    claim(true);
    claim(false);
    Reconciled {
        lists,
        gone: free.into_iter().map(|(_, id, _)| id).collect(),
    }
}

fn pinned_tabs(tabs: &[Tab]) -> Vec<(u64, &str)> {
    let pinned = tabs.iter().filter(|tab| tab.pinned);
    pinned.map(|tab| (tab.id, tab.url.as_str())).collect()
}

fn pin_urls(pins: &[SavedPin]) -> Vec<&str> {
    pins.iter().map(|pin| pin.url.as_str()).collect()
}

impl BrowserWindow {
    /// A pin's tab. A favorite may bring its own profile; a pin takes its
    /// space's.
    fn pin_tab(&mut self, pin: &SavedPin, space_profile: Option<&str>) -> Tab {
        Tab {
            name: pin.name.clone(),
            favicon: pin.favicon.clone(),
            folder: pin.folder,
            profile: pin
                .profile
                .clone()
                .or_else(|| super::profiles::for_page(&pin.url, space_profile)),
            ..Tab::unloaded(self.next_tab_id(), pin.url.clone(), pin.title.clone(), true)
        }
    }

    fn empty_space(saved: &SavedSpace) -> Space {
        Space {
            id: saved.id,
            name: saved.name.clone(),
            icon: saved.icon.clone(),
            theme: saved.theme.clone(),
            tabs: Vec::new(),
            favorites: Vec::new(),
            last_active: None,
            pins_collapsed: saved.pins_collapsed,
            folders: super::folders::saved_folders(&saved.folders),
            profile: saved.profile.clone(),
        }
    }

    /// Puts every space's pins in the order their folders give them.
    fn settle_all_pins(&mut self) {
        let showing = self.current;
        for index in 0..self.spaces.len() {
            self.current = index;
            self.settle_pins();
        }
        self.current = showing;
    }

    /// Builds a new window's spaces and favorites from the document, showing
    /// the space shown last.
    pub(super) fn load_spaces(&mut self, cx: &App) {
        let shared = cx.global::<SharedSpaces>();
        for saved in &shared.spaces {
            let mut space = Self::empty_space(saved);
            let profile = saved.profile.as_deref();
            space.tabs = saved
                .pins
                .iter()
                .map(|pin| self.pin_tab(pin, profile))
                .collect();
            space.favorites = saved
                .favorites
                .iter()
                .map(|pin| self.pin_tab(pin, profile))
                .collect();
            self.spaces.push(space);
        }
        self.settle_all_pins();
        let last_shown = last_shown_space(cx);
        self.current = self
            .spaces
            .iter()
            .position(|space| Some(space.id) == last_shown)
            .unwrap_or(shared.saved_current.min(self.spaces.len() - 1));
    }

    /// Hands a change to the other windows.
    pub(super) fn publish_spaces(spaces: Vec<SavedSpace>, cx: &mut Context<Self>) {
        let from = Some(cx.entity_id());
        let saved_current = cx.global::<SharedSpaces>().saved_current;
        cx.set_global(SharedSpaces {
            spaces,
            from,
            saved_current,
        });
        super::pages::send_spaces(cx);
    }

    pub(super) fn watch_shared_spaces(window: &mut Window, cx: &mut Context<Self>) {
        cx.observe_global_in::<SharedSpaces>(window, Self::adopt_shared_spaces)
            .detach();
    }

    fn pinned_lists(&self) -> Vec<(Owner, Vec<(u64, &str)>)> {
        self.spaces
            .iter()
            .flat_map(|space| {
                [
                    ((space.id, true), pinned_tabs(&space.favorites)),
                    ((space.id, false), pinned_tabs(&space.tabs)),
                ]
            })
            .collect()
    }

    /// Brings this window's spaces, pins and favorites in line with what
    /// another window published.
    fn adopt_shared_spaces(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shared = cx.global::<SharedSpaces>();
        if shared.from == Some(cx.entity_id()) || shared.spaces.is_empty() {
            return;
        }
        let spaces = shared.spaces.clone();
        let wanted: Vec<_> = spaces
            .iter()
            .flat_map(|s| {
                [
                    ((s.id, true), pin_urls(&s.favorites)),
                    ((s.id, false), pin_urls(&s.pins)),
                ]
            })
            .collect();
        let Reconciled { lists, gone } = reconcile(&self.pinned_lists(), &wanted);

        // Take every pinned tab out of where it is, leaving each space its Today.
        let mut pins: HashMap<u64, (Owner, Tab)> = HashMap::new();
        let (showing, showing_index) = (self.space().id, self.current);
        let mut old_spaces = HashMap::new();
        for mut space in self.spaces.drain(..) {
            let (pinned, today) = std::mem::take(&mut space.tabs)
                .into_iter()
                .partition::<Vec<_>, _>(|tab| tab.pinned);
            pins.extend(
                pinned
                    .into_iter()
                    .map(|tab| (tab.id, ((space.id, false), tab))),
            );
            let favorites = std::mem::take(&mut space.favorites);
            pins.extend(
                favorites
                    .into_iter()
                    .map(|tab| (tab.id, ((space.id, true), tab))),
            );
            space.tabs = today;
            old_spaces.insert(space.id, space);
        }

        let mut lists = lists.into_iter();
        for saved in &spaces {
            let profile = saved.profile.as_deref();
            let slots = lists.next().unwrap_or_default();
            let favorites = self.fill_slots(slots, &saved.favorites, profile, &mut pins, cx);
            let slots = lists.next().unwrap_or_default();
            let tabs = self.fill_slots(slots, &saved.pins, profile, &mut pins, cx);
            let mut space = old_spaces
                .remove(&saved.id)
                .unwrap_or_else(|| Self::empty_space(saved));
            space.name = saved.name.clone();
            space.icon = saved.icon.clone();
            space.theme = saved.theme.clone();
            space.pins_collapsed = saved.pins_collapsed;
            space.folders = super::folders::saved_folders(&saved.folders);
            let profile_changed = !same(space.profile.as_deref(), saved.profile.as_deref());
            space.profile = saved.profile.clone();
            space.favorites = favorites;
            let mut today = std::mem::replace(&mut space.tabs, tabs);
            if profile_changed {
                for tab in &mut today {
                    self.change_tab_profile(tab, saved.profile.clone(), cx);
                }
            }
            space.tabs.extend(today);
            self.spaces.push(space);
        }
        self.current = self
            .spaces
            .iter()
            .position(|space| space.id == showing)
            .unwrap_or(showing_index.min(self.spaces.len() - 1));
        self.settle_all_pins();

        // A pin that went away may be a page in use here. It stays, as a Today
        // tab, and so do the Today tabs of a space that went away.
        for (owner, mut tab) in gone.iter().filter_map(|id| pins.remove(id)) {
            if tab.webview.is_none() {
                continue;
            }
            tab.url = tab.url(cx);
            tab.title = tab.title(cx);
            tab.resume_url = None;
            tab.pinned = false;
            tab.folder = None;
            let home = self.spaces.iter().position(|space| space.id == owner.0);
            let space = &mut self.spaces[home.unwrap_or(self.current)];
            let boundary = space.pinned_count();
            space.tabs.insert(boundary, tab);
        }
        let orphans = old_spaces.into_values().flat_map(|space| space.tabs);
        let space = &mut self.spaces[self.current];
        let boundary = space.pinned_count();
        space.tabs.splice(boundary..boundary, orphans);

        let alive: HashSet<u64> = self.all_tabs().map(|tab| tab.id).collect();
        self.recent.retain(|id| alive.contains(id));
        self.space_menu = None;
        self.settle_active_tab(window, cx);
        cx.notify();
    }

    /// The tabs for one list of the document, from the tabs taken out of
    /// their places and new ones.
    fn fill_slots(
        &mut self,
        slots: Vec<Slot>,
        saved: &[SavedPin],
        space_profile: Option<&str>,
        pins: &mut HashMap<u64, (Owner, Tab)>,
        cx: &mut Context<Self>,
    ) -> Vec<Tab> {
        let kept = |slot: Slot, pins: &mut HashMap<u64, (Owner, Tab)>| match slot {
            Slot::Keep(id) => pins.remove(&id).map(|(_, tab)| tab),
            Slot::Add => None,
        };
        slots
            .into_iter()
            .zip(saved)
            .map(|(slot, pin)| match kept(slot, pins) {
                Some(mut tab) => {
                    tab.title = pin.title.clone();
                    tab.name = pin.name.clone();
                    tab.folder = pin.folder;
                    let profile = pin
                        .profile
                        .clone()
                        .or_else(|| super::profiles::for_page(&pin.url, space_profile));
                    self.change_tab_profile(&mut tab, profile, cx);
                    // A loaded page has the icon it is showing.
                    if tab.webview.is_none() && pin.favicon.is_some() {
                        tab.favicon = pin.favicon.clone();
                    }
                    tab
                }
                None => self.pin_tab(pin, space_profile),
            })
            .collect()
    }

    /// The tab showing may have just moved to another space.
    fn settle_active_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.active.filter(|id| !self.in_view(*id)) else {
            return;
        };
        let page = self.all_tabs().find(|tab| tab.id == id);
        if let Some(webview) = page.and_then(|tab| tab.webview.as_ref()) {
            webview.read(cx).set_hidden(true);
        }
        self.active = None;
        self.close_find(window, cx);
        self.activate_most_recent(window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: Owner = (1, false);
    const HOME: Owner = (2, false);
    const WORK_FAVORITES: Owner = (1, true);

    #[test]
    fn a_window_keeps_its_tabs_when_nothing_about_them_changed() {
        let local = [(WORK, vec![(10, "https://a/"), (11, "https://b/")])];
        let wanted = [(WORK, vec!["https://a/", "https://b/"])];
        assert_eq!(
            reconcile(&local, &wanted),
            Reconciled {
                lists: vec![vec![Slot::Keep(10), Slot::Keep(11)]],
                gone: vec![],
            }
        );
    }

    #[test]
    fn reconciling_twice_adds_nothing() {
        let wanted = [(WORK, vec!["https://a/", "https://new/"])];
        let first = reconcile(&[(WORK, vec![(10, "https://a/")])], &wanted);
        assert_eq!(first.lists, vec![vec![Slot::Keep(10), Slot::Add]]);

        // The tab added for the new pin is there the second time.
        let local = [(WORK, vec![(10, "https://a/"), (12, "https://new/")])];
        let second = reconcile(&local, &wanted);
        assert_eq!(second.lists, vec![vec![Slot::Keep(10), Slot::Keep(12)]]);
        assert!(second.gone.is_empty());
    }

    #[test]
    fn a_new_pin_in_another_window_arrives_without_duplicating_the_rest() {
        let local = [(WORK, vec![(10, "https://a/")])];
        let wanted = [(WORK, vec!["https://new/", "https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Add, Slot::Keep(10)]]);
    }

    #[test]
    fn a_reordered_list_keeps_the_same_tabs() {
        let local = [(WORK, vec![(10, "https://a/"), (11, "https://b/")])];
        let wanted = [(WORK, vec!["https://b/", "https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Keep(11), Slot::Keep(10)]]);
    }

    #[test]
    fn a_pin_moved_to_another_space_takes_its_tab_along() {
        let local = [
            (WORK, vec![(10, "https://a/")]),
            (HOME, vec![(11, "https://b/")]),
        ];
        let wanted = [(WORK, vec![]), (HOME, vec!["https://b/", "https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(
            result.lists,
            vec![vec![], vec![Slot::Keep(11), Slot::Keep(10)]]
        );
        assert!(result.gone.is_empty());
    }

    #[test]
    fn a_pin_made_a_favorite_keeps_its_tab() {
        let local = [(WORK_FAVORITES, vec![]), (WORK, vec![(10, "https://a/")])];
        let wanted = [(WORK_FAVORITES, vec!["https://a/"]), (WORK, vec![])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Keep(10)], vec![]]);
    }

    #[test]
    fn a_tab_stays_put_rather_than_going_to_a_twin_in_another_space() {
        // The same site pinned in both: neither may take the other's tab.
        let local = [
            (WORK, vec![(10, "https://a/")]),
            (HOME, vec![(11, "https://a/")]),
        ];
        let wanted = [(HOME, vec!["https://a/"]), (WORK, vec!["https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(
            result.lists,
            vec![vec![Slot::Keep(11)], vec![Slot::Keep(10)]]
        );
    }

    #[test]
    fn a_url_pinned_twice_stays_pinned_twice() {
        let local = [(WORK, vec![(10, "https://a/"), (11, "https://a/")])];
        let wanted = [(WORK, vec!["https://a/", "https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Keep(10), Slot::Keep(11)]]);

        let wanted = [(WORK, vec!["https://a/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Keep(10)]]);
        assert_eq!(result.gone, vec![11]);
    }

    #[test]
    fn a_removed_pin_is_reported_gone() {
        let local = [(WORK, vec![(10, "https://a/"), (11, "https://b/")])];
        let wanted = [(WORK, vec!["https://b/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.gone, vec![10]);
    }

    #[test]
    fn pins_of_a_deleted_space_are_gone_unless_they_moved() {
        let local = [(WORK, vec![(10, "https://a/"), (11, "https://b/")])];
        let wanted = [(HOME, vec!["https://b/"])];
        let result = reconcile(&local, &wanted);
        assert_eq!(result.lists, vec![vec![Slot::Keep(11)]]);
        assert_eq!(result.gone, vec![10]);
    }

    #[test]
    fn a_new_space_gets_new_tabs() {
        let wanted = [((9, false), vec!["https://a/"])];
        assert_eq!(reconcile(&[], &wanted).lists, vec![vec![Slot::Add]]);
    }
}
