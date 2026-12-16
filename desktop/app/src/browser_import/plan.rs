//! What importing would add to the sidebar, worked out before anything
//! changes. `browser/import.rs` applies a [`Plan`], and only that.
//!
//! Importing twice must not leave two of anything, so the plan is made
//! against what Orbit has now: a profile's bookmarks folder that is already
//! in the space is left alone, an Arc space finds the space of the same name,
//! and within it pins and folders that are there already are skipped.

use std::collections::HashMap;

use super::arc::{self, ArcProfile, Sidebar};
use crate::browser::profiles;

/// A saved page, from bookmarks or from Arc's sidebar.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub url: String,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FolderItem {
    pub title: String,
    pub collapsed: bool,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Link(Link),
    Folder(FolderItem),
}

/// How many links there are in these, however deep.
pub fn count_links(items: &[Item]) -> usize {
    items
        .iter()
        .map(|item| match item {
            Item::Link(_) => 1,
            Item::Folder(folder) => count_links(&folder.items),
        })
        .sum()
}

/// A folder as Orbit has it now, for finding it again.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExistingFolder {
    pub id: u64,
    pub parent: Option<u64>,
    pub name: String,
}

/// A space as Orbit has it now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExistingSpace {
    pub name: String,
    pub profile: Option<String>,
    pub pins: Vec<String>,
    pub folders: Vec<ExistingFolder>,
}

/// What Orbit has, which importing must not duplicate.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Existing {
    pub spaces: Vec<ExistingSpace>,
    /// The space showing, where bookmarks go.
    pub current: usize,
    /// Address and profile.
    pub favorites: Vec<(String, Option<String>)>,
}

/// A folder a planned pin or folder goes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderRef {
    /// Already in Orbit.
    Existing(u64),
    /// Coming in this import, by its place in [`SpacePlan::folders`].
    New(usize),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FolderPlan {
    pub name: String,
    pub collapsed: bool,
    pub parent: Option<FolderRef>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PinPlan {
    pub url: String,
    pub title: String,
    pub folder: Option<FolderRef>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpacePlan {
    /// The space to add to, by its place in [`Existing::spaces`]. `None` makes
    /// a new one.
    pub target: Option<usize>,
    pub name: String,
    pub icon: String,
    /// For a new space, the profile it gets. A space that is there already
    /// keeps its own.
    pub profile: Option<String>,
    pub folders: Vec<FolderPlan>,
    /// In sidebar order.
    pub pins: Vec<PinPlan>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FavoritePlan {
    pub url: String,
    pub title: String,
    pub profile: Option<String>,
}

/// What importing would do. Only this, nothing else, gets applied.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub spaces: Vec<SpacePlan>,
    pub favorites: Vec<FavoritePlan>,
    pub warnings: Vec<String>,
    /// Saved pages left out because Orbit has them already.
    pub already_here: usize,
    /// The Orbit profile each chosen Arc profile's history belongs to.
    pub arc_profiles: HashMap<ArcProfile, Option<String>>,
}

impl Plan {
    pub fn pins(&self) -> usize {
        self.spaces
            .iter()
            .map(|space| space.pins.len())
            .sum::<usize>()
            + self.favorites.len()
    }

    pub fn new_spaces(&self) -> usize {
        self.spaces
            .iter()
            .filter(|space| space.target.is_none())
            .count()
    }
}

fn same_url(a: &str, b: &str) -> bool {
    let trim = |url: &'_ str| url.trim().trim_end_matches('/').to_string();
    trim(a) == trim(b)
}

struct Planner<'a> {
    existing: Option<&'a ExistingSpace>,
    folders: Vec<FolderPlan>,
    pins: Vec<PinPlan>,
    already_here: usize,
}

impl<'a> Planner<'a> {
    fn new(existing: Option<&'a ExistingSpace>) -> Self {
        Self {
            existing,
            folders: Vec::new(),
            pins: Vec::new(),
            already_here: 0,
        }
    }

    fn find_folder(&self, title: &str, parent: Option<FolderRef>) -> Option<u64> {
        let found = self.existing?.folders.iter().find(|have| {
            have.name.eq_ignore_ascii_case(title) && have.parent.map(FolderRef::Existing) == parent
        });
        found.map(|have| have.id)
    }

    fn walk(&mut self, items: &[Item], parent: Option<FolderRef>) {
        for item in items {
            match item {
                Item::Link(link) => {
                    // Anywhere in the space counts: it may have been moved.
                    let pins = self.existing.map_or(&[][..], |space| &space.pins[..]);
                    if pins.iter().any(|pin| same_url(pin, &link.url)) {
                        self.already_here += 1;
                    } else {
                        self.pins.push(PinPlan {
                            url: link.url.clone(),
                            title: link.title.clone(),
                            folder: parent,
                        });
                    }
                }
                Item::Folder(folder) => {
                    // Only a folder already in Orbit can have one of that
                    // name already in it.
                    let can_exist = parent.is_none_or(|p| matches!(p, FolderRef::Existing(_)));
                    if let Some(id) = can_exist
                        .then(|| self.find_folder(&folder.title, parent))
                        .flatten()
                    {
                        self.walk(&folder.items, Some(FolderRef::Existing(id)));
                        continue;
                    }
                    let (at, pins_before) = (self.folders.len(), self.pins.len());
                    self.folders.push(FolderPlan {
                        name: folder.title.clone(),
                        collapsed: folder.collapsed,
                        parent,
                    });
                    self.walk(&folder.items, Some(FolderRef::New(at)));
                    // Everything in it is here already: it was moved or
                    // renamed in Orbit, and a second, empty one helps nobody.
                    if self.pins.len() == pins_before && !folder.items.is_empty() {
                        self.folders.truncate(at);
                    }
                }
            }
        }
    }
}

/// Plans each profile's bookmarks as a folder of its own, collapsed, at the
/// end of the pinned tabs of the space showing. A profile whose folder is in
/// that space already is skipped whole: importing again would only bring
/// back what was taken out of it since.
pub fn plan_bookmarks(bookmarks: &[(String, Vec<Item>)], existing: &Existing, plan: &mut Plan) {
    let Some(space) = existing.spaces.get(existing.current) else {
        return;
    };
    let mut planner = Planner::new(None);
    for (name, items) in bookmarks {
        let there = space
            .folders
            .iter()
            .any(|folder| folder.parent.is_none() && folder.name.eq_ignore_ascii_case(name));
        if there {
            plan.warnings.push(format!(
                "{name} are already here, so they were left as they are."
            ));
            plan.already_here += count_links(items);
            continue;
        }
        planner.walk(
            &[Item::Folder(FolderItem {
                title: name.clone(),
                collapsed: true,
                items: items.clone(),
            })],
            None,
        );
    }
    if !planner.pins.is_empty() {
        plan.spaces.push(SpacePlan {
            target: Some(existing.current),
            name: space.name.clone(),
            icon: String::new(),
            profile: space.profile.clone(),
            folders: planner.folders,
            pins: planner.pins,
        });
    }
}

/// Plans Arc's spaces. Each finds the Orbit space of the same name if there
/// is one, and adds to it what it lacks; the rest become new spaces, in the
/// profile Arc had them in. Run it again after an import and it finds nothing
/// to do.
pub fn plan_arc(
    sidebar: &Sidebar,
    names: &HashMap<String, String>,
    existing: &Existing,
    plan: &mut Plan,
) {
    let map = arc::orbit_profiles(sidebar, names);
    let profile_of = |profile: &ArcProfile| map.get(profile).cloned().flatten();
    plan.warnings.extend(sidebar.warnings.iter().cloned());
    let mut claimed: Vec<usize> = plan
        .spaces
        .iter()
        .filter_map(|space| space.target)
        .collect();
    for space in &sidebar.spaces {
        let target = (0..existing.spaces.len()).find(|index| {
            !claimed.contains(index)
                && existing.spaces[*index]
                    .name
                    .eq_ignore_ascii_case(&space.title)
        });
        claimed.extend(target);
        let have = target.map(|index| &existing.spaces[index]);
        let wanted = profile_of(&space.profile);
        if let Some(have) = have {
            if !profiles::same(have.profile.as_deref(), wanted.as_deref()) {
                plan.warnings.push(format!(
                    "{} keeps the {} profile, not the one it has in Arc.",
                    have.name,
                    have.profile.as_deref().unwrap_or("Main"),
                ));
            }
        }
        let mut planner = Planner::new(have);
        planner.walk(&space.items, None);
        plan.already_here += planner.already_here;
        let nothing = planner.pins.is_empty() && planner.folders.is_empty();
        if have.is_some() && nothing {
            continue;
        }
        plan.spaces.push(SpacePlan {
            target,
            name: space.title.clone(),
            icon: space.icon.clone(),
            profile: have.map_or(wanted, |have| have.profile.clone()),
            folders: planner.folders,
            pins: planner.pins,
        });
    }
    // Orbit keeps one favorite for an address and profile.
    let mut have: Vec<(String, Option<String>)> = existing.favorites.clone();
    for (profile, link) in &sidebar.favorites {
        let profile = profile_of(profile);
        let duplicate = have.iter().any(|(url, other)| {
            same_url(url, &link.url) && profiles::same(other.as_deref(), profile.as_deref())
        });
        if duplicate {
            plan.already_here += 1;
            continue;
        }
        have.push((link.url.clone(), profile.clone()));
        plan.favorites.push(FavoritePlan {
            url: link.url.clone(),
            title: link.title.clone(),
            profile,
        });
    }
    plan.arc_profiles = map;
}
