//! Arc's sidebar, in Orbit's terms: spaces, pins, folders and favorites.
//!
//! Arc's files are private and undocumented, and there was no real one to look
//! at when this was first written. So every step here expects the unexpected:
//! what it cannot read it says so about, in [`Sidebar::warnings`], and carries
//! on. Nothing here writes anything.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use serde_json::Value;

use super::{
    clean, is_web_address,
    plan::{FolderItem, Item, Link},
    read_small,
};
use crate::{brand::SHORT_NAME, browser::profiles, url::display_host};

/// How deep folders nest here. Arc's own never get close: this is for a file
/// that points at itself in a long chain.
const MAX_DEPTH: usize = 16;
/// How far down a chain to read at all, so a file cannot run the stack out.
/// What lies below is reported along with anything else nothing led to.
const MAX_WALK: usize = 256;

/// Where Arc keeps a profile. `Default` is `User Data/Default`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ArcProfile {
    Default,
    /// A folder under `User Data`, like `Profile 1`.
    Custom(String),
}

impl ArcProfile {
    pub fn dir(&self) -> &str {
        match self {
            Self::Default => "Default",
            Self::Custom(dir) => dir,
        }
    }

    /// The profile kept in this folder under `User Data`.
    pub fn from_dir(dir: &str) -> Self {
        match dir {
            "Default" => Self::Default,
            other => Self::Custom(other.to_string()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ArcSpace {
    pub id: String,
    pub title: String,
    /// An emoji or an Orbit icon's name, or empty.
    pub icon: String,
    pub profile: ArcProfile,
    /// Its pinned section.
    pub items: Vec<Item>,
}

/// Arc's sidebar, in plain terms.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sidebar {
    pub spaces: Vec<ArcSpace>,
    /// Top apps, each with the profile they belong to.
    pub favorites: Vec<(ArcProfile, Link)>,
    /// Everything that could not come along, in words.
    pub warnings: Vec<String>,
}

/// Arc flattens its lists: an id, then the object it names, and so on. Some
/// lists have only the objects, so an object's own `id` wins and a string
/// before it is only a fallback.
fn pairs<'a>(
    list: Option<&'a Value>,
    what: &str,
    warnings: &mut Vec<String>,
) -> Vec<(String, &'a Value)> {
    let Some(list) = list.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut last_id = None;
    let mut unreadable = 0;
    for entry in list {
        match entry {
            Value::String(id) => last_id = Some(id.clone()),
            Value::Object(object) => {
                let own = object.get("id").and_then(Value::as_str).map(str::to_string);
                match own.or(last_id.take()) {
                    Some(id) => found.push((id, entry)),
                    None => unreadable += 1,
                }
            }
            _ => unreadable += 1,
        }
    }
    if unreadable > 0 {
        warnings.push(format!(
            "{unreadable} {what} in Arc's file could not be read."
        ));
    }
    found
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

/// Arc's way of saying which profile: `{"default": true}`, or a custom one
/// with its folder, with or without a `_0` wrapped round it.
fn read_profile(value: &Value) -> Option<ArcProfile> {
    if value.get("default").is_some() {
        return Some(ArcProfile::Default);
    }
    let custom = value.get("custom")?;
    let dir = custom
        .get("_0")
        .unwrap_or(custom)
        .get("directoryBasename")?
        .as_str()?;
    Some(ArcProfile::Custom(dir.to_string()))
}

/// What Arc calls an icon, as Orbit's. Emoji carry over as they are; Arc's own
/// symbols only when Orbit has the same thing.
fn read_icon(space: &Value) -> Option<String> {
    let icon = space.get("customInfo")?.get("iconType")?;
    if let Some(emoji) = text(icon, "emoji_v2") {
        return Some(emoji.to_string());
    }
    if let Some(emoji) = icon
        .get("emoji")
        .and_then(Value::as_u64)
        .and_then(|code| char::from_u32(code as u32))
    {
        return Some(emoji.to_string());
    }
    let symbol = match text(icon, "icon")? {
        "house" | "home" => "home",
        "briefcase" | "work" => "briefcase",
        "book" | "books" => "book",
        "heart" => "heart",
        "moon" => "moon",
        "music" => "music",
        "plane" | "airplane" => "plane",
        "rocket" => "rocket",
        "camera" => "camera",
        "pencil" => "pencil",
        "cart" => "shopping-cart",
        _ => return None,
    };
    Some(symbol.to_string())
}

/// Which of a space's containers hold its pinned and open tabs. Markers come
/// as plain strings in `containerIDs` and as objects in `newContainerIDs`.
fn space_containers(space: &Value) -> (Vec<&str>, Vec<&str>) {
    let (mut pinned, mut unpinned) = (Vec::new(), Vec::new());
    for key in ["containerIDs", "newContainerIDs"] {
        let Some(list) = space.get(key).and_then(Value::as_array) else {
            continue;
        };
        for pair in list.windows(2) {
            let is = |marker: &str| match &pair[0] {
                Value::String(name) => name == marker,
                Value::Object(object) => object.contains_key(marker),
                _ => false,
            };
            let Some(id) = pair[1].as_str() else { continue };
            if is("pinned") && !pinned.contains(&id) {
                pinned.push(id);
            } else if is("unpinned") && !unpinned.contains(&id) {
                unpinned.push(id);
            }
        }
    }
    (pinned, unpinned)
}

enum Kind {
    Tab,
    Folder,
    /// A wrapper with no meaning of its own, whose children are what counts.
    Container,
    /// Tabs side by side, which Orbit has no such thing as.
    Split,
    Unknown(String),
}

fn kind(item: &Value) -> Kind {
    let Some(data) = item.get("data").and_then(Value::as_object) else {
        return Kind::Folder;
    };
    if data.contains_key("tab") {
        Kind::Tab
    } else if data.contains_key("list") {
        Kind::Folder
    } else if data.contains_key("itemContainer") {
        Kind::Container
    } else if data.contains_key("splitView") {
        Kind::Split
    } else {
        Kind::Unknown(data.keys().next().cloned().unwrap_or_default())
    }
}

struct Reader<'a> {
    items: HashMap<&'a str, &'a Value>,
    /// In file order: anything with this `parentID`, for `childrenIds` that
    /// leave something out.
    by_parent: HashMap<&'a str, Vec<&'a str>>,
    /// Reached so far. Nothing is read twice, so a loop in the file ends.
    seen: HashSet<&'a str>,
    warnings: Vec<String>,
}

impl<'a> Reader<'a> {
    fn new(items: &'a [(String, &'a Value)]) -> Self {
        let mut map = HashMap::new();
        let mut by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
        for (id, item) in items {
            if map.insert(id.as_str(), *item).is_none() {
                if let Some(parent) = text(item, "parentID") {
                    by_parent.entry(parent).or_default().push(id);
                }
            }
        }
        Self {
            items: map,
            by_parent,
            seen: HashSet::new(),
            warnings: Vec::new(),
        }
    }

    /// An item's children, `childrenIds` first since that has the order.
    fn children(&self, id: &'a str) -> Vec<&'a str> {
        let listed = self
            .items
            .get(id)
            .and_then(|item| item.get("childrenIds"))
            .and_then(Value::as_array);
        let mut children: Vec<&str> = listed
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for child in self.by_parent.get(id).into_iter().flatten() {
            if !children.contains(child) {
                children.push(child);
            }
        }
        children
    }

    fn title_of(&self, item: &Value) -> String {
        let saved = item.get("data").and_then(|data| data.get("tab"));
        let title = text(item, "title").or(saved.and_then(|tab| text(tab, "savedTitle")));
        title.map(clean).unwrap_or_default()
    }

    fn read_tab(&mut self, item: &Value, place: &str) -> Option<Link> {
        let saved = item.get("data")?.get("tab")?;
        let title = self.title_of(item);
        let Some(url) = text(saved, "savedURL").map(str::trim) else {
            let name = if title.is_empty() { "A tab" } else { &title };
            self.warnings.push(format!(
                "{name} in {place} has no address, so it stays in Arc."
            ));
            return None;
        };
        if !is_web_address(url) {
            let scheme = url.split(':').next().unwrap_or_default();
            let name = if title.is_empty() { "A tab" } else { &title };
            self.warnings.push(format!(
                "{name} in {place} is a {scheme}: page, which {SHORT_NAME} can't open."
            ));
            return None;
        }
        Some(Link {
            url: url.to_string(),
            title: if title.is_empty() {
                display_host(url)
            } else {
                title
            },
        })
    }

    fn read_children(&mut self, parent: &'a str, place: &str, depth: usize, out: &mut Vec<Item>) {
        if depth >= MAX_WALK {
            return;
        }
        for child in self.children(parent) {
            if !self.seen.insert(child) {
                continue;
            }
            let Some(item) = self.items.get(child).copied() else {
                self.warnings
                    .push(format!("{place} lists an item that isn't in Arc's file."));
                continue;
            };
            match kind(item) {
                Kind::Tab => out.extend(self.read_tab(item, place).map(Item::Link)),
                Kind::Folder if depth >= MAX_DEPTH => {
                    self.warnings.push(format!(
                        "A folder in {place} is too deep, so its tabs sit one level up."
                    ));
                    self.read_children(child, place, depth + 1, out);
                }
                Kind::Folder => {
                    let mut items = Vec::new();
                    self.read_children(child, place, depth + 1, &mut items);
                    let title = self.title_of(item);
                    out.push(Item::Folder(FolderItem {
                        title: if title.is_empty() {
                            "Folder".into()
                        } else {
                            title
                        },
                        collapsed: item
                            .get("isCollapsed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        items,
                    }));
                }
                Kind::Container => self.read_children(child, place, depth + 1, out),
                Kind::Split => {
                    self.warnings.push(format!(
                        "A split view in {place} comes across as separate tabs."
                    ));
                    self.read_children(child, place, depth + 1, out);
                }
                Kind::Unknown(name) => {
                    let title = self.title_of(item);
                    let name = if title.is_empty() { name } else { title };
                    self.warnings.push(format!(
                        "{name} in {place} isn't a tab or folder, so it stays in Arc."
                    ));
                    self.read_children(child, place, depth + 1, out);
                }
            }
        }
    }

    /// Marks what is under an item as accounted for, and counts its tabs.
    fn count_tabs(&mut self, id: &'a str, depth: usize) -> usize {
        let mut count = 0;
        if depth >= MAX_WALK {
            return count;
        }
        for child in self.children(id) {
            if self.seen.insert(child) {
                let is_tab = self
                    .items
                    .get(child)
                    .is_some_and(|item| matches!(kind(item), Kind::Tab));
                count += is_tab as usize + self.count_tabs(child, depth + 1);
            }
        }
        count
    }

    /// Says what nothing led to. Such items are often left over from other
    /// devices, but only the owner can tell.
    fn warn_of_strays(&mut self, roots: &HashSet<&str>) {
        let strays: Vec<String> = self
            .items
            .iter()
            .filter(|(id, item)| {
                !self.seen.contains(*id) && !roots.contains(*id) && matches!(kind(item), Kind::Tab)
            })
            .map(|(_, item)| self.title_of(item))
            .collect();
        if !strays.is_empty() {
            let mut names: Vec<_> = strays.iter().filter(|name| !name.is_empty()).collect();
            names.sort();
            let shown: Vec<&str> = names.iter().take(5).map(|name| name.as_str()).collect();
            self.warnings.push(if shown.is_empty() {
                format!(
                    "{} saved tabs belong to no Space, so they stay in Arc.",
                    strays.len()
                )
            } else {
                format!(
                    "{} saved tabs belong to no Space, so they stay in Arc: {}.",
                    strays.len(),
                    shown.join(", ")
                )
            });
        }
    }
}

impl Sidebar {
    /// Pinned tabs and favorites in a profile, for saying what it has.
    pub fn count_pins(&self, profile: &ArcProfile) -> usize {
        let pins: usize = self
            .spaces
            .iter()
            .filter(|space| space.profile == *profile)
            .map(|space| super::plan::count_links(&space.items))
            .sum();
        pins + self
            .favorites
            .iter()
            .filter(|(owner, _)| owner == profile)
            .count()
    }

    pub fn count_spaces(&self, profile: &ArcProfile) -> usize {
        self.spaces
            .iter()
            .filter(|space| space.profile == *profile)
            .count()
    }

    /// Only the spaces and favorites of these profiles. The warnings stay:
    /// most are about the file as a whole.
    pub fn only(mut self, profiles: &[ArcProfile]) -> Self {
        self.spaces
            .retain(|space| profiles.contains(&space.profile));
        self.favorites
            .retain(|(profile, _)| profiles.contains(profile));
        self
    }
}

/// Reads Arc's sidebar, which sits beside its `User Data` folder.
pub fn read_sidebar(user_data: &Path) -> Result<Sidebar, String> {
    let file = user_data
        .parent()
        .ok_or("Arc's folder could not be found")?
        .join("StorableSidebar.json");
    let json = read_small(&file)
        .ok_or_else(|| format!("{SHORT_NAME} couldn't find Arc's sidebar on this Mac"))?;
    parse_sidebar(&json)
}

/// Reads `StorableSidebar.json`. Only a file that is not Arc's sidebar at all
/// is an error: everything less than that is a warning.
pub fn parse_sidebar(json: &str) -> Result<Sidebar, String> {
    let root: Value = serde_json::from_str(json)
        .map_err(|_| "Arc's sidebar file could not be read".to_string())?;
    let containers = root
        .get("sidebar")
        .and_then(|sidebar| sidebar.get("containers"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("Arc's sidebar file isn't in a format {SHORT_NAME} knows"))?;

    let mut warnings = Vec::new();
    let mut spaces = Vec::new();
    let mut items = Vec::new();
    let mut top_apps: Vec<(ArcProfile, &str)> = Vec::new();
    for container in containers {
        spaces.extend(pairs(container.get("spaces"), "spaces", &mut warnings));
        items.extend(pairs(container.get("items"), "items", &mut warnings));
        let listed = container
            .get("topAppsContainerIDs")
            .and_then(Value::as_array);
        for pair in listed.into_iter().flatten().collect::<Vec<_>>().windows(2) {
            if let (Some(profile), Some(id)) = (read_profile(pair[0]), pair[1].as_str()) {
                top_apps.push((profile, id));
            }
        }
    }
    if spaces.is_empty() {
        return Err("Arc's sidebar file has no Spaces in it".into());
    }

    let mut reader = Reader::new(&items);
    reader.warnings = warnings;
    let mut roots: HashSet<&str> = HashSet::new();
    let mut sidebar = Sidebar::default();
    let mut open_tabs = 0;
    for (index, (id, space)) in spaces.iter().enumerate() {
        let title = text(space, "title")
            .map(clean)
            .filter(|title| !title.is_empty())
            .unwrap_or_else(|| format!("Space {}", index + 1));
        let profile = match space.get("profile") {
            None => ArcProfile::Default,
            Some(profile) => read_profile(profile).unwrap_or_else(|| {
                reader.warnings.push(format!(
                    "{title} has a profile {SHORT_NAME} can't read, so it uses Main."
                ));
                ArcProfile::Default
            }),
        };
        let has_custom_icon = space
            .get("customInfo")
            .and_then(|info| info.get("iconType"))
            .is_some();
        let icon = read_icon(space).unwrap_or_else(|| {
            if has_custom_icon {
                reader.warnings.push(format!(
                    "{title}'s icon has no match in {SHORT_NAME}, so it gets a dot."
                ));
            }
            String::new()
        });
        let (pinned, unpinned) = space_containers(space);
        if pinned.is_empty() {
            reader.warnings.push(format!(
                "{title} has no pinned section {SHORT_NAME} can find."
            ));
        }
        let mut pins = Vec::new();
        for container in pinned {
            roots.insert(container);
            reader.read_children(container, &title, 0, &mut pins);
        }
        for container in unpinned {
            roots.insert(container);
            open_tabs += reader.count_tabs(container, 0);
        }
        sidebar.spaces.push(ArcSpace {
            id: id.clone(),
            title,
            icon,
            profile,
            items: pins,
        });
    }

    for (profile, container) in top_apps {
        roots.insert(container);
        let mut found = Vec::new();
        reader.read_children(container, "Top apps", 0, &mut found);
        let mut tabs = Vec::new();
        flatten_top_apps(found, &mut tabs, &mut reader.warnings);
        sidebar
            .favorites
            .extend(tabs.into_iter().map(|tab| (profile.clone(), tab)));
    }

    if open_tabs > 0 {
        reader.warnings.push(format!(
            "{open_tabs} open tabs that aren't pinned stay in Arc. Pin them first to bring them."
        ));
    }
    reader.warn_of_strays(&roots);
    sidebar.warnings = reader.warnings;
    Ok(sidebar)
}

/// Favorites are a flat grid, so a folder among top apps opens up.
fn flatten_top_apps(items: Vec<Item>, tabs: &mut Vec<Link>, warnings: &mut Vec<String>) {
    for item in items {
        match item {
            Item::Link(tab) => tabs.push(tab),
            Item::Folder(folder) => {
                warnings.push(format!(
                    "The folder {} in top apps becomes separate favorites.",
                    folder.title
                ));
                flatten_top_apps(folder.items, tabs, warnings);
            }
        }
    }
}

/// An Orbit profile for each Arc profile. Arc's default is Orbit's main one;
/// the rest keep their names, kept apart if two Arc profiles share one.
pub fn orbit_profiles(
    sidebar: &Sidebar,
    names: &HashMap<String, String>,
) -> HashMap<ArcProfile, Option<String>> {
    let mut used: Vec<&ArcProfile> = sidebar
        .spaces
        .iter()
        .map(|space| &space.profile)
        .chain(sidebar.favorites.iter().map(|(profile, _)| profile))
        .collect();
    used.sort_by_key(|profile| profile.dir().to_string());
    used.dedup();
    let mut taken = vec!["Main".to_string()];
    let mut map = HashMap::new();
    for profile in used {
        let orbit = match profile {
            ArcProfile::Default => None,
            ArcProfile::Custom(dir) => {
                let wanted = names.get(dir).unwrap_or(dir);
                let name = if taken
                    .iter()
                    .any(|name| profiles::same(Some(name), Some(wanted)))
                {
                    format!("{wanted} ({dir})")
                } else {
                    wanted.clone()
                };
                taken.push(name.clone());
                Some(name)
            }
        };
        map.insert(profile.clone(), orbit);
    }
    map
}
