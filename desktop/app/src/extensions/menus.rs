//! What `chrome.contextMenus` has built, and which of it applies to a
//! right-click. Chromium keeps its own list, but Alloy pages never show it.

use gpui_cef::{ContextTarget, MediaKind, MenuEntry};
use serde_json::{json, Map, Value};

use super::access::host_matches;

/// Far past what anyone shows, and small enough to keep menus quick.
const MAX_ITEMS: usize = 200;
const MAX_TITLE: usize = 120;
/// How much of the selection a title's `%s` shows.
const MAX_SELECTION: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Normal,
    Checkbox,
    Radio,
    Separator,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    /// A string or a number, as the extension gave it.
    id: Value,
    parent: Option<Value>,
    title: String,
    kind: Kind,
    checked: bool,
    enabled: bool,
    visible: bool,
    contexts: Vec<String>,
    document_patterns: Vec<String>,
    target_patterns: Vec<String>,
}

impl Item {
    fn new(properties: &Map<String, Value>) -> Result<Self, String> {
        let id = properties
            .get("id")
            .filter(|id| id.is_string() || id.is_i64())
            .ok_or("A menu item needs an id")?;
        let mut item = Self {
            id: id.clone(),
            parent: None,
            title: String::new(),
            kind: Kind::Normal,
            checked: false,
            enabled: true,
            visible: true,
            contexts: vec!["page".to_string()],
            document_patterns: Vec::new(),
            target_patterns: Vec::new(),
        };
        item.apply(properties)?;
        Ok(item)
    }

    /// Takes on whichever properties are given. Others stay, as Chrome's
    /// `update` has it.
    fn apply(&mut self, properties: &Map<String, Value>) -> Result<(), String> {
        let strings = |key: &str| {
            properties.get(key).and_then(Value::as_array).map(|list| {
                list.iter()
                    .filter_map(|value| value.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
        };
        if let Some(kind) = properties.get("type").and_then(Value::as_str) {
            self.kind = match kind {
                "normal" => Kind::Normal,
                "checkbox" => Kind::Checkbox,
                "radio" => Kind::Radio,
                "separator" => Kind::Separator,
                _ => return Err(format!("Unknown menu item type: {kind}")),
            };
        }
        if let Some(title) = properties.get("title").and_then(Value::as_str) {
            self.title = title.chars().take(MAX_TITLE).collect();
        }
        if let Some(parent) = properties.get("parentId") {
            self.parent = Some(parent.clone()).filter(|parent| !parent.is_null());
        }
        if let Some(checked) = properties.get("checked").and_then(Value::as_bool) {
            self.checked = checked;
        }
        if let Some(enabled) = properties.get("enabled").and_then(Value::as_bool) {
            self.enabled = enabled;
        }
        if let Some(visible) = properties.get("visible").and_then(Value::as_bool) {
            self.visible = visible;
        }
        if let Some(contexts) = strings("contexts") {
            self.contexts = contexts;
        }
        if let Some(patterns) = strings("documentUrlPatterns") {
            self.document_patterns = patterns;
        }
        if let Some(patterns) = strings("targetUrlPatterns") {
            self.target_patterns = patterns;
        }
        Ok(())
    }

    fn fits(&self, target: &ContextTarget) -> bool {
        let on_nothing_special = target.link_url.is_empty()
            && target.selection.is_empty()
            && target.media == MediaKind::None
            && !target.is_editable;
        let in_context = self.contexts.iter().any(|context| match context.as_str() {
            "all" => true,
            "page" | "frame" => on_nothing_special,
            "selection" => !target.selection.is_empty(),
            "link" => !target.link_url.is_empty(),
            "editable" => target.is_editable,
            "image" => target.media == MediaKind::Image,
            "video" => target.media == MediaKind::Video,
            "audio" => target.media == MediaKind::Audio,
            _ => false,
        });
        let any = |patterns: &[String], url: &str| {
            patterns.is_empty() || patterns.iter().any(|pattern| host_matches(pattern, url))
        };
        let goes_to = if target.link_url.is_empty() {
            &target.media_url
        } else {
            &target.link_url
        };
        self.visible
            && in_context
            && any(&self.document_patterns, &target.page_url)
            && any(&self.target_patterns, goes_to)
    }

    fn label(&self, target: &ContextTarget) -> String {
        let selection: String = target.selection.chars().take(MAX_SELECTION).collect();
        let title = self.title.replace("%s", &selection);
        match self.kind {
            Kind::Checkbox | Kind::Radio if self.checked => format!("✓ {title}"),
            _ => title,
        }
    }
}

struct Owner {
    extension: String,
    name: String,
    items: Vec<Item>,
}

/// One extension item of a menu that has been shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub extension: String,
    id: Value,
}

#[derive(Default)]
pub struct Menus {
    owners: Vec<Owner>,
}

impl Menus {
    fn items_of(&mut self, extension: &str) -> Option<&mut Vec<Item>> {
        self.owners
            .iter_mut()
            .find(|owner| owner.extension == extension)
            .map(|owner| &mut owner.items)
    }

    pub fn create(
        &mut self,
        extension: &str,
        name: &str,
        properties: &Value,
    ) -> Result<(), String> {
        let properties = properties.as_object().ok_or("No menu item")?;
        let mut item = Item::new(properties)?;
        // A child with no contexts of its own shows wherever its parent does.
        if !properties.contains_key("contexts") {
            let parent = self.items_of(extension).and_then(|items| {
                let parent = item.parent.as_ref()?;
                items.iter().find(|known| known.id == *parent)
            });
            if let Some(parent) = parent {
                item.contexts = parent.contexts.clone();
            }
        }
        if self.items_of(extension).is_none() {
            self.owners.push(Owner {
                extension: extension.to_string(),
                name: name.to_string(),
                items: Vec::new(),
            });
        }
        let items = self.items_of(extension).ok_or("No menu")?;
        // Service workers recreate their items every time they start.
        items.retain(|existing| existing.id != item.id);
        if items.len() >= MAX_ITEMS {
            return Err("Too many menu items".into());
        }
        items.push(item);
        Ok(())
    }

    pub fn update(
        &mut self,
        extension: &str,
        id: &Value,
        properties: &Value,
    ) -> Result<(), String> {
        let properties = properties.as_object().ok_or("No properties")?;
        self.items_of(extension)
            .and_then(|items| items.iter_mut().find(|item| item.id == *id))
            .ok_or_else(|| format!("Cannot find menu item with id {id}"))?
            .apply(properties)
    }

    /// Removes an item and whatever hangs off it.
    pub fn remove(&mut self, extension: &str, id: &Value) {
        let Some(items) = self.items_of(extension) else {
            return;
        };
        let mut gone = vec![id.clone()];
        while let Some(id) = gone.pop() {
            gone.extend(
                items
                    .iter()
                    .filter(|item| item.parent.as_ref() == Some(&id))
                    .map(|item| item.id.clone()),
            );
            items.retain(|item| item.id != id);
        }
    }

    pub fn remove_all(&mut self, extension: &str) {
        self.owners.retain(|owner| owner.extension != extension);
    }

    /// The rows for a right-click, numbered from `first`, and what each number
    /// stands for. An extension with several items gets a submenu of its own
    /// name, as in Chrome, so none can pass for the browser's.
    pub fn build(
        &self,
        target: &ContextTarget,
        first: u32,
        last: u32,
    ) -> (Vec<MenuEntry>, Vec<Choice>) {
        let mut entries = Vec::new();
        let mut choices = Vec::new();
        for owner in &self.owners {
            let mut built = owner.entries(None, target, first, last, &mut choices);
            match built.len() {
                0 => {}
                1 => entries.append(&mut built),
                _ => entries.push(MenuEntry::Submenu {
                    label: owner.name.clone(),
                    items: built,
                }),
            }
        }
        (entries, choices)
    }

    /// What the extension hears for a chosen item, and which one it was.
    /// Checkboxes and radio buttons change as they would in Chrome.
    pub fn choose(&mut self, choice: &Choice, target: &ContextTarget) -> Option<Value> {
        let items = self.items_of(&choice.extension)?;
        let index = items.iter().position(|item| item.id == choice.id)?;
        let was_checked = items[index].checked;
        let parent = items[index].parent.clone();
        match items[index].kind {
            Kind::Checkbox => items[index].checked = !was_checked,
            Kind::Radio => {
                for item in items.iter_mut() {
                    if item.kind == Kind::Radio && item.parent == parent {
                        item.checked = false;
                    }
                }
                items[index].checked = true;
            }
            Kind::Normal | Kind::Separator => {}
        }
        let item = &items[index];
        let mut info = json!({
            "menuItemId": item.id,
            "pageUrl": target.page_url,
            "editable": target.is_editable,
        });
        let mut set = |key: &str, value: Value| {
            info[key] = value;
        };
        if let Some(parent) = &item.parent {
            set("parentMenuItemId", parent.clone());
        }
        if !target.link_url.is_empty() {
            set("linkUrl", target.link_url.clone().into());
        }
        if !target.media_url.is_empty() {
            set("srcUrl", target.media_url.clone().into());
        }
        match target.media {
            MediaKind::None => {}
            MediaKind::Image => set("mediaType", "image".into()),
            MediaKind::Video => set("mediaType", "video".into()),
            MediaKind::Audio => set("mediaType", "audio".into()),
        }
        if !target.selection.is_empty() {
            set("selectionText", target.selection.clone().into());
        }
        if matches!(item.kind, Kind::Checkbox | Kind::Radio) {
            set("wasChecked", was_checked.into());
            set("checked", item.checked.into());
        }
        Some(info)
    }
}

impl Owner {
    fn entries(
        &self,
        parent: Option<&Value>,
        target: &ContextTarget,
        first: u32,
        last: u32,
        choices: &mut Vec<Choice>,
    ) -> Vec<MenuEntry> {
        let mut entries = Vec::new();
        let level = self
            .items
            .iter()
            .filter(|item| item.parent.as_ref() == parent && item.fits(target));
        for item in level {
            if item.kind == Kind::Separator {
                entries.push(MenuEntry::Separator);
                continue;
            }
            let children = self.entries(Some(&item.id), target, first, last, choices);
            if !children.is_empty() {
                entries.push(MenuEntry::Submenu {
                    label: item.label(target),
                    items: children,
                });
                continue;
            }
            let command = first + choices.len() as u32;
            if command >= last {
                break;
            }
            choices.push(Choice {
                extension: self.extension.clone(),
                id: item.id.clone(),
            });
            entries.push(MenuEntry::Item {
                command,
                label: item.label(target),
                enabled: item.enabled,
            });
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> ContextTarget {
        ContextTarget {
            page_url: "https://a.com/".into(),
            ..Default::default()
        }
    }

    fn labels(entries: &[MenuEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| match entry {
                MenuEntry::Item { label, .. } => label.clone(),
                MenuEntry::Submenu { label, items } => {
                    format!("{label} > {}", labels(items).join(", "))
                }
                MenuEntry::Separator => "-".into(),
                MenuEntry::Native(_) => "native".into(),
            })
            .collect()
    }

    fn built(menus: &Menus, target: &ContextTarget) -> Vec<String> {
        labels(&menus.build(target, 1000, 2000).0)
    }

    #[test]
    fn a_lone_item_stands_alone_and_several_share_a_submenu() {
        let mut menus = Menus::default();
        menus
            .create("e", "Ext", &json!({ "id": "a", "title": "One" }))
            .unwrap();
        assert_eq!(built(&menus, &page()), ["One"]);
        menus
            .create("e", "Ext", &json!({ "id": "b", "title": "Two" }))
            .unwrap();
        assert_eq!(built(&menus, &page()), ["Ext > One, Two"]);
    }

    #[test]
    fn items_show_only_on_what_they_are_for() {
        let mut menus = Menus::default();
        let item = json!({ "id": "a", "title": "Look up %s", "contexts": ["selection"] });
        menus.create("e", "Ext", &item).unwrap();
        assert!(built(&menus, &page()).is_empty());
        let selected = ContextTarget {
            selection: "word".into(),
            ..page()
        };
        assert_eq!(built(&menus, &selected), ["Look up word"]);
        let image = json!({ "id": "b", "title": "Save", "contexts": ["image"] });
        menus.remove_all("e");
        menus.create("e", "Ext", &image).unwrap();
        let on_image = ContextTarget {
            media: MediaKind::Image,
            media_url: "https://a.com/i.png".into(),
            ..page()
        };
        assert_eq!(built(&menus, &on_image), ["Save"]);
        assert!(built(&menus, &page()).is_empty());
    }

    #[test]
    fn patterns_narrow_where_an_item_shows() {
        let mut menus = Menus::default();
        let item = json!({ "id": "a", "title": "T", "documentUrlPatterns": ["https://b.com/*"] });
        menus.create("e", "Ext", &item).unwrap();
        assert!(built(&menus, &page()).is_empty());
        let elsewhere = ContextTarget {
            page_url: "https://b.com/x".into(),
            ..Default::default()
        };
        assert_eq!(built(&menus, &elsewhere), ["T"]);
    }

    #[test]
    fn children_nest_and_go_with_their_parent() {
        let mut menus = Menus::default();
        menus
            .create("e", "Ext", &json!({ "id": "a", "title": "Parent" }))
            .unwrap();
        menus
            .create(
                "e",
                "Ext",
                &json!({ "id": "b", "parentId": "a", "title": "Child" }),
            )
            .unwrap();
        assert_eq!(built(&menus, &page()), ["Parent > Child"]);
        menus.remove("e", &json!("a"));
        assert!(built(&menus, &page()).is_empty());
    }

    #[test]
    fn a_child_shows_wherever_its_parent_does() {
        let mut menus = Menus::default();
        let parent = json!({ "id": "a", "title": "Fill", "contexts": ["editable"] });
        menus.create("e", "Ext", &parent).unwrap();
        let child = json!({ "id": "b", "parentId": "a", "title": "Login" });
        menus.create("e", "Ext", &child).unwrap();
        let field = ContextTarget {
            is_editable: true,
            ..page()
        };
        assert_eq!(built(&menus, &field), ["Fill > Login"]);
    }

    #[test]
    fn a_chosen_number_leads_back_to_its_item() {
        let mut menus = Menus::default();
        menus
            .create("a", "A", &json!({ "id": "x", "title": "X" }))
            .unwrap();
        menus
            .create("b", "B", &json!({ "id": 7, "title": "Y" }))
            .unwrap();
        let (entries, choices) = menus.build(&page(), 1000, 2000);
        assert_eq!(labels(&entries), ["X", "Y"]);
        assert_eq!(choices[1].extension, "b");
        let info = menus.choose(&choices[1], &page()).unwrap();
        assert_eq!(info["menuItemId"], 7);
        assert_eq!(info["pageUrl"], "https://a.com/");
    }

    #[test]
    fn a_checkbox_flips_and_a_radio_group_keeps_one() {
        let mut menus = Menus::default();
        for (id, kind) in [("c", "checkbox"), ("r1", "radio"), ("r2", "radio")] {
            menus
                .create("e", "Ext", &json!({ "id": id, "title": id, "type": kind }))
                .unwrap();
        }
        let choice = |id: &str| Choice {
            extension: "e".into(),
            id: json!(id),
        };
        let info = menus.choose(&choice("c"), &page()).unwrap();
        assert_eq!(
            (&info["wasChecked"], &info["checked"]),
            (&json!(false), &json!(true))
        );
        menus.choose(&choice("r1"), &page()).unwrap();
        menus.choose(&choice("r2"), &page()).unwrap();
        assert_eq!(built(&menus, &page()), ["Ext > ✓ c, r1, ✓ r2"]);
    }

    #[test]
    fn an_update_changes_only_what_it_names() {
        let mut menus = Menus::default();
        menus
            .create(
                "e",
                "Ext",
                &json!({ "id": "a", "title": "Old", "contexts": ["all"] }),
            )
            .unwrap();
        menus
            .update("e", &json!("a"), &json!({ "title": "New" }))
            .unwrap();
        assert_eq!(built(&menus, &page()), ["New"]);
        assert!(menus.update("e", &json!("b"), &json!({})).is_err());
    }

    #[test]
    fn hostile_items_stay_bounded() {
        let mut menus = Menus::default();
        assert!(menus
            .create("e", "E", &json!({ "title": "no id" }))
            .is_err());
        assert!(menus.create("e", "E", &json!("not an object")).is_err());
        assert!(menus
            .create("e", "E", &json!({ "id": "a", "type": "evil" }))
            .is_err());
        for id in 0..MAX_ITEMS {
            menus
                .create("e", "E", &json!({ "id": id, "title": "x" }))
                .unwrap();
        }
        assert!(menus
            .create("e", "E", &json!({ "id": "over", "title": "x" }))
            .is_err());
        // A cycle of parents only hides its items.
        let mut loops = Menus::default();
        loops
            .create(
                "e",
                "E",
                &json!({ "id": "a", "parentId": "b", "title": "x" }),
            )
            .unwrap();
        loops
            .create(
                "e",
                "E",
                &json!({ "id": "b", "parentId": "a", "title": "y" }),
            )
            .unwrap();
        assert!(built(&loops, &page()).is_empty());
        loops.remove("e", &json!("a"));
    }

    #[test]
    fn a_menu_never_runs_past_the_numbers_it_was_given() {
        let mut menus = Menus::default();
        for id in 0..10 {
            menus
                .create("e", "E", &json!({ "id": id, "title": "x" }))
                .unwrap();
        }
        let (_, choices) = menus.build(&page(), 1000, 1003);
        assert_eq!(choices.len(), 3);
    }
}
