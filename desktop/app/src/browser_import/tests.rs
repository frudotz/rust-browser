//! Fixtures written from knowledge of each browser's format: there was no
//! real file to copy. The Arc sidebar `SAMPLE` is hand-laid like Arc's own,
//! `owners_arc` has the shape of the owner's sidebar, and the Chromium
//! fixtures follow Chromium's `Bookmarks`, `Local State` and `Preferences`.

use serde_json::{json, Value};

use std::collections::HashMap;

use super::{
    arc::*,
    plan::{self, *},
    *,
};
use crate::browser::profiles;

const SAMPLE: &str = r#"{
  "version": 1,
  "sidebar": {
    "containers": [
      { "global": {} },
      {
        "spaces": [
          "space-work",
          {
            "id": "space-work",
            "title": "Work",
            "profile": { "custom": { "_0": { "directoryBasename": "Profile 1" } } },
            "containerIDs": ["unpinned", "work-open", "pinned", "work-pins"],
            "customInfo": { "iconType": { "emoji_v2": "💼" } }
          },
          "space-home",
          {
            "id": "space-home",
            "title": "Home",
            "profile": { "default": true },
            "newContainerIDs": [{ "pinned": {} }, "home-pins", { "unpinned": {} }, "home-open"],
            "customInfo": { "iconType": { "icon": "house" } }
          }
        ],
        "items": [
          "work-pins",
          { "id": "work-pins", "parentID": null, "childrenIds": ["mail", "docs", "note"], "title": null,
            "data": { "itemContainer": { "containerType": { "spaceItems": { "_0": "space-work" } } } } },
          "mail",
          { "id": "mail", "parentID": "work-pins", "childrenIds": [], "title": null,
            "data": { "tab": { "savedURL": "https://mail.example/", "savedTitle": "Mail" } } },
          "docs",
          { "id": "docs", "parentID": "work-pins", "childrenIds": ["spec", "inner"], "title": "Docs",
            "data": { "list": {} } },
          "spec",
          { "id": "spec", "parentID": "docs", "childrenIds": [], "title": "Spec (renamed)",
            "data": { "tab": { "savedURL": "https://docs.example/spec", "savedTitle": "Spec" } } },
          "inner",
          { "id": "inner", "parentID": "docs", "childrenIds": ["notes"], "title": "Inner",
            "data": { "list": {} } },
          "notes",
          { "id": "notes", "parentID": "inner", "childrenIds": [], "title": null,
            "data": { "tab": { "savedURL": "https://notes.example/", "savedTitle": "Notes" } } },
          "note",
          { "id": "note", "parentID": "work-pins", "childrenIds": [], "title": "My easel",
            "data": { "easel": { "easelID": "x" } } },
          "work-open",
          { "id": "work-open", "parentID": null, "childrenIds": ["open-one"], "title": null,
            "data": { "itemContainer": {} } },
          "open-one",
          { "id": "open-one", "parentID": "work-open", "childrenIds": [], "title": null,
            "data": { "tab": { "savedURL": "https://open.example/", "savedTitle": "Open" } } },
          "home-pins",
          { "id": "home-pins", "parentID": null, "childrenIds": ["news"], "title": null,
            "data": { "itemContainer": {} } },
          "news",
          { "id": "news", "parentID": "home-pins", "childrenIds": [], "title": null,
            "data": { "tab": { "savedURL": "https://news.example/", "savedTitle": "News" } } },
          "home-open",
          { "id": "home-open", "parentID": null, "childrenIds": [], "title": null,
            "data": { "itemContainer": {} } },
          "top",
          { "id": "top", "parentID": null, "childrenIds": ["app"], "title": null,
            "data": { "itemContainer": { "containerType": { "topApps": { "_0": { "default": {} } } } } } },
          "app",
          { "id": "app", "parentID": "top", "childrenIds": [], "title": null,
            "data": { "tab": { "savedURL": "https://app.example/", "savedTitle": "App" } } }
        ],
        "topAppsContainerIDs": [{ "default": true }, "top"]
      }
    ]
  }
}"#;

fn sample() -> Sidebar {
    parse_sidebar(SAMPLE).unwrap()
}

fn names() -> HashMap<String, String> {
    HashMap::from([("Profile 1".to_string(), "Client".to_string())])
}

fn tab_titles(items: &[Item]) -> Vec<String> {
    let mut titles = Vec::new();
    for item in items {
        match item {
            Item::Link(tab) => titles.push(tab.title.clone()),
            Item::Folder(folder) => titles.extend(tab_titles(&folder.items)),
        }
    }
    titles
}

#[test]
fn spaces_come_with_their_title_icon_and_profile() {
    let sidebar = sample();
    let work = &sidebar.spaces[0];
    assert_eq!((work.title.as_str(), work.icon.as_str()), ("Work", "💼"));
    assert_eq!(work.profile, ArcProfile::Custom("Profile 1".into()));
    let home = &sidebar.spaces[1];
    assert_eq!((home.title.as_str(), home.icon.as_str()), ("Home", "home"));
    assert_eq!(home.profile, ArcProfile::Default);
}

#[test]
fn folders_nest_and_titles_prefer_the_one_the_user_gave() {
    let sidebar = sample();
    let items = &sidebar.spaces[0].items;
    assert_eq!(tab_titles(items), ["Mail", "Spec (renamed)", "Notes"]);
    let Item::Folder(docs) = &items[1] else {
        panic!("Docs is a folder");
    };
    assert_eq!(docs.title, "Docs");
    let Item::Folder(inner) = &docs.items[1] else {
        panic!("Inner is a folder");
    };
    assert_eq!(inner.title, "Inner");
}

#[test]
fn top_apps_become_favorites_with_their_profile() {
    let sidebar = sample();
    assert_eq!(sidebar.favorites.len(), 1);
    assert_eq!(sidebar.favorites[0].0, ArcProfile::Default);
    assert_eq!(sidebar.favorites[0].1.url, "https://app.example/");
}

#[test]
fn what_cannot_come_is_said_out_loud() {
    let warnings = sample().warnings.join("\n");
    assert!(warnings.contains("My easel in Work"), "{warnings}");
    assert!(warnings.contains("1 open tabs"), "{warnings}");
}

#[test]
fn a_file_that_is_not_a_sidebar_is_an_error_not_an_empty_import() {
    assert!(parse_sidebar("not json").is_err());
    assert!(parse_sidebar("{}").is_err());
    assert!(parse_sidebar(r#"{"sidebar":{"containers":[{"global":{}}]}}"#).is_err());
}

fn minimal(items: Value) -> String {
    json!({"sidebar": {"containers": [{
        "spaces": ["s", {"id": "s", "title": "S", "containerIDs": ["pinned", "root"]}],
        "items": items,
    }]}})
    .to_string()
}

fn root(children: &[&str]) -> Vec<Value> {
    vec![
        json!("root"),
        json!({"id": "root", "childrenIds": children, "data": {"itemContainer": {}}}),
    ]
}

fn tab(id: &str, parent: &str, url: &str) -> Vec<Value> {
    vec![
        json!(id),
        json!({"id": id, "parentID": parent, "childrenIds": [],
               "data": {"tab": {"savedURL": url, "savedTitle": id}}}),
    ]
}

#[test]
fn addresses_orbit_cannot_open_are_named_and_left_out() {
    let items = [
        root(&["a", "b", "c", "d"]),
        tab("a", "root", "https://fine.example/"),
        tab("b", "root", "arc://settings"),
        tab("c", "root", "javascript:alert(1)"),
        tab("d", "root", "file:///etc/passwd"),
    ]
    .concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert_eq!(tab_titles(&sidebar.spaces[0].items), ["a"]);
    let warnings = sidebar.warnings.join("\n");
    for expected in ["arc:", "javascript:", "file:"] {
        assert!(warnings.contains(expected), "{warnings}");
    }
}

#[test]
fn a_loop_in_the_file_ends() {
    let items = [
        root(&["x"]),
        vec![
            json!("x"),
            json!({"id": "x", "parentID": "y", "childrenIds": ["y"], "title": "X", "data": {"list": {}}}),
            json!("y"),
            json!({"id": "y", "parentID": "x", "childrenIds": ["x", "root"], "title": "Y", "data": {"list": {}}}),
        ],
    ]
    .concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert_eq!(sidebar.spaces[0].items.len(), 1);
}

#[test]
fn a_chain_too_deep_keeps_its_tabs() {
    let mut items = root(&["f0"]);
    for depth in 0..200 {
        let (id, next) = (format!("f{depth}"), format!("f{}", depth + 1));
        items.push(json!(id));
        items.push(json!({"id": id, "childrenIds": [next], "title": id, "data": {"list": {}}}));
    }
    items.extend(tab("f200", "f199", "https://deep.example/"));
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert_eq!(tab_titles(&sidebar.spaces[0].items), ["f200"]);
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("too deep")));
}

#[test]
fn an_endless_chain_cannot_run_the_stack_out_and_is_still_reported() {
    let depth = 200_000;
    let mut items = root(&["f0"]);
    for level in 0..depth {
        let (id, next) = (format!("f{level}"), format!("f{}", level + 1));
        items.push(json!(id));
        items.push(json!({"id": id, "childrenIds": [next], "title": id, "data": {"list": {}}}));
    }
    items.extend(tab(
        &format!("f{depth}"),
        "f199999",
        "https://deep.example/",
    ));
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert!(tab_titles(&sidebar.spaces[0].items).is_empty());
    let warnings = sidebar.warnings.join("\n");
    assert!(
        warnings.contains("1 saved tabs belong to no Space"),
        "{warnings}"
    );
}

#[test]
fn children_only_linked_by_parent_are_found() {
    let items = [root(&[]), tab("a", "root", "https://a.example/")].concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert_eq!(tab_titles(&sidebar.spaces[0].items), ["a"]);
}

#[test]
fn an_id_with_no_item_is_warned_about() {
    let sidebar = parse_sidebar(&minimal(root(&["ghost"]).into())).unwrap();
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("isn't in Arc's file")));
}

#[test]
fn tabs_nothing_leads_to_are_named() {
    let items = [root(&[]), tab("lost", "elsewhere", "https://a.example/")].concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("lost")));
}

#[test]
fn a_tab_with_no_address_is_warned_about() {
    let items = [
        root(&["a"]),
        vec![
            json!("a"),
            json!({"id": "a", "title": "Blank", "data": {"tab": {}}}),
        ],
    ]
    .concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("Blank")));
}

#[test]
fn lists_of_only_objects_read_the_same() {
    let text = json!({"sidebar": {"containers": [{
        "spaces": [{"id": "s", "title": "S", "containerIDs": ["pinned", "root"]}, 7],
        "items": [
            {"id": "root", "childrenIds": ["a"], "data": {"itemContainer": {}}},
            {"id": "a", "parentID": "root", "data": {"tab": {"savedURL": "https://a.example/"}}}
        ],
    }]}})
    .to_string();
    let sidebar = parse_sidebar(&text).unwrap();
    assert_eq!(tab_titles(&sidebar.spaces[0].items), ["a.example"]);
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("could not be read")));
}

#[test]
fn a_profile_it_cannot_read_is_warned_about() {
    let text = json!({"sidebar": {"containers": [{
        "spaces": ["s", {"id": "s", "title": "S", "profile": {"odd": 1}}],
    }]}})
    .to_string();
    let sidebar = parse_sidebar(&text).unwrap();
    assert_eq!(sidebar.spaces[0].profile, ArcProfile::Default);
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("uses Main")));
}

#[test]
fn split_views_come_across_as_their_tabs() {
    let items = [
        root(&["split"]),
        vec![
            json!("split"),
            json!({"id": "split", "childrenIds": ["a", "b"], "data": {"splitView": {}}}),
        ],
        tab("a", "split", "https://a.example/"),
        tab("b", "split", "https://b.example/"),
    ]
    .concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    assert_eq!(tab_titles(&sidebar.spaces[0].items), ["a", "b"]);
    assert!(sidebar
        .warnings
        .iter()
        .any(|warning| warning.contains("split view")));
}

#[test]
fn arcs_default_profile_is_the_main_one_and_the_rest_keep_their_names() {
    let map = orbit_profiles(&sample(), &names());
    assert_eq!(map[&ArcProfile::Default], None);
    assert_eq!(
        map[&ArcProfile::Custom("Profile 1".into())].as_deref(),
        Some("Client")
    );
}

#[test]
fn two_arc_profiles_with_one_name_stay_two_profiles() {
    let mut sidebar = sample();
    sidebar.spaces[1].profile = ArcProfile::Custom("Profile 2".into());
    let names = HashMap::from([
        ("Profile 1".to_string(), "Work".to_string()),
        ("Profile 2".to_string(), "work".to_string()),
    ]);
    let map = orbit_profiles(&sidebar, &names);
    let (one, two) = (
        map[&ArcProfile::Custom("Profile 1".into())].clone(),
        map[&ArcProfile::Custom("Profile 2".into())].clone(),
    );
    assert!(
        !profiles::same(one.as_deref(), two.as_deref()),
        "{one:?} {two:?}"
    );
}

/// The shape of the owner's Arc: 5 spaces, 4 profiles, 42 saved tabs and 3
/// folders, and 6 top apps.
fn owners_arc() -> String {
    let spaces_in = [
        ("Personal", json!({"default": true}), 12),
        (
            "Work",
            json!({"custom": {"_0": {"directoryBasename": "Profile 1"}}}),
            10,
        ),
        (
            "Client",
            json!({"custom": {"_0": {"directoryBasename": "Profile 2"}}}),
            8,
        ),
        (
            "Side",
            json!({"custom": {"_0": {"directoryBasename": "Profile 3"}}}),
            6,
        ),
        ("Reading", json!({"default": true}), 6),
    ];
    let mut spaces = Vec::new();
    let mut items = Vec::new();
    for (index, (title, profile, tabs)) in spaces_in.iter().enumerate() {
        let (pins, open) = (format!("pins-{index}"), format!("open-{index}"));
        spaces.push(json!(format!("space-{index}")));
        spaces.push(json!({
            "id": format!("space-{index}"),
            "title": title,
            "profile": profile,
            "containerIDs": ["unpinned", open, "pinned", pins],
        }));
        // The first three spaces have a folder, holding two of their tabs.
        let mut children = Vec::new();
        for tab_index in 0..*tabs {
            let id = format!("tab-{index}-{tab_index}");
            let in_folder = index < 3 && tab_index < 2;
            let parent = if in_folder {
                format!("folder-{index}")
            } else {
                pins.clone()
            };
            if !in_folder {
                children.push(id.clone());
            }
            items.extend(tab(
                &id,
                &parent,
                &format!("https://{index}.example/{tab_index}"),
            ));
        }
        if index < 3 {
            let folder = format!("folder-{index}");
            children.insert(1, folder.clone());
            let inside = [format!("tab-{index}-0"), format!("tab-{index}-1")];
            items.push(json!(folder));
            items.push(
                json!({"id": folder, "parentID": pins, "childrenIds": inside,
                              "title": "Folder", "data": {"list": {}}}),
            );
        }
        items.push(json!(pins));
        items.push(json!({"id": pins, "childrenIds": children, "data": {"itemContainer": {}}}));
        items.push(json!(open));
        items.push(json!({"id": open, "childrenIds": [], "data": {"itemContainer": {}}}));
    }
    let mut top: Vec<Value> = vec![json!("top-main")];
    top.push(json!({"id": "top-main", "childrenIds": ["app-0", "app-1", "app-2"], "data": {"itemContainer": {}}}));
    top.push(json!("top-work"));
    top.push(json!({"id": "top-work", "childrenIds": ["app-3", "app-4", "app-5"], "data": {"itemContainer": {}}}));
    items.extend(top);
    for app in 0..6 {
        let parent = if app < 3 { "top-main" } else { "top-work" };
        items.extend(tab(
            &format!("app-{app}"),
            parent,
            &format!("https://app{app}.example/"),
        ));
    }
    json!({"sidebar": {"containers": [{"global": {}}, {
        "spaces": spaces,
        "items": items,
        "topAppsContainerIDs": [
            {"default": true}, "top-main",
            {"custom": {"_0": {"directoryBasename": "Profile 1"}}}, "top-work",
        ],
    }]}})
    .to_string()
}

fn arc_plan(sidebar: &Sidebar, names: &HashMap<String, String>, existing: &Existing) -> Plan {
    let mut plan = Plan::default();
    plan::plan_arc(sidebar, names, existing, &mut plan);
    plan
}

fn owners_plan(existing: &Existing) -> Plan {
    let sidebar = parse_sidebar(&owners_arc()).unwrap();
    arc_plan(&sidebar, &HashMap::new(), existing)
}

/// Whether a plan would change nothing.
fn adds_nothing(plan: &Plan) -> bool {
    plan.favorites.is_empty()
        && plan.spaces.iter().all(|space| {
            space.target.is_some() && space.pins.is_empty() && space.folders.is_empty()
        })
}

/// What Orbit would hold after applying `plan`.
fn after(existing: &Existing, plan: &Plan) -> Existing {
    let mut state = existing.clone();
    let mut next_id = 1000;
    for space in &plan.spaces {
        let index = space.target.unwrap_or_else(|| {
            state.spaces.push(ExistingSpace {
                name: space.name.clone(),
                ..Default::default()
            });
            state.spaces.len() - 1
        });
        let target = &mut state.spaces[index];
        target.profile = space.profile.clone();
        let mut ids = Vec::new();
        for folder in &space.folders {
            next_id += 1;
            ids.push(next_id);
            let parent = folder.parent.map(|parent| match parent {
                FolderRef::Existing(id) => id,
                FolderRef::New(at) => ids[at],
            });
            target.folders.push(ExistingFolder {
                id: next_id,
                parent,
                name: folder.name.clone(),
            });
        }
        target
            .pins
            .extend(space.pins.iter().map(|pin| pin.url.clone()));
    }
    state.favorites.extend(
        plan.favorites
            .iter()
            .map(|favorite| (favorite.url.clone(), favorite.profile.clone())),
    );
    state
}

#[test]
fn the_owners_sidebar_is_counted_right_before_anything_happens() {
    let plan = owners_plan(&Existing::default());
    assert_eq!(plan.spaces.len(), 5);
    assert_eq!(
        plan.spaces
            .iter()
            .map(|space| space.pins.len())
            .sum::<usize>(),
        42
    );
    assert_eq!(
        plan.spaces
            .iter()
            .map(|space| space.folders.len())
            .sum::<usize>(),
        3
    );
    assert_eq!(plan.favorites.len(), 6);
    assert_eq!(plan.pins(), 48);
    assert_eq!(plan.new_spaces(), 5);
    assert_eq!(plan.spaces[0].profile, None);
    assert_eq!(plan.spaces[1].profile.as_deref(), Some("Profile 1"));
    assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
}

#[test]
fn a_folder_keeps_its_place_among_the_pins() {
    let plan = owners_plan(&Existing::default());
    let pins = &plan.spaces[0].pins;
    assert_eq!(pins[0].folder, None);
    assert_eq!(pins[1].folder, Some(FolderRef::New(0)));
    assert_eq!(pins[2].folder, Some(FolderRef::New(0)));
    assert_eq!(pins[3].folder, None);
}

#[test]
fn importing_again_adds_nothing() {
    let first = owners_plan(&Existing::default());
    let state = after(&Existing::default(), &first);
    let second = owners_plan(&state);
    assert!(adds_nothing(&second), "{second:#?}");
    assert!(second.spaces.is_empty());
    assert_eq!(second.already_here, 48);
    // And the same state comes out of applying it.
    assert_eq!(after(&state, &second).spaces, state.spaces);
}

#[test]
fn only_what_is_new_in_arc_comes_the_second_time() {
    let first = owners_plan(&Existing::default());
    let mut state = after(&Existing::default(), &first);
    state.spaces[0].pins.remove(0);
    let second = owners_plan(&state);
    assert_eq!(second.spaces[0].pins.len(), 1);
    assert_eq!(second.spaces[0].pins[0].url, "https://0.example/2");
    assert_eq!(second.spaces[0].target, Some(0));
}

#[test]
fn a_new_orbit_space_with_the_same_name_is_filled_not_doubled() {
    let existing = Existing {
        spaces: vec![ExistingSpace {
            name: "personal".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let plan = owners_plan(&existing);
    assert_eq!(plan.spaces[0].target, Some(0));
    assert_eq!(plan.spaces[1].target, None);
    assert_eq!(plan.new_spaces(), 4);
    assert_eq!(plan.pins(), 48);
}

#[test]
fn pins_already_in_a_space_are_left_alone() {
    let existing = Existing {
        spaces: vec![ExistingSpace {
            name: "Personal".into(),
            pins: vec!["https://0.example/2/".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let plan = owners_plan(&existing);
    assert_eq!(plan.spaces[0].pins.len(), 11);
    assert_eq!(plan.already_here, 1);
}

#[test]
fn a_space_already_here_keeps_its_own_profile_and_says_so() {
    let existing = Existing {
        spaces: vec![ExistingSpace {
            name: "Work".into(),
            profile: Some("Mine".into()),
            pins: vec!["https://own.example/".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let plan = owners_plan(&existing);
    assert_eq!(plan.spaces[1].profile.as_deref(), Some("Mine"));
    assert!(plan
        .warnings
        .iter()
        .any(|warning| warning.contains("keeps the Mine profile")));
}

#[test]
fn a_new_space_takes_the_profile_from_arc() {
    let plan = owners_plan(&Existing::default());
    assert_eq!(plan.spaces[1].target, None);
    assert_eq!(plan.spaces[1].profile.as_deref(), Some("Profile 1"));
    assert_eq!(
        plan.arc_profiles[&ArcProfile::Custom("Profile 1".into())].as_deref(),
        Some("Profile 1")
    );
}

#[test]
fn a_favorite_is_only_a_duplicate_in_the_same_profile() {
    let existing = Existing {
        favorites: vec![
            ("https://app0.example/".into(), None),
            ("https://app3.example/".into(), None),
        ],
        ..Default::default()
    };
    let plan = owners_plan(&existing);
    let urls: Vec<_> = plan
        .favorites
        .iter()
        .map(|favorite| favorite.url.as_str())
        .collect();
    assert!(!urls.contains(&"https://app0.example/"));
    assert!(urls.contains(&"https://app3.example/"));
}

#[test]
fn a_folder_emptied_by_moving_its_tabs_is_not_made_again() {
    let first = owners_plan(&Existing::default());
    let mut state = after(&Existing::default(), &first);
    state.spaces[0].folders.clear();
    let second = owners_plan(&state);
    assert!(adds_nothing(&second), "{second:#?}");
}

#[test]
fn an_empty_folder_from_arc_still_comes() {
    let items = [
        root(&["empty"]),
        vec![
            json!("empty"),
            json!({"id": "empty", "childrenIds": [], "title": "Later", "data": {"list": {}}}),
        ],
    ]
    .concat();
    let sidebar = parse_sidebar(&minimal(items.into())).unwrap();
    let plan = arc_plan(&sidebar, &HashMap::new(), &Existing::default());
    assert_eq!(plan.spaces[0].folders[0].name, "Later");
}

#[test]
fn nested_folders_point_at_their_parents() {
    let plan = arc_plan(&sample(), &names(), &Existing::default());
    let folders = &plan.spaces[0].folders;
    assert_eq!(folders[0].parent, None);
    assert_eq!(folders[1].parent, Some(FolderRef::New(0)));
    assert_eq!(plan.spaces[0].pins[2].folder, Some(FolderRef::New(1)));
}

// Chromium's own files.

const BOOKMARKS: &str = r#"{
  "checksum": "x",
  "roots": {
    "bookmark_bar": { "type": "folder", "name": "Bookmarks bar", "children": [
      { "type": "url", "name": "News", "url": "https://news.example/" },
      { "type": "folder", "name": "Work", "children": [
        { "type": "url", "name": "", "url": "https://mail.example/inbox" },
        { "type": "folder", "name": "Deep", "children": [
          { "type": "url", "name": "Spec", "url": "https://docs.example/spec" }
        ] }
      ] },
      { "type": "url", "name": "Bookmarklet", "url": "javascript:alert(1)" },
      { "type": "url", "name": "Settings", "url": "chrome://settings" }
    ] },
    "other": { "type": "folder", "name": "Other bookmarks", "children": [
      { "type": "url", "name": "Recipe", "url": "https://food.example/" }
    ] },
    "synced": { "type": "folder", "name": "Mobile bookmarks", "children": [] }
  },
  "version": 1
}"#;

fn titles(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Item::Link(link) => link.title.clone(),
            Item::Folder(folder) => format!("[{}]", folder.title),
        })
        .collect()
}

#[test]
fn the_bookmarks_bar_comes_first_and_other_bookmarks_become_a_folder() {
    let found = bookmarks::parse(BOOKMARKS).unwrap();
    assert_eq!(
        titles(&found.items),
        ["News", "[Work]", "[Other bookmarks]"]
    );
    assert_eq!(found.count, 4);
    let Item::Folder(work) = &found.items[1] else {
        panic!("Work is a folder");
    };
    assert!(work.collapsed);
    // An untitled bookmark goes by its site.
    assert_eq!(titles(&work.items), ["mail.example", "[Deep]"]);
}

#[test]
fn bookmarklets_and_browser_pages_stay_behind_with_a_count() {
    let found = bookmarks::parse(BOOKMARKS).unwrap();
    assert_eq!(found.warnings.len(), 1);
    assert!(
        found.warnings[0].starts_with("2 bookmarks aren't web pages"),
        "{:?}",
        found.warnings
    );
}

#[test]
fn a_file_that_is_not_bookmarks_is_an_error() {
    assert!(bookmarks::parse("not json").is_err());
    assert!(bookmarks::parse("{}").is_err());
}

#[test]
fn bookmarks_nested_endlessly_still_come_and_are_warned_about() {
    let mut node = json!({ "type": "url", "name": "Bottom", "url": "https://deep.example/" });
    // Deeper than this, serde_json stops reading the file at all.
    for _ in 0..40 {
        node = json!({ "type": "folder", "name": "F", "children": [node] });
    }
    let text = json!({ "roots": { "bookmark_bar": { "children": [node] } } }).to_string();
    let found = bookmarks::parse(&text).unwrap();
    assert_eq!(found.count, 1);
    assert!(found
        .warnings
        .iter()
        .any(|warning| warning.contains("too deep")));
}

fn space(name: &str) -> ExistingSpace {
    ExistingSpace {
        name: name.into(),
        ..Default::default()
    }
}

fn bookmark_plan(existing: &Existing) -> Plan {
    let found = bookmarks::parse(BOOKMARKS).unwrap();
    let mut plan = Plan::default();
    let name = bookmarks::folder_name("Google Chrome");
    plan::plan_bookmarks(&[(name, found.items)], existing, &mut plan);
    plan
}

#[test]
fn bookmarks_go_in_one_collapsed_folder_in_the_space_showing() {
    let existing = Existing {
        spaces: vec![space("Home"), space("Work")],
        current: 1,
        ..Default::default()
    };
    let plan = bookmark_plan(&existing);
    assert_eq!(plan.spaces.len(), 1);
    let space = &plan.spaces[0];
    assert_eq!(space.target, Some(1));
    assert_eq!(space.folders[0].name, "Google Chrome bookmarks");
    assert_eq!(space.folders[0].parent, None);
    assert!(space.folders.iter().all(|folder| folder.collapsed));
    // The folder tree is kept: Work and Deep inside it, then Other bookmarks.
    let names: Vec<_> = space
        .folders
        .iter()
        .map(|folder| folder.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["Google Chrome bookmarks", "Work", "Deep", "Other bookmarks"]
    );
    assert_eq!(space.folders[1].parent, Some(FolderRef::New(0)));
    assert_eq!(space.folders[2].parent, Some(FolderRef::New(1)));
    let spec = space.pins.iter().find(|pin| pin.title == "Spec").unwrap();
    assert_eq!(spec.folder, Some(FolderRef::New(2)));
    assert_eq!(plan.pins(), 4);
    assert_eq!(plan.new_spaces(), 0);
}

#[test]
fn importing_bookmarks_again_leaves_the_folder_alone() {
    let existing = Existing {
        spaces: vec![ExistingSpace {
            name: "Home".into(),
            folders: vec![ExistingFolder {
                id: 7,
                parent: None,
                name: "google chrome bookmarks".into(),
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let plan = bookmark_plan(&existing);
    assert!(plan.spaces.is_empty(), "{plan:#?}");
    assert_eq!(plan.already_here, 4);
    assert!(plan.warnings[0].contains("already here"));
}

#[test]
fn a_folder_of_that_name_inside_another_is_not_the_import() {
    let existing = Existing {
        spaces: vec![ExistingSpace {
            name: "Home".into(),
            folders: vec![ExistingFolder {
                id: 7,
                parent: Some(3),
                name: "Google Chrome bookmarks".into(),
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(bookmark_plan(&existing).pins(), 4);
}

#[test]
fn profile_names_come_from_local_state() {
    let names = profile_names(
        r#"{"profile":{"info_cache":{"Default":{"name":"Person 1"},"Profile 1":{"name":"Client"},"Profile 2":{}}}}"#,
    );
    assert_eq!(names.get("Default").map(String::as_str), Some("Person 1"));
    assert_eq!(names.get("Profile 1").map(String::as_str), Some("Client"));
    assert_eq!(names.len(), 2);
    assert!(profile_names("not json").is_empty());
}

fn preferences() -> Value {
    json!({ "extensions": { "settings": {
        // From the Web Store, as Chrome marks it.
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "location": 1, "from_webstore": true, "state": 1,
            "manifest": { "name": "Password thing" }
        },
        // Chrome's own, which every profile has.
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": { "location": 5, "manifest": { "name": "Web Store" } },
        "cccccccccccccccccccccccccccccccc": {
            "location": 1, "was_installed_by_default": true, "from_webstore": true
        },
        // Loaded from a folder by a developer.
        "dddddddddddddddddddddddddddddddd": {
            "location": 4, "manifest": { "name": "My tool" }
        },
        // From another store.
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee": {
            "location": 1, "from_webstore": false,
            "manifest": { "name": "Edge only", "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx" }
        },
        "ffffffffffffffffffffffffffffffff": {
            "location": 1, "from_webstore": true, "disable_reasons": [1],
            "manifest": { "name": "Old one" }
        },
        "not-an-id": { "location": 1, "from_webstore": true }
    } } })
}

#[test]
fn only_web_store_extensions_come_and_the_rest_are_named() {
    let found = extensions::sort(&[preferences()], Path::new("/nowhere"));
    assert_eq!(found.ids, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
    let skipped = found.skipped.join("\n");
    assert!(
        skipped.contains("My tool was loaded from a folder"),
        "{skipped}"
    );
    assert!(
        skipped.contains("Edge only isn't from the Chrome Web Store"),
        "{skipped}"
    );
    assert!(
        skipped.contains("1 extension that was turned off"),
        "{skipped}"
    );
    // The browser's own extensions go without a word.
    assert_eq!(found.skipped.len(), 3, "{skipped}");
}

#[test]
fn secure_preferences_add_to_preferences() {
    // Newer Chrome keeps the list in Secure Preferences, with the details
    // split between the two files.
    let plain = json!({ "extensions": { "settings": {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": { "manifest": { "name": "Split" } }
    } } });
    let secure = json!({ "extensions": { "settings": {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": { "location": 1, "from_webstore": true },
        "gggggggggggggggggggggggggggggggg": { "location": 1, "from_webstore": true }
    } } });
    let found = extensions::sort(&[plain, secure], Path::new("/nowhere"));
    assert_eq!(
        found.ids,
        [
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "gggggggggggggggggggggggggggggggg"
        ]
    );
}

/// A user data folder laid out like a browser's, under a scratch
/// `Application Support`.
struct Support(PathBuf);

impl Support {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("orbit-import-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

impl Drop for Support {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn a_scan_lists_each_profile_with_its_name_and_counts() {
    let support = Support::new("scan");
    support.write(
        "Google/Chrome/Local State",
        r#"{"profile":{"info_cache":{"Default":{"name":"Person 1"},"Profile 2":{"name":"Work"}}}}"#,
    );
    support.write("Google/Chrome/Default/Bookmarks", BOOKMARKS);
    support.write("Google/Chrome/Default/History", "");
    support.write(
        "Google/Chrome/Default/Secure Preferences",
        &preferences().to_string(),
    );
    support.write("Google/Chrome/Profile 2/History", "");
    // Nothing worth bringing: left out.
    support.write("Google/Chrome/Profile 3/Preferences", "{}");
    support.write("Google/Chrome/Guest Profile/History", "");
    support.write("BraveSoftware/Brave-Browser/Default/Bookmarks", BOOKMARKS);
    let sources = scan_in(&support.0);
    let ids: Vec<_> = sources.iter().map(|source| source.id.as_str()).collect();
    assert_eq!(ids, ["chrome:Default", "chrome:Profile 2", "brave:Default"]);
    assert_eq!(
        sources[0].to_json(),
        json!({
            "id": "chrome:Default", "key": "chrome", "browser": "Google Chrome", "profile": "Person 1",
            "bookmarks": 4, "history": true, "extensions": 1, "spaces": 0,
        })
    );
    assert_eq!(sources[1].profile, "Work");
    assert_eq!(sources[1].bookmarks, 0);
    // No Local State: the folder's name will do.
    assert_eq!(sources[2].profile, "Default");
}

#[test]
fn arc_is_scanned_by_its_sidebar_per_profile() {
    let support = Support::new("arc");
    support.write("Arc/StorableSidebar.json", SAMPLE);
    support.write(
        "Arc/User Data/Local State",
        r#"{"profile":{"info_cache":{"Default":{"name":"Me"},"Profile 1":{"name":"Client"}}}}"#,
    );
    support.write("Arc/User Data/Default/History", "");
    support.write("Arc/User Data/Profile 1/Preferences", "{}");
    let sources = scan_in(&support.0);
    let arc: Vec<_> = sources
        .iter()
        .map(|source| {
            (
                source.id.as_str(),
                source.profile.as_str(),
                source.spaces,
                source.bookmarks,
            )
        })
        .collect();
    // Home has News and the App favorite; Work has Mail, Spec and Notes.
    assert_eq!(
        arc,
        [
            ("arc:Default", "Me", 1, 2),
            ("arc:Profile 1", "Client", 1, 3)
        ]
    );
}

#[test]
fn reading_what_was_picked_names_each_profile_and_dedups_extensions() {
    let support = Support::new("read");
    support.write(
        "Google/Chrome/Local State",
        r#"{"profile":{"info_cache":{"Default":{"name":"Person 1"},"Profile 1":{"name":"Work"}}}}"#,
    );
    for profile in ["Default", "Profile 1"] {
        support.write(&format!("Google/Chrome/{profile}/Bookmarks"), BOOKMARKS);
        support.write(
            &format!("Google/Chrome/{profile}/Preferences"),
            &preferences().to_string(),
        );
    }
    support.write("Vivaldi/Default/Bookmarks", BOOKMARKS);
    let sources = scan_in(&support.0);
    let choice = Choice::from_request(&json!({
        "sources": ["chrome:Default", "chrome:Profile 1", "vivaldi:Default", "gone:Default"],
        "bookmarks": true, "history": true, "extensions": true,
    }));
    let read = read_chosen(&sources, &choice);
    let folders: Vec<_> = read
        .bookmarks
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        folders,
        [
            "Google Chrome (Person 1) bookmarks",
            "Google Chrome (Work) bookmarks",
            "Vivaldi bookmarks"
        ]
    );
    assert_eq!(read.extensions, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
    assert!(read.history.is_empty());
    assert!(read
        .warnings
        .iter()
        .any(|warning| warning.contains("no longer there")));
}

#[test]
fn a_choice_with_nothing_ticked_reads_nothing() {
    let choice = Choice::from_request(&json!({ "sources": ["chrome:Default"] }));
    assert!(!choice.bookmarks && !choice.history && !choice.extensions);
    let source = Source {
        id: "chrome:Default".into(),
        browser: BROWSERS[1],
        profile: "Person 1".into(),
        dir: "/nowhere".into(),
        bookmarks: 3,
        history: true,
        extensions: 1,
        spaces: 0,
    };
    let read = read_chosen(&[source], &choice);
    assert!(read.bookmarks.is_empty() && read.history.is_empty() && read.extensions.is_empty());
}

#[test]
fn arc_spaces_of_profiles_not_picked_stay_behind() {
    let sidebar = sample().only(&[ArcProfile::Default]);
    let titles: Vec<_> = sidebar
        .spaces
        .iter()
        .map(|space| space.title.as_str())
        .collect();
    assert_eq!(titles, ["Home"]);
    assert_eq!(sidebar.favorites.len(), 1);
}

/// A `places.sqlite` laid out as Firefox's, with its five roots under the
/// one root, and then `setup`.
fn places(path: &Path, setup: &str) -> rusqlite::Connection {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let places = rusqlite::Connection::open(path).unwrap();
    places
        .execute_batch(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT,
                visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0,
                typed INTEGER DEFAULT 0, last_visit_date INTEGER, guid TEXT);
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER,
                place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
             CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER,
                parent INTEGER, position INTEGER, title TEXT, guid TEXT);
             CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE moz_items_annos (id INTEGER PRIMARY KEY, item_id INTEGER,
                anno_attribute_id INTEGER, content TEXT);
             INSERT INTO moz_bookmarks VALUES
                (1, 2, NULL, 0, 0, '', 'root________'),
                (2, 2, NULL, 1, 0, 'menu', 'menu________'),
                (3, 2, NULL, 1, 1, 'toolbar', 'toolbar_____'),
                (4, 2, NULL, 1, 2, 'tags', 'tags________'),
                (5, 2, NULL, 1, 3, 'unfiled', 'unfiled_____'),
                (6, 2, NULL, 1, 4, 'mobile', 'mobile______');",
        )
        .unwrap();
    places.execute_batch(setup).unwrap();
    places
}

/// 2021-01-01 00:00:00 UTC, in Firefox's microseconds and in Orbit's
/// milliseconds.
const FIREFOX_JAN_2021: i64 = 1_609_459_200_000_000;
const JAN_2021_MS: i64 = 1_609_459_200_000;

/// Bookmarks in each root, with what stays behind among them, and some
/// history.
fn firefox_sample() -> String {
    format!(
        "INSERT INTO moz_places (id, url, title, visit_count, hidden, last_visit_date) VALUES
            (1, 'https://news.example/', 'News site', 2, 0, {FIREFOX_JAN_2021}),
            (2, 'https://mail.example/', NULL, 0, 0, NULL),
            (3, 'https://docs.example/spec', 'Spec', 0, 0, NULL),
            (4, 'place:sort=8&maxResults=10', 'Most visited', 0, 0, NULL),
            (5, 'javascript:alert(1)', 'Bookmarklet', 0, 0, NULL),
            (6, 'https://tagged.example/', 'Tagged', 0, 0, NULL),
            (7, 'https://phone.example/', 'Phone', 0, 0, NULL),
            (8, 'https://feed.example/item', 'Item', 0, 0, NULL),
            (9, 'https://redirect.example/', 'Redirect', 1, 1, {FIREFOX_JAN_2021}),
            (10, 'about:preferences', 'Settings', 1, 0, {FIREFOX_JAN_2021}),
            (11, 'https://menu.example/', 'Menu item', 0, 0, NULL);
         INSERT INTO moz_bookmarks VALUES
            (10, 1, 1, 3, 0, 'News', 'b1'),
            (11, 2, NULL, 3, 1, 'Work', 'f1'),
            (12, 1, 2, 11, 0, '', 'b2'),
            (13, 3, NULL, 11, 1, NULL, 's1'),
            (14, 2, NULL, 11, 2, 'Deep', 'f2'),
            (15, 1, 3, 14, 0, 'Spec', 'b3'),
            (16, 1, 4, 3, 2, 'Most visited', 'q1'),
            (17, 1, 5, 2, 0, 'Bookmarklet', 'b4'),
            (23, 1, 11, 2, 1, 'Menu item', 'b7'),
            (18, 2, NULL, 4, 0, 'reading', 't1'),
            (19, 1, 6, 18, 0, NULL, 't2'),
            (20, 1, 7, 6, 0, 'Phone', 'b5'),
            (21, 2, NULL, 5, 0, 'A feed', 'l1'),
            (22, 1, 8, 21, 0, 'Item', 'b6');
         INSERT INTO moz_anno_attributes VALUES (1, 'livemark/feedURI');
         INSERT INTO moz_items_annos VALUES (1, 21, 1, 'https://feed.example/rss');
         INSERT INTO moz_historyvisits VALUES
            (1, 0, 1, {FIREFOX_JAN_2021}, 2, 0),
            (2, 0, 1, {later}, 1, 0),
            (3, 0, 1, {framed}, 8, 0),
            (4, 0, 9, {FIREFOX_JAN_2021}, 5, 0),
            (5, 0, 10, {FIREFOX_JAN_2021}, 1, 0);",
        later = FIREFOX_JAN_2021 + 1_000_000,
        framed = FIREFOX_JAN_2021 + 2_000_000,
    )
}

const ZEN_PROFILES: &str = "[General]
StartWithLastProfile=1
Version=2

[Profile1]
Name=default
IsRelative=1
Path=Profiles/rvmgxmjn.default

[Profile0]
Name=Default (release)
IsRelative=1
Path=Profiles/wp2y8nqj.Default (release)
Default=1

[Profile2]
Name=Work
IsRelative=1
Path=Profiles/abcd1234.Work

[Profile3]
Name=Escapee
IsRelative=1
Path=../elsewhere

[Install6ED35B3CA1B5D3AF]
Default=Profiles/wp2y8nqj.Default (release)
Locked=1
";

#[test]
fn firefox_and_zen_are_offered_after_the_chromium_browsers() {
    // An earlier test builds a Chrome source from this.
    assert_eq!(BROWSERS[1].key, "chrome");
    // Firefox's family comes after all of Chromium's, and no key is used twice.
    let first = BROWSERS
        .iter()
        .position(|browser| browser.is_firefox)
        .unwrap();
    assert_eq!(BROWSERS[first].key, "firefox");
    assert_eq!(BROWSERS[first + 1].key, "zen");
    assert!(BROWSERS[first..].iter().all(|browser| browser.is_firefox));
    let mut keys: Vec<_> = BROWSERS.iter().map(|browser| browser.key).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), BROWSERS.len());
}

#[test]
fn zen_and_firefox_profiles_are_scanned_from_profiles_ini() {
    let support = Support::new("zen-scan");
    support.write("zen/profiles.ini", ZEN_PROFILES);
    // Listed but never used: no places.sqlite, so nothing to bring.
    support.write("zen/Profiles/rvmgxmjn.default/prefs.js", "");
    places(
        &support
            .0
            .join("zen/Profiles/wp2y8nqj.Default (release)/places.sqlite"),
        &firefox_sample(),
    );
    // Bookmarks but no visits.
    places(
        &support.0.join("zen/Profiles/abcd1234.Work/places.sqlite"),
        "INSERT INTO moz_places (id, url, title) VALUES (1, 'https://a.example/', 'A');
         INSERT INTO moz_bookmarks VALUES (10, 1, 1, 5, 0, 'A', 'b1');",
    );
    places(
        &support.0.join("elsewhere/places.sqlite"),
        &firefox_sample(),
    );
    // Firefox without a profiles.ini: each folder under Profiles is one.
    places(
        &support
            .0
            .join("Firefox/Profiles/x1.default-release/places.sqlite"),
        &firefox_sample(),
    );
    let sources = scan_in(&support.0);
    let found: Vec<_> = sources
        .iter()
        .map(|source| {
            (
                source.id.as_str(),
                source.profile.as_str(),
                source.bookmarks,
                source.history,
                source.extensions,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "firefox:Profiles/x1.default-release",
                "x1.default-release",
                5,
                true,
                0
            ),
            (
                "zen:Profiles/wp2y8nqj.Default (release)",
                "Default (release)",
                5,
                true,
                0
            ),
            ("zen:Profiles/abcd1234.Work", "Work", 1, false, 0),
        ]
    );
    assert_eq!(sources[1].to_json()["browser"], "Zen");
}

#[test]
fn firefox_bookmarks_keep_their_folders_and_leave_tags_separators_and_queries() {
    let support = Support::new("firefox-bookmarks");
    let dir = support.0.join("profile");
    places(&dir.join("places.sqlite"), &firefox_sample());
    let (found, history) = firefox::read_profile(&dir).unwrap().unwrap();
    assert!(history);
    // The toolbar first, then the menu and the other roots as folders. The
    // tags root, the feed and the "Most visited" query do not come.
    assert_eq!(
        titles(&found.items),
        ["News", "[Work]", "[Bookmarks menu]", "[Mobile bookmarks]"]
    );
    let Item::Folder(work) = &found.items[1] else {
        panic!("Work is a folder");
    };
    assert!(work.collapsed);
    // An untitled bookmark goes by its site; the separator is gone.
    assert_eq!(titles(&work.items), ["mail.example", "[Deep]"]);
    // The bookmarklet in the menu stays behind, with a word.
    let Item::Folder(menu) = &found.items[2] else {
        panic!("the menu is a folder");
    };
    assert_eq!(titles(&menu.items), ["Menu item"]);
    assert_eq!(found.count, 5);
    assert_eq!(found.warnings.len(), 1, "{:?}", found.warnings);
    assert!(found.warnings[0].starts_with("1 bookmark isn't a web page"));
}

#[test]
fn a_profile_without_places_has_nothing_and_a_broken_one_says_so() {
    let support = Support::new("firefox-broken");
    assert!(firefox::read_profile(&support.0.join("empty")).is_none());
    support.write("broken/places.sqlite", "this is not a database");
    assert!(firefox::read_profile(&support.0.join("broken"))
        .unwrap()
        .is_err());
}

#[test]
fn reading_a_zen_profile_brings_bookmarks_and_history_but_no_extensions() {
    let support = Support::new("zen-read");
    support.write("zen/profiles.ini", ZEN_PROFILES);
    places(
        &support
            .0
            .join("zen/Profiles/wp2y8nqj.Default (release)/places.sqlite"),
        &firefox_sample(),
    );
    // Something that would look like extensions to a Chromium reader.
    support.write(
        "zen/Profiles/wp2y8nqj.Default (release)/Preferences",
        &preferences().to_string(),
    );
    let sources = scan_in(&support.0);
    let choice = Choice::from_request(&json!({
        "sources": ["zen:Profiles/wp2y8nqj.Default (release)"],
        "bookmarks": true, "history": true, "extensions": true,
    }));
    let read = read_chosen(&sources, &choice);
    let folders: Vec<_> = read
        .bookmarks
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(folders, ["Zen bookmarks"]);
    assert!(read.extensions.is_empty());
    assert_eq!(read.history.len(), 1);
    assert!(read.history[0].firefox);
    assert_eq!(read.history[0].label, "Zen");
    assert!(
        read.warnings
            .iter()
            .all(|warning| !warning.contains("extension")),
        "{:?}",
        read.warnings
    );
}

/// Imports a scratch Firefox profile's history into a scratch store.
fn firefox_history(dir: &Path, store: &Path) -> history::Outcome {
    history::import_into(
        &[history::Source {
            profile: "main".into(),
            dir: dir.to_path_buf(),
            label: "Zen".into(),
            firefox: true,
        }],
        store,
    )
}

#[test]
fn firefox_history_keeps_its_times_and_leaves_hidden_framed_and_browser_pages() {
    let support = Support::new("firefox-history");
    let dir = support.0.join("profile");
    places(&dir.join("places.sqlite"), &firefox_sample());
    let store = support.0.join("Orbit/Imported History.sqlite");
    let outcome = firefox_history(&dir, &store);
    // The typed and the linked visit to News; not its framed one, not the
    // hidden redirect, not the settings page.
    assert_eq!(outcome.visits, 2, "{outcome:?}");
    assert!(outcome.failed.is_empty());
    let found = history::search_in(&store, "main", "", 10).unwrap();
    let urls: Vec<_> = found.iter().map(|page| page.url.as_str()).collect();
    assert_eq!(urls, ["https://news.example/"]);
    assert_eq!(found[0].title, "News site");
    assert_eq!(found[0].last_visit, JAN_2021_MS);
    assert_eq!(found[0].typed, 1);
    assert_eq!(found[0].visits, 2);
    // Again: nothing doubled.
    assert_eq!(firefox_history(&dir, &store).visits, 0);
}

#[test]
fn a_running_firefox_is_read_from_a_copy_with_its_log_and_left_untouched() {
    let support = Support::new("firefox-running");
    let dir = support.0.join("profile");
    let database = dir.join("places.sqlite");
    let firefox = places(&database, "");
    // As Firefox runs it: a write-ahead log that is not folded back in, and
    // the database held locked.
    firefox
        .execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             {}
             PRAGMA locking_mode = EXCLUSIVE;
             BEGIN EXCLUSIVE;",
            firefox_sample()
        ))
        .unwrap();
    let wal = dir.join("places.sqlite-wal");
    assert!(wal.is_file());
    let before = (
        std::fs::read(&database).unwrap(),
        std::fs::read(&wal).unwrap(),
    );
    let (found, history) = firefox::read_profile(&dir).unwrap().unwrap();
    assert_eq!(found.count, 5);
    assert!(history);
    let store = support.0.join("Orbit/Imported History.sqlite");
    assert_eq!(firefox_history(&dir, &store).visits, 2);
    let after = (
        std::fs::read(&database).unwrap(),
        std::fs::read(&wal).unwrap(),
    );
    assert!(before == after, "the browser's files changed");
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".import"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    firefox.execute_batch("ROLLBACK;").unwrap();
}

// Safari. No real export was at hand: `Bookmarks.html` follows the Netscape
// format Safari has always exported, and `History.json` the shape guessed at
// in `safari.rs`, in each of the ways it is read.

/// A .zip of these entries, stored as they are, written by hand so that a
/// test can give an entry any name at all.
fn zip_of(entries: &[(&str, &str)]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let (mut zip, mut directory) = (Vec::new(), Vec::new());
    for (name, text) in entries {
        let (name, data) = (name.as_bytes(), text.as_bytes());
        let offset = zip.len() as u32;
        let (crc, size, length) = (crc32(data), data.len() as u32, name.len() as u16);
        // Version 2.0, no flags, stored, 1980-01-01.
        let common = |out: &mut Vec<u8>| {
            for part in [
                &20u16.to_le_bytes()[..],
                &0u16.to_le_bytes(),
                &0u16.to_le_bytes(),
            ] {
                out.extend_from_slice(part);
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
        };
        zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut zip);
        zip.extend_from_slice(name);
        zip.extend_from_slice(data);
        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        common(&mut directory);
        // No comment, disk 0, no attributes, and where the entry starts.
        directory.extend_from_slice(&[0; 6]);
        directory.extend_from_slice(&0u32.to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name);
    }
    let (start, count) = (zip.len() as u32, entries.len() as u16);
    zip.extend_from_slice(&directory);
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&[0; 4]);
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    zip.extend_from_slice(&start.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

const SAFARI_BOOKMARKS: &str = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<HTML>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<Title>Bookmarks</Title>
<H1>Bookmarks</H1>
<DL><p>
	<DT><H3 FOLDED>Favorites</H3>
	<DL><p>
		<DT><A HREF="https://apple.com/">Apple</A>
		<DT><H3 FOLDED>News &amp; Weather</H3>
		<DL><p>
			<DT><A HREF="https://news.example/?a=1&amp;b=2" ADD_DATE="1609459200">News &#8211; today</A>
		</DL><p>
		<DT><A HREF="javascript:alert(1)">A bookmarklet</A>
	</DL><p>
	<DT><H3>Empty</H3>
	<DL><p>
	</DL><p>
	<DT><A HREF='https://loose.example/'></A>
	<!-- <DT><A HREF="https://commented.example/">Not here</A> -->
	<DT><H3 id="com.apple.ReadingList">Reading List</H3>
	<DL><p>
		<DT><A HREF="https://read.example/later">Later</A>
	</DL><p>
</DL><p>
</HTML>
"#;

#[test]
fn safari_bookmarks_keep_their_folders_and_reading_list_is_one_of_them() {
    let found = safari::parse_bookmarks(SAFARI_BOOKMARKS).unwrap();
    assert_eq!(found.count, 4);
    let top: Vec<_> = found
        .items
        .iter()
        .map(|item| match item {
            Item::Folder(folder) => format!("folder {}", folder.title),
            Item::Link(link) => format!("link {}", link.title),
        })
        .collect();
    assert_eq!(
        top,
        [
            "folder Favorites",
            "folder Empty",
            "link loose.example",
            "folder Reading List"
        ]
    );
    let Item::Folder(favorites) = &found.items[0] else {
        panic!("Favorites is a folder");
    };
    assert!(favorites.collapsed);
    let Item::Folder(news) = &favorites.items[1] else {
        panic!("News is a folder inside Favorites");
    };
    assert_eq!(news.title, "News & Weather");
    assert_eq!(
        news.items,
        [Item::Link(Link {
            url: "https://news.example/?a=1&b=2".into(),
            title: "News – today".into(),
        })]
    );
    assert_eq!(found.warnings.len(), 1, "{:?}", found.warnings);
    assert!(found.warnings[0].contains("1 bookmark"));
}

#[test]
fn safari_bookmarks_left_unclosed_or_nested_endlessly_still_come() {
    let found =
        safari::parse_bookmarks("<DL><DT><H3>A</H3><DL><DT><A HREF=https://a.example/>A page")
            .unwrap();
    assert_eq!(titles(&found.items), ["[A]"]);
    let Item::Folder(folder) = &found.items[0] else {
        panic!("A is a folder");
    };
    assert_eq!(titles(&folder.items), ["A page"]);
    let deep =
        "<DT><H3>Deep</H3><DL>".repeat(40) + "<DT><A HREF=\"https://deep.example/\">Deep page</A>";
    let found = safari::parse_bookmarks(&format!("<DL>{deep}")).unwrap();
    assert_eq!(found.count, 1);
    assert!(found
        .warnings
        .iter()
        .any(|warning| warning.contains("too deep")));
    assert!(safari::parse_bookmarks("just some text").is_err());
}

/// 2021-01-01 00:00:00 UTC in each of the units a time might be in.
const JAN_2021_S: i64 = 1_609_459_200;

#[test]
fn safari_history_times_are_read_in_any_unit() {
    for (value, expected) in [
        (json!(JAN_2021_S * 1_000_000), JAN_2021_MS),
        (json!(JAN_2021_MS), JAN_2021_MS),
        (json!(JAN_2021_S), JAN_2021_MS),
        (json!(JAN_2021_S as f64 + 0.5), JAN_2021_MS + 500),
        (json!(JAN_2021_MS.to_string()), JAN_2021_MS),
    ] {
        assert_eq!(safari::unix_ms(&value), Some(expected), "{value}");
    }
    for nothing in [
        json!(0),
        json!(-5),
        json!(null),
        json!("soon"),
        json!(1e300),
    ] {
        assert_eq!(safari::unix_ms(&nothing), None, "{nothing}");
    }
}

fn safari_history() -> String {
    json!({
        "metadata": { "browser_name": "Safari", "data_type": "history" },
        "history": [
            { "url": "https://micro.example/", "title": "Micro", "time_usec": JAN_2021_S * 1_000_000, "visit_count": 3 },
            { "url": "https://milli.example/", "title": "Milli", "timestamp": JAN_2021_MS },
            { "url": "https://seconds.example/", "last_visited": JAN_2021_S },
            { "url": "https://micro.example/", "title": "", "time": JAN_2021_S * 1_000_000 + 1_000_000, "visit_count": 1 },
            { "url": "file:///Users/me/notes.txt", "time_usec": JAN_2021_S * 1_000_000 },
            { "title": "No address", "time_usec": JAN_2021_S * 1_000_000 },
            { "url": "https://when.example/", "title": "No time" }
        ]
    })
    .to_string()
}

#[test]
fn safari_history_becomes_pages_with_their_times_once_each() {
    let (pages, warnings) = safari::parse_history(safari_history().as_bytes()).unwrap();
    let urls: Vec<_> = pages.iter().map(|page| page.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "https://micro.example/",
            "https://milli.example/",
            "https://seconds.example/"
        ]
    );
    assert_eq!(pages[0].times, [JAN_2021_MS, JAN_2021_MS + 1000]);
    assert_eq!(
        (pages[0].title.as_str(), pages[0].visit_count),
        ("Micro", 3)
    );
    assert_eq!(pages[1].times, [JAN_2021_MS]);
    assert_eq!(pages[2].times, [JAN_2021_MS]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("no time"));

    // A list at the top reads the same; anything else is no history.
    let list = json!([{ "url": "https://a.example/", "time_usec": JAN_2021_S * 1_000_000 }]);
    let (pages, _) = safari::parse_history(list.to_string().as_bytes()).unwrap();
    assert_eq!(pages.len(), 1);
    assert!(safari::parse_history(br#"{"pages": []}"#).is_err());
    assert!(safari::parse_history(b"not json").is_err());

    let support = Support::new("safari-history-store");
    let store = support.0.join("Orbit/Imported History.sqlite");
    let (pages, _) = safari::parse_history(safari_history().as_bytes()).unwrap();
    assert_eq!(history::import_visited_into("main", &pages, &store), Ok(4));
    let found = history::search_in(&store, "main", "micro", 5).unwrap();
    assert_eq!(found[0].last_visit, JAN_2021_MS + 1000);
    assert_eq!((found[0].title.as_str(), found[0].visits), ("Micro", 3));
    // Again: nothing doubled.
    assert_eq!(history::import_visited_into("main", &pages, &store), Ok(0));
}

/// Writes a .zip into a scratch folder and reads it as Safari's export,
/// unpacking inside that folder.
fn read_safari(
    support: &Support,
    entries: &[(&str, &str)],
    saves_passwords: bool,
) -> Result<safari::Export, String> {
    let zip = support.0.join("Safari Export.zip");
    std::fs::write(&zip, zip_of(entries)).unwrap();
    let scratch = support.0.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let read = safari::read_export_in(&zip, saves_passwords, &scratch);
    let left: Vec<_> = std::fs::read_dir(&scratch).unwrap().flatten().collect();
    assert!(left.is_empty(), "left behind: {left:?}");
    read
}

#[test]
fn a_safari_export_brings_bookmarks_and_history_and_points_to_the_passwords() {
    let support = Support::new("safari-export");
    let history = safari_history();
    let entries = [
        ("Bookmarks.html", SAFARI_BOOKMARKS),
        ("History.json", history.as_str()),
        ("Passwords.csv", "Title,URL,Username,Password\n"),
        ("PaymentCards.json", "{}"),
        ("Extensions.json", "{}"),
    ];
    let export = read_safari(&support, &entries, true).unwrap();
    assert_eq!(export.bookmarks.count, 4);
    assert_eq!(export.history.len(), 3);
    assert!(
        export
            .warnings
            .iter()
            .any(|warning| warning.contains("Passwords.csv") && warning.contains("Settings")),
        "{:?}",
        export.warnings
    );
    let export = read_safari(&support, &entries, false).unwrap();
    assert!(export
        .warnings
        .iter()
        .any(|warning| warning.contains("doesn't save them")));

    // In a folder of its own inside the .zip, it is found the same.
    let export = read_safari(
        &support,
        &[("Safari Export/Bookmarks.html", SAFARI_BOOKMARKS)],
        true,
    )
    .unwrap();
    assert_eq!(export.bookmarks.count, 4);
}

#[test]
fn a_zip_that_is_not_a_safari_export_is_an_error() {
    let support = Support::new("safari-not");
    let not = read_safari(
        &support,
        &[("photo.jpg", "jpeg"), ("notes.txt", "hi")],
        true,
    );
    assert!(not.unwrap_err().contains("isn't one Safari exported"));
    let empty = read_safari(&support, &[("Extensions.json", "{}")], true);
    assert!(empty
        .unwrap_err()
        .contains("no bookmarks, history or passwords"));
    let text = support.0.join("Bookmarks.html");
    std::fs::write(&text, SAFARI_BOOKMARKS).unwrap();
    assert!(safari::read_export_in(&text, true, &support.0).is_err());
    assert!(safari::read_export_in(&support.0.join("missing.zip"), true, &support.0).is_err());
}

#[test]
fn entries_that_point_out_of_the_zip_are_never_read_or_written() {
    let support = Support::new("safari-escape");
    let evil = r#"<DL><DT><A HREF="https://evil.example/">Evil</A></DL>"#;
    // Nothing but names with a way out: not an export.
    let escaping = read_safari(
        &support,
        &[
            ("../Bookmarks.html", evil),
            ("/tmp/History.json", "[]"),
            ("a/../../Bookmarks.html", evil),
        ],
        true,
    );
    assert!(escaping.is_err());
    // Beside a real one, they are passed over.
    let export = read_safari(
        &support,
        &[
            ("../Bookmarks.html", evil),
            ("../evil.txt", "evil"),
            ("Bookmarks.html", SAFARI_BOOKMARKS),
        ],
        true,
    )
    .unwrap();
    assert_eq!(export.bookmarks.count, 4);
    assert!(!format!("{:?}", export.bookmarks.items).contains("evil"));
    assert!(!support.0.join("evil.txt").exists());
    assert!(!support.0.join("Bookmarks.html").exists());
}

#[test]
fn safari_is_always_offered_and_never_read_from_a_folder() {
    let safari = safari_source();
    let mut row = safari.to_json();
    row.as_object_mut().unwrap().remove("profile");
    assert_eq!(
        row,
        json!({
            "id": "safari", "key": "safari", "browser": "Safari", "guided": true,
            "bookmarks": 0, "history": false, "extensions": 0, "spaces": 0,
        })
    );
    assert_eq!(BROWSERS[1].key, "chrome");
    assert!(BROWSERS.iter().all(|browser| browser.key != "safari"));
    let read = read_chosen(
        &[safari],
        &Choice {
            sources: vec!["safari".into()],
            bookmarks: true,
            history: true,
            extensions: true,
        },
    );
    assert!(read.bookmarks.is_empty() && read.history.is_empty() && read.extensions.is_empty());
    assert!(read.warnings.is_empty(), "{:?}", read.warnings);
}
