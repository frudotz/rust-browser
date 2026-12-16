//! Tabs that left Today on their own, kept so they can be found again from
//! the command bar. One list for every window, in `archive.json`.

use std::{cell::RefCell, path::PathBuf};

use serde_json::{json, Map, Value};

/// How many tabs are kept. The oldest go first.
const KEPT: usize = 5000;

#[derive(Debug, Clone, PartialEq)]
pub struct Archived {
    pub url: String,
    pub title: String,
    /// In seconds since the epoch.
    pub archived_at: u64,
}

fn entry_from_json(value: &Value) -> Option<Archived> {
    Some(Archived {
        url: value.get("url")?.as_str()?.to_string(),
        title: value
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        archived_at: value
            .get("archived_at")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
    })
}

fn from_json(file: &Map<String, Value>) -> Vec<Archived> {
    let entries = file.get("tabs").and_then(Value::as_array);
    entries
        .into_iter()
        .flatten()
        .filter_map(entry_from_json)
        .collect()
}

fn to_json(entries: &[Archived]) -> Map<String, Value> {
    let tabs: Vec<_> = entries
        .iter()
        .map(|tab| json!({ "url": tab.url, "title": tab.title, "archived_at": tab.archived_at }))
        .collect();
    let mut file = Map::new();
    file.insert("tabs".into(), Value::Array(tabs));
    file
}

/// `added` on top of `entries`, newest first. A URL is kept once, at its
/// latest, and past `KEPT` the oldest go.
fn merged(entries: Vec<Archived>, added: Vec<Archived>) -> Vec<Archived> {
    let mut seen = std::collections::HashSet::new();
    let mut merged: Vec<_> = added.into_iter().rev().chain(entries).collect();
    merged.retain(|tab| seen.insert(tab.url.clone()));
    merged.truncate(KEPT);
    merged
}

/// The tabs with every word of `query` in their title or address, newest
/// first.
fn matching(entries: &[Archived], query: &str, limit: usize) -> Vec<Archived> {
    let query = query.to_lowercase();
    let words: Vec<_> = query.split_whitespace().collect();
    if words.is_empty() {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|tab| {
            let (title, url) = (tab.title.to_lowercase(), tab.url.to_lowercase());
            words
                .iter()
                .all(|word| title.contains(word) || url.contains(word))
        })
        .take(limit)
        .cloned()
        .collect()
}

thread_local! {
    /// Searched on every keystroke, so it stays in memory once read.
    static ENTRIES: RefCell<Option<Vec<Archived>>> = const { RefCell::new(None) };
}

fn path() -> Option<PathBuf> {
    Some(crate::prefs::profile_dir()?.join("archive.json"))
}

fn with_entries<R>(f: impl FnOnce(&mut Vec<Archived>) -> R) -> R {
    ENTRIES.with(|entries| {
        let mut entries = entries.borrow_mut();
        f(entries.get_or_insert_with(|| {
            path().map_or_else(Vec::new, |path| {
                from_json(&crate::prefs::load_object(&path).into_map())
            })
        }))
    })
}

/// Puts tabs in the archive, as `(url, title)`.
pub fn add(tabs: Vec<(String, String)>, now: u64) {
    if tabs.is_empty() {
        return;
    }
    let added = tabs
        .into_iter()
        .map(|(url, title)| Archived {
            url,
            title,
            archived_at: now,
        })
        .collect();
    with_entries(|entries| {
        *entries = merged(std::mem::take(entries), added);
        if let Some(path) = path() {
            crate::prefs::save_object(&path, to_json(entries), "the archive");
        }
    });
}

/// What the command bar offers for `query`, newest first.
pub fn search(query: &str, limit: usize) -> Vec<Archived> {
    with_entries(|entries| matching(entries, query, limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(url: &str, title: &str, archived_at: u64) -> Archived {
        Archived {
            url: url.into(),
            title: title.into(),
            archived_at,
        }
    }

    #[test]
    fn the_archive_survives_the_round_trip() {
        let entries = vec![
            tab("https://a.test/", "A", 2),
            tab("https://b.test/", "", 1),
        ];
        assert_eq!(from_json(&to_json(&entries)), entries);
    }

    #[test]
    fn damaged_entries_are_left_out() {
        let file = json!({"tabs": [1, {"title": "no url"}, {"url": "https://ok.test/"}]});
        let read = from_json(file.as_object().unwrap());
        assert_eq!(read, [tab("https://ok.test/", "", 0)]);
        assert!(from_json(json!({"tabs": 3}).as_object().unwrap()).is_empty());
    }

    #[test]
    fn newly_archived_tabs_come_first() {
        let old = vec![tab("https://old.test/", "Old", 1)];
        let new = vec![
            tab("https://first.test/", "", 2),
            tab("https://second.test/", "", 2),
        ];
        let urls: Vec<_> = merged(old, new).into_iter().map(|tab| tab.url).collect();
        assert_eq!(
            urls,
            [
                "https://second.test/",
                "https://first.test/",
                "https://old.test/"
            ]
        );
    }

    #[test]
    fn a_tab_archived_again_is_kept_once_at_its_latest() {
        let old = vec![tab("https://a.test/", "Before", 1)];
        let new = vec![tab("https://a.test/", "After", 9)];
        assert_eq!(merged(old, new), [tab("https://a.test/", "After", 9)]);
    }

    #[test]
    fn the_oldest_go_when_the_archive_is_full() {
        let old = (0..KEPT)
            .map(|index| tab(&format!("https://{index}.test/"), "", 1))
            .collect();
        let merged = merged(old, vec![tab("https://new.test/", "", 2)]);
        assert_eq!(merged.len(), KEPT);
        assert_eq!(merged[0].url, "https://new.test/");
        assert_eq!(merged[KEPT - 1].url, format!("https://{}.test/", KEPT - 2));
    }

    #[test]
    fn search_looks_at_titles_and_addresses_whatever_the_case() {
        let entries = [
            tab("https://rust-lang.org/", "Learn", 2),
            tab("https://example.com/", "Rust news", 1),
            tab("https://example.com/other", "Other", 1),
        ];
        let found = matching(&entries, "RUST", 10);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].url, "https://rust-lang.org/");
    }

    #[test]
    fn every_word_of_a_search_has_to_match() {
        let entries = [
            tab("https://a.test/", "Rust news", 2),
            tab("https://b.test/", "Rust book", 1),
        ];
        assert_eq!(matching(&entries, "book rust", 10).len(), 1);
    }

    #[test]
    fn an_empty_search_finds_nothing() {
        let entries = [tab("https://a.test/", "A", 1)];
        assert!(matching(&entries, "  ", 10).is_empty());
    }

    #[test]
    fn search_stops_at_the_limit() {
        let entries = [
            tab("https://a.test/", "A", 2),
            tab("https://b.test/", "A", 1),
        ];
        assert_eq!(matching(&entries, "a", 1).len(), 1);
    }
}
