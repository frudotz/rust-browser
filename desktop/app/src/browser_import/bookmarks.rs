//! A Chromium profile's bookmarks, as pinned tabs in folders.
//!
//! Chromium keeps them in `Bookmarks`, a JSON tree with three roots: the
//! bookmarks bar, "Other bookmarks" and "Mobile bookmarks". Newer versions
//! keep bookmarks saved to the Google account apart, in `AccountBookmarks`,
//! laid out the same; both are read. The bar's contents come first, at the
//! top of the profile's folder, and the other two roots follow as folders of
//! their own if they have anything in them.

use std::path::Path;

use serde_json::Value;

use super::{
    clean, is_web_address,
    plan::{count_links, FolderItem, Item, Link},
    read_small,
};
use crate::url::display_host;

/// How deep folders nest. Deeper than this, a folder's bookmarks sit in the
/// folder above, so a file that nests endlessly cannot run the stack out.
pub(super) const MAX_DEPTH: usize = 16;

/// What a bookmarks file has that can come over.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    pub items: Vec<Item>,
    /// How many bookmarks there are in `items`.
    pub count: usize,
    pub warnings: Vec<String>,
}

/// The folder a profile's bookmarks go in: "Google Chrome bookmarks".
pub fn folder_name(label: &str) -> String {
    format!("{label} bookmarks")
}

struct Reader {
    /// Bookmarks that are not web pages: bookmarklets, the browser's own
    /// pages, files.
    left_out: usize,
    too_deep: bool,
}

impl Reader {
    fn read(&mut self, children: Option<&Value>, depth: usize, out: &mut Vec<Item>) {
        for node in children.and_then(Value::as_array).into_iter().flatten() {
            let title = node
                .get("name")
                .and_then(Value::as_str)
                .map(clean)
                .unwrap_or_default();
            match node.get("type").and_then(Value::as_str) {
                Some("url") => {
                    let url = node.get("url").and_then(Value::as_str).unwrap_or_default();
                    if !is_web_address(url) {
                        self.left_out += 1;
                        continue;
                    }
                    let url = url.trim().to_string();
                    out.push(Item::Link(Link {
                        title: if title.is_empty() {
                            display_host(&url)
                        } else {
                            title
                        },
                        url,
                    }));
                }
                Some("folder") if depth >= MAX_DEPTH => {
                    self.too_deep = true;
                    self.read(node.get("children"), depth + 1, out);
                }
                Some("folder") => {
                    let mut items = Vec::new();
                    self.read(node.get("children"), depth + 1, &mut items);
                    out.push(Item::Folder(FolderItem {
                        title: if title.is_empty() {
                            "Folder".into()
                        } else {
                            title
                        },
                        collapsed: true,
                        items,
                    }));
                }
                _ => {}
            }
        }
    }
}

/// Reads the text of a `Bookmarks` file. Only a file that is not one at all is
/// an error: anything in it that cannot come is counted in a warning.
#[cfg(test)]
pub fn parse(json: &str) -> Result<Found, String> {
    parse_all(&[json])
}

/// Reads several bookmarks files of one profile as one tree.
fn parse_all(files: &[&str]) -> Result<Found, String> {
    let mut reader = Reader {
        left_out: 0,
        too_deep: false,
    };
    let (mut bar, mut other, mut mobile) = (Vec::new(), Vec::new(), Vec::new());
    let mut any = false;
    for json in files {
        let Ok(root) = serde_json::from_str::<Value>(json) else {
            continue;
        };
        let Some(roots) = root.get("roots") else {
            continue;
        };
        any = true;
        let children = |name: &str| roots.get(name).and_then(|root| root.get("children"));
        reader.read(children("bookmark_bar"), 1, &mut bar);
        reader.read(children("other"), 1, &mut other);
        reader.read(children("synced"), 1, &mut mobile);
    }
    if !any {
        return Err("the bookmarks could not be read".into());
    }
    let mut items = bar;
    for (title, inside) in [("Other bookmarks", other), ("Mobile bookmarks", mobile)] {
        if !inside.is_empty() {
            items.push(Item::Folder(FolderItem {
                title: title.into(),
                collapsed: true,
                items: inside,
            }));
        }
    }
    Ok(Found {
        count: count_links(&items),
        warnings: warnings(reader.left_out, reader.too_deep),
        items,
    })
}

/// What is said about bookmarks that stay behind, and folders too deep.
pub(super) fn warnings(left_out: usize, too_deep: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    match left_out {
        0 => {}
        1 => warnings.push(
            "1 bookmark isn't a web page (a bookmarklet or a browser page), so it stays behind."
                .into(),
        ),
        n => warnings.push(format!(
            "{n} bookmarks aren't web pages (bookmarklets or browser pages), so they stay behind."
        )),
    }
    if too_deep {
        warnings
            .push("Some folders are nested too deep, so their bookmarks sit one level up.".into());
    }
    warnings
}

/// A profile's bookmarks, from `Bookmarks` and `AccountBookmarks` both. `None`
/// if it has neither file.
pub fn read_profile(dir: &Path) -> Option<Result<Found, String>> {
    let files: Vec<String> = ["Bookmarks", "AccountBookmarks"]
        .iter()
        .filter_map(|name| read_small(&dir.join(name)))
        .collect();
    if files.is_empty() {
        return None;
    }
    let texts: Vec<&str> = files.iter().map(String::as_str).collect();
    Some(parse_all(&texts))
}
