//! Firefox and the browsers built on it, such as Zen.
//!
//! Their user data folder lists its profiles in `profiles.ini`, each a folder
//! (usually under `Profiles/`) whose `places.sqlite` holds bookmarks and
//! history both: bookmarks in `moz_bookmarks`, history in `moz_places` and
//! `moz_historyvisits`, with times in microseconds since the Unix epoch.
//!
//! A running Firefox holds `places.sqlite` open with a write-ahead log, so it
//! is never read in place: the database and its log are copied, and the copy
//! read, as Chromium's `History` is. Nothing of the browser's is written.
//!
//! Bookmarks come over in the same shape as Chromium's: what is on the
//! toolbar at the top, then the menu, "Other bookmarks" and "Mobile
//! bookmarks" as folders of their own. Tags, separators, the browser's saved
//! searches (`place:` addresses) and old live bookmarks (feeds) stay behind.
//! Add-ons are not Chrome extensions, so none come.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Component, Path, PathBuf},
};

use rusqlite::Connection;

use super::{
    bookmarks::{self, Found, MAX_DEPTH},
    clean,
    history::DatabaseCopy,
    is_web_address,
    plan::{count_links, FolderItem, Item, Link},
    read_small,
};
use crate::url::display_host;

/// Where a profile keeps its bookmarks and history.
pub(super) const PLACES: &str = "places.sqlite";
/// The biggest `places.sqlite`, with its log, worth reading. Firefox keeps
/// its own well under this.
const MAX_PLACES: u64 = 1024 * 1024 * 1024;
/// The most bookmarks read from one profile.
const MAX_BOOKMARKS: usize = 100_000;

/// The roots of the bookmarks tree, by their fixed guids, and the folder each
/// becomes. The toolbar has none: its bookmarks go at the top.
const TOOLBAR: &str = "toolbar_____";
const FOLDERS: [(&str, &str); 3] = [
    ("menu________", "Bookmarks menu"),
    ("unfiled_____", "Other bookmarks"),
    ("mobile______", "Mobile bookmarks"),
];

/// A profile listed in `profiles.ini`.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    /// Its folder as the ini has it, `Profiles/abcd1234.default-release`,
    /// which goes in the source's id.
    pub id: String,
    pub name: String,
    pub dir: PathBuf,
}

/// The sections of an ini file, each with its keys, in the file's order.
fn parse_ini(text: &str) -> Vec<(String, HashMap<String, String>)> {
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            sections.push((name.to_string(), HashMap::new()));
        } else if let (Some((key, value)), Some((_, keys))) =
            (line.split_once('='), sections.last_mut())
        {
            keys.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    sections
}

/// The profiles in a user data folder, the one marked default first and the
/// rest in the order the browser numbered them. Without a `profiles.ini`,
/// every folder under `Profiles/` is one, by its folder name.
pub fn profiles(user_data: &Path) -> Vec<Profile> {
    let Some(ini) = read_small(&user_data.join("profiles.ini")) else {
        let mut found: Vec<Profile> = fs::read_dir(user_data.join("Profiles"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .map(|entry| {
                let folder = entry.file_name().to_string_lossy().into_owned();
                Profile {
                    id: format!("Profiles/{folder}"),
                    name: clean(&folder),
                    dir: entry.path(),
                }
            })
            .collect();
        found.sort_by(|a, b| a.id.cmp(&b.id));
        return found;
    };
    let mut found = Vec::new();
    for (section, keys) in parse_ini(&ini) {
        let Some(number) = section
            .strip_prefix("Profile")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(path) = keys.get("Path").filter(|path| !path.is_empty()) else {
            continue;
        };
        let relative = keys.get("IsRelative").is_none_or(|value| value != "0");
        let dir = if relative {
            // Someone else's file: a relative folder stays inside this one.
            let inside = Path::new(path)
                .components()
                .all(|part| matches!(part, Component::Normal(_)));
            if !inside {
                continue;
            }
            user_data.join(path)
        } else {
            PathBuf::from(path)
        };
        if !dir.is_absolute() || !dir.is_dir() {
            continue;
        }
        let folder = dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = keys
            .get("Name")
            .map(|name| clean(name))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| clean(&folder));
        let default = keys.get("Default").is_some_and(|value| value == "1");
        found.push((
            !default,
            number,
            Profile {
                id: path.clone(),
                name,
                dir,
            },
        ));
    }
    found.sort_by_key(|(not_default, number, _)| (*not_default, *number));
    let mut seen = HashSet::new();
    found
        .into_iter()
        .map(|(_, _, profile)| profile)
        .filter(|profile| seen.insert(profile.id.clone()))
        .collect()
}

/// A profile's `places.sqlite`, if it has one that is not far too big.
pub(super) fn places(dir: &Path) -> Result<PathBuf, String> {
    let path = dir.join(PLACES);
    let size = fs::metadata(&path)
        .map_err(|_| "there is no places.sqlite".to_string())?
        .len();
    let log = fs::metadata(dir.join(format!("{PLACES}-wal"))).map_or(0, |meta| meta.len());
    if size.saturating_add(log) > MAX_PLACES {
        log::warn!("{} is too big to import", path.display());
        return Err("its bookmarks and history are too big to import".into());
    }
    Ok(path)
}

/// A copy of a profile's `places.sqlite`, open. The connection closes before
/// the copy goes.
struct Places {
    connection: Connection,
    _copy: DatabaseCopy,
}

fn open(database: &Path) -> Result<Places, String> {
    let copy = DatabaseCopy::of(database, &std::env::temp_dir())
        .map_err(|_| "its bookmarks and history couldn't be copied".to_string())?;
    // Opened to be written so SQLite can fold the copied log in. Only the
    // copy is, and nothing is written to it otherwise.
    let connection = Connection::open(copy.path())
        .map_err(|_| "its bookmarks and history couldn't be opened".to_string())?;
    Ok(Places {
        connection,
        _copy: copy,
    })
}

/// One row of `moz_bookmarks`, with its address if it is a bookmark.
struct Row {
    id: i64,
    kind: i64,
    title: String,
    url: Option<String>,
}

/// `moz_bookmarks.type`.
const BOOKMARK: i64 = 1;
const FOLDER: i64 = 2;

struct Reader<'a> {
    rows: &'a [Row],
    /// Rows by their parent's id, in the order the browser shows them.
    children: &'a HashMap<i64, Vec<usize>>,
    /// Old live bookmark folders, whose contents were a feed's.
    feeds: &'a HashSet<i64>,
    /// A broken file could make a folder its own ancestor.
    seen: HashSet<i64>,
    left_out: usize,
    too_deep: bool,
}

impl Reader<'_> {
    fn read(&mut self, parent: i64, depth: usize, out: &mut Vec<Item>) {
        let children = self.children;
        let rows = self.rows;
        for &index in children.get(&parent).into_iter().flatten() {
            let row = &rows[index];
            if !self.seen.insert(row.id) {
                continue;
            }
            match row.kind {
                BOOKMARK => {
                    let Some(url) = row.url.as_deref() else {
                        continue;
                    };
                    // The browser's own saved searches, such as "Most visited".
                    if url.trim().to_ascii_lowercase().starts_with("place:") {
                        continue;
                    }
                    if !is_web_address(url) {
                        self.left_out += 1;
                        continue;
                    }
                    let url = url.trim().to_string();
                    out.push(Item::Link(Link {
                        title: if row.title.is_empty() {
                            display_host(&url)
                        } else {
                            row.title.clone()
                        },
                        url,
                    }));
                }
                FOLDER if self.feeds.contains(&row.id) => {}
                FOLDER if depth >= MAX_DEPTH => {
                    self.too_deep = true;
                    self.read(row.id, depth + 1, out);
                }
                FOLDER => {
                    let mut items = Vec::new();
                    self.read(row.id, depth + 1, &mut items);
                    out.push(Item::Folder(FolderItem {
                        title: if row.title.is_empty() {
                            "Folder".into()
                        } else {
                            row.title.clone()
                        },
                        collapsed: true,
                        items,
                    }));
                }
                // Separators, and whatever newer versions add.
                _ => {}
            }
        }
    }
}

/// The bookmarks in an open `places.sqlite`.
fn read_bookmarks(places: &Connection) -> rusqlite::Result<Found> {
    let mut statement = places.prepare(
        "SELECT b.id, b.type, b.parent, b.title, p.url, b.guid
         FROM moz_bookmarks b LEFT JOIN moz_places p ON p.id = b.fk
         ORDER BY b.parent, b.position, b.id
         LIMIT ?1",
    )?;
    let mut rows = Vec::new();
    let mut children: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut roots: HashMap<String, i64> = HashMap::new();
    // A column of an unexpected type reads as nothing rather than failing
    // the lot.
    let text = |row: &rusqlite::Row, at: usize| row.get::<_, Option<String>>(at).ok().flatten();
    let mut query = statement.query([MAX_BOOKMARKS as i64 + 1])?;
    while let Some(row) = query.next()? {
        let id: i64 = row.get(0)?;
        let parent: i64 = row.get::<_, Option<i64>>(2)?.unwrap_or(0);
        if let Some(guid) = text(row, 5) {
            roots.entry(guid).or_insert(id);
        }
        children.entry(parent).or_default().push(rows.len());
        rows.push(Row {
            id,
            kind: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
            title: text(row, 3).map(|title| clean(&title)).unwrap_or_default(),
            url: text(row, 4),
        });
    }
    let cut_short = rows.len() > MAX_BOOKMARKS;
    // Live bookmarks went in Firefox 64, but older profiles can still have them.
    let feeds: HashSet<i64> = places
        .prepare(
            "SELECT a.item_id FROM moz_items_annos a
             JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id
             WHERE n.name = 'livemark/feedURI'",
        )
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        })
        .unwrap_or_default();
    let mut reader = Reader {
        rows: &rows,
        children: &children,
        feeds: &feeds,
        seen: HashSet::new(),
        left_out: 0,
        too_deep: false,
    };
    let mut items = Vec::new();
    if let Some(&toolbar) = roots.get(TOOLBAR) {
        reader.read(toolbar, 1, &mut items);
    }
    for (guid, title) in FOLDERS {
        let Some(&root) = roots.get(guid) else {
            continue;
        };
        let mut inside = Vec::new();
        reader.read(root, 1, &mut inside);
        if !inside.is_empty() {
            items.push(Item::Folder(FolderItem {
                title: title.into(),
                collapsed: true,
                items: inside,
            }));
        }
    }
    let mut warnings = bookmarks::warnings(reader.left_out, reader.too_deep);
    if cut_short {
        warnings.push(format!(
            "Only the first {MAX_BOOKMARKS} bookmarks were looked at, so some stay behind."
        ));
    }
    Ok(Found {
        count: count_links(&items),
        items,
        warnings,
    })
}

/// A profile's bookmarks, and whether it has any history. `None` if it has no
/// `places.sqlite`; an error if it has one that cannot be read.
pub fn read_profile(dir: &Path) -> Option<Result<(Found, bool), String>> {
    let database = match places(dir) {
        Ok(database) => database,
        Err(_) if !dir.join(PLACES).is_file() => return None,
        Err(error) => return Some(Err(error)),
    };
    let read = || -> Result<(Found, bool), String> {
        let places = open(&database)?;
        let found = read_bookmarks(&places.connection).map_err(|error| {
            log::warn!("could not read {}: {error}", database.display());
            "its bookmarks couldn't be read".to_string()
        })?;
        let history = places
            .connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM moz_historyvisits)",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(false);
        Ok((found, history))
    };
    Some(read())
}

/// Copies the pages and visits of a `places.sqlite` attached as `other` into
/// Orbit's history, and says how many visits were new. Pages the browser
/// hid (redirects, frames), pages never visited (only bookmarked) and
/// anything that is not the web stay out. Firefox counts microseconds since
/// the Unix epoch, Orbit milliseconds.
pub(super) fn copy_history(transaction: &Connection, profile: &str) -> rusqlite::Result<usize> {
    // Visit type 2 is typed into the address bar.
    transaction.execute(
        "INSERT INTO pages (profile, url, title, visit_count, typed_count, last_visit)
         SELECT ?1, url, coalesce(title, ''), visit_count,
            (SELECT count(*) FROM other.moz_historyvisits v
             WHERE v.place_id = p.id AND v.visit_type = 2),
            last_visit_date / 1000
         FROM other.moz_places p
         WHERE hidden = 0 AND last_visit_date IS NOT NULL
            AND (url LIKE 'https://%' OR url LIKE 'http://%')
         ON CONFLICT (profile, url) DO UPDATE SET
            title = excluded.title,
            visit_count = max(visit_count, excluded.visit_count),
            typed_count = max(typed_count, excluded.typed_count),
            last_visit = max(last_visit, excluded.last_visit)",
        [profile],
    )?;
    // Visits are kept with the Chromium transition nearest their type: typed
    // (1), bookmark (2) and reload (8); links and redirects are links (0).
    // Embeds (4), downloads (7) and links in frames (8) are not pages anyone
    // chose to visit.
    transaction.execute(
        "INSERT OR IGNORE INTO visits (page, visited_at, transition)
         SELECT pages.id, v.visit_date / 1000,
            CASE v.visit_type WHEN 2 THEN 1 WHEN 3 THEN 2 WHEN 9 THEN 8 ELSE 0 END
         FROM other.moz_historyvisits v
         JOIN other.moz_places p ON p.id = v.place_id
         JOIN pages ON pages.profile = ?1 AND pages.url = p.url
         WHERE v.visit_type NOT IN (4, 7, 8)",
        [profile],
    )
}
