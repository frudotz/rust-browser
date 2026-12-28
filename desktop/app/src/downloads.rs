//! Downloads, for the whole browser: they outlive the tab that started them.
//!
//! The list here is what the sidebar and `orbit://downloads` show. What is
//! finished is kept between launches. File names and addresses come from
//! websites, so they are only ever shown, and what the pages ask for is looked
//! up here by our own key: no page ever names a path.

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use gpui::{App, AppContext as _, Context, Entity, EventEmitter, Global, Task};
use gpui_cef::{DownloadAction, DownloadState, DownloadUpdate};
use serde_json::{json, Value};

/// How many finished downloads are remembered.
const MAX_KEPT: usize = 200;
const MAX_URL: usize = 2048;
/// How long a finished download stays in the sidebar.
const NOTICE_TIME: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// Ours, stable while Orbit runs. The engine's id only lasts one run.
    pub key: u64,
    /// `None` once it came from an earlier run.
    engine_id: Option<u32>,
    pub url: String,
    pub path: PathBuf,
    pub received: u64,
    /// Zero when the server did not say.
    pub total: u64,
    pub speed: u64,
    pub state: DownloadState,
    /// When it finished, if that was during this run.
    finished: Option<Instant>,
    /// From a private window: never saved, and only private windows show it.
    pub private: bool,
}

impl Item {
    /// The file's name. Before the browser has picked a path, the address's.
    /// Never with characters that turn its text around: a file saved before
    /// they were taken out of names could still have them.
    pub fn name(&self) -> String {
        let from_path = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        let name = from_path.unwrap_or_else(|| crate::url::display_host(&self.url));
        gpui_cef::without_bidi_controls(&name)
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            DownloadState::InProgress | DownloadState::Paused
        )
    }

    /// How far along it is, from 0 to 1, if the size is known.
    pub fn progress(&self) -> Option<f32> {
        (self.total > 0).then(|| (self.received as f32 / self.total as f32).clamp(0., 1.))
    }

    /// The line under the name.
    pub fn status(&self) -> String {
        match self.state {
            DownloadState::InProgress if self.total > 0 => format!(
                "{} of {}",
                format_bytes(self.received),
                format_bytes(self.total)
            ),
            DownloadState::InProgress => format_bytes(self.received),
            DownloadState::Paused => "Paused".into(),
            DownloadState::Complete => format_bytes(self.received),
            DownloadState::Cancelled => "Cancelled".into(),
            DownloadState::Failed => "Failed".into(),
        }
    }

    fn to_page(&self) -> Value {
        json!({
            "key": self.key,
            "name": self.name(),
            "url": self.url,
            "received": self.received,
            "total": self.total,
            "speed": self.speed,
            "state": state_name(self.state),
            "status": self.status(),
        })
    }

    fn to_saved(&self) -> Value {
        json!({
            "url": self.url,
            "path": self.path.to_string_lossy(),
            "received": self.received,
            "total": self.total,
            "state": state_name(self.state),
        })
    }
}

fn state_name(state: DownloadState) -> &'static str {
    match state {
        DownloadState::InProgress => "active",
        DownloadState::Paused => "paused",
        DownloadState::Complete => "complete",
        DownloadState::Cancelled => "cancelled",
        DownloadState::Failed => "failed",
    }
}

/// What the prompt on quitting says about the downloads it would stop.
pub fn quit_warning(running: usize) -> String {
    match running {
        1 => "1 download is still in progress. Quitting stops it.".to_string(),
        count => format!("{count} downloads are still in progress. Quitting stops them."),
    }
}

/// Sizes the way the Finder writes them.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} bytes");
    }
    let mut size = bytes as f64;
    let mut unit = 0;
    size /= 1000.;
    while size >= 1000. && unit + 1 < UNITS.len() {
        size /= 1000.;
        unit += 1;
    }
    if size < 10. {
        format!("{size:.1} {}", UNITS[unit])
    } else {
        format!("{size:.0} {}", UNITS[unit])
    }
}

/// A download finished, one way or the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    Finished(String),
    Failed(String),
}

/// The list itself, with no gpui in it.
#[derive(Default)]
pub struct List {
    /// Newest first.
    items: Vec<Item>,
    next_key: u64,
}

impl List {
    fn add(&mut self, mut item: Item) {
        item.key = self.next_key;
        self.next_key += 1;
        self.items.insert(0, item);
    }

    /// Brings the list up to date, and says if that finished a download.
    pub fn apply(&mut self, update: DownloadUpdate, now: Instant) -> Option<Notice> {
        let url = if update.url.len() > MAX_URL {
            String::new()
        } else {
            update.url
        };
        let existing = self
            .items
            .iter_mut()
            .find(|item| item.engine_id == Some(update.id));
        let (was_active, item) = match existing {
            Some(item) => {
                let was_active = item.is_active();
                item.received = update.received_bytes;
                item.total = update.total_bytes;
                item.speed = update.bytes_per_second;
                item.state = update.state;
                if !update.path.as_os_str().is_empty() {
                    item.path = update.path;
                }
                (was_active, item)
            }
            None => {
                self.add(Item {
                    key: 0,
                    engine_id: Some(update.id),
                    url,
                    path: update.path,
                    received: update.received_bytes,
                    total: update.total_bytes,
                    speed: update.bytes_per_second,
                    state: update.state,
                    finished: None,
                    private: update.private,
                });
                (true, &mut self.items[0])
            }
        };
        if !was_active || item.is_active() {
            return None;
        }
        item.finished = Some(now);
        item.speed = 0;
        match item.state {
            DownloadState::Complete => Some(Notice::Finished(item.name())),
            DownloadState::Failed => Some(Notice::Failed(item.name())),
            _ => None,
        }
    }

    /// How many downloads are still going, paused ones included.
    pub fn running(&self) -> usize {
        self.items.iter().filter(|item| item.is_active()).count()
    }

    /// The addresses of downloads still going, paused ones included.
    pub fn active_urls(&self) -> impl Iterator<Item = &str> {
        self.items
            .iter()
            .filter(|item| item.is_active())
            .map(|item| item.url.as_str())
    }

    pub fn item(&self, key: u64) -> Option<&Item> {
        self.items.iter().find(|item| item.key == key)
    }

    /// What the sidebar shows: what is running, and what just finished.
    /// A private window sees only private downloads, and the others the rest.
    pub fn in_sidebar(&self, now: Instant, private: bool) -> impl Iterator<Item = &Item> {
        self.items.iter().filter(move |item| {
            item.private == private
                && (item.is_active()
                    || item
                        .finished
                        .is_some_and(|finished| now.duration_since(finished) < NOTICE_TIME))
        })
    }

    /// The most recent downloads, for the top bar's popover: what is running
    /// first, then the rest, newest first. Private windows see only private
    /// ones, and the others the rest.
    pub fn recent(&self, private: bool, limit: usize) -> Vec<&Item> {
        let own = || {
            self.items
                .iter()
                .filter(move |item| item.private == private)
        };
        own()
            .filter(|item| item.is_active())
            .chain(own().filter(|item| !item.is_active()))
            .take(limit)
            .collect()
    }

    /// Private downloads are gone once their sidebar row is.
    fn drop_private(&mut self, now: Instant) {
        self.items.retain(|item| {
            !item.private
                || item
                    .finished
                    .is_none_or(|finished| now.duration_since(finished) < NOTICE_TIME)
        });
    }

    /// Takes a finished download off the list. The file stays where it is.
    pub fn forget(&mut self, key: u64) {
        self.items
            .retain(|item| item.key != key || item.is_active());
    }

    /// Takes everything finished off the list.
    pub fn forget_finished(&mut self) {
        self.items.retain(Item::is_active);
    }

    /// Takes off what finished within `span`, or everything finished without
    /// one. Those from an earlier run have no time, so only the latter gets them.
    fn forget_finished_within(&mut self, span: Option<Duration>, now: Instant) {
        self.items.retain(|item| {
            let recent = match (span, item.finished) {
                (None, _) => true,
                (Some(span), Some(at)) => now.duration_since(at) <= span,
                (Some(_), None) => false,
            };
            item.is_active() || !recent
        });
    }

    /// What goes in the file: everything over, newest first.
    fn to_saved(&self) -> Value {
        let items: Vec<_> = self
            .items
            .iter()
            .filter(|item| !item.is_active() && !item.private)
            .take(MAX_KEPT)
            .map(Item::to_saved)
            .collect();
        Value::Array(items)
    }

    /// The list a file holds. Whatever was running when Orbit stopped was
    /// never saved, so this is all history.
    fn from_saved(value: &Value) -> Self {
        let mut list = Self::default();
        let saved = value.as_array().map(Vec::as_slice).unwrap_or_default();
        for saved in saved.iter().take(MAX_KEPT).rev() {
            let state = match saved["state"].as_str() {
                Some("complete") => DownloadState::Complete,
                Some("cancelled") => DownloadState::Cancelled,
                Some("failed") => DownloadState::Failed,
                _ => continue,
            };
            let Some(path) = saved["path"].as_str().map(PathBuf::from) else {
                continue;
            };
            list.add(Item {
                key: 0,
                engine_id: None,
                url: saved["url"].as_str().unwrap_or_default().to_string(),
                path,
                received: saved["received"].as_u64().unwrap_or(0),
                total: saved["total"].as_u64().unwrap_or(0),
                speed: 0,
                state,
                finished: None,
                private: false,
            });
        }
        list
    }

    pub fn to_page(&self) -> Value {
        let items: Vec<_> = self
            .items
            .iter()
            .filter(|item| !item.private)
            .map(Item::to_page)
            .collect();
        Value::Array(items)
    }
}

fn file() -> Option<PathBuf> {
    Some(crate::prefs::profile_dir()?.join("downloads.json"))
}

fn save(json: String) {
    let Some(path) = file() else { return };
    if let Err(error) = crate::prefs::write_atomic(&path, json.as_bytes()) {
        log::warn!("could not save the downloads list: {error}");
    }
}

fn load() -> List {
    file()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .map_or_else(List::default, |value| List::from_saved(&value))
}

/// The app's list. Windows watch it for their sidebars.
pub struct Downloads {
    list: List,
    /// The last save. Each waits for the one before, so an older list can
    /// never land on top of a newer one.
    saving: Task<()>,
}

/// A notice, and whether it is for private windows.
impl EventEmitter<(Notice, bool)> for Downloads {}

struct DownloadsHandle(Entity<Downloads>);
impl Global for DownloadsHandle {}

impl Downloads {
    pub fn init(cx: &mut App) {
        let downloads = cx.new(|_| Self {
            list: load(),
            saving: Task::ready(()),
        });
        cx.set_global(DownloadsHandle(downloads));
    }

    pub fn global(cx: &App) -> Entity<Self> {
        cx.global::<DownloadsHandle>().0.clone()
    }

    pub fn list(&self) -> &List {
        &self.list
    }

    fn changed(&mut self, finished: bool, cx: &mut Context<Self>) {
        cx.notify();
        crate::browser::send_downloads_to_page(self.list.to_page(), cx);
        if finished {
            let json = self.list.to_saved().to_string();
            let before = std::mem::replace(&mut self.saving, Task::ready(()));
            self.saving = cx.background_spawn(async move {
                before.await;
                save(json);
            });
        }
    }

    fn apply(&mut self, update: DownloadUpdate, cx: &mut Context<Self>) {
        let private = update.private;
        let running = self.list.running();
        let notice = self.list.apply(update, Instant::now());
        let finished = self.list.running() < running;
        self.changed(finished, cx);
        if finished {
            // Takes the finished row back out of the sidebar.
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(NOTICE_TIME).await;
                this.update(cx, |this, cx| {
                    this.list.drop_private(Instant::now());
                    cx.notify();
                })
                .ok();
            })
            .detach();
        }
        if let Some(notice) = notice {
            cx.emit((notice, private));
        }
    }

    /// Does something to a download, for a button or a page.
    pub fn control(&mut self, key: u64, action: DownloadAction, cx: &mut Context<Self>) {
        let Some(id) = self.list.item(key).and_then(|item| item.engine_id) else {
            return;
        };
        cx.global::<crate::Engine>().0.control_download(id, action);
    }

    pub fn reveal(&self, key: u64, cx: &App) {
        if let Some(path) = self.list.item(key).map(|item| item.path.as_path()) {
            if path.exists() {
                cx.reveal_path(path);
            }
        }
    }

    /// Opens a file that finished downloading.
    pub fn open(&self, key: u64, cx: &App) {
        let Some(item) = self.list.item(key) else {
            return;
        };
        let path: &Path = &item.path;
        if item.state == DownloadState::Complete && path.exists() {
            cx.open_with_system(path);
        }
    }

    pub fn forget(&mut self, key: u64, cx: &mut Context<Self>) {
        self.list.forget(key);
        self.changed(true, cx);
    }

    pub fn forget_finished_within(&mut self, span: Option<Duration>, cx: &mut Context<Self>) {
        self.list.forget_finished_within(span, Instant::now());
        self.changed(true, cx);
    }

    pub fn forget_finished(&mut self, cx: &mut Context<Self>) {
        self.list.forget_finished();
        self.changed(true, cx);
    }
}

/// A download started, moved on or finished.
pub fn update(update: DownloadUpdate, cx: &mut App) {
    Downloads::global(cx).update(cx, |downloads, cx| downloads.apply(update, cx));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(id: u32, received: u64, state: DownloadState) -> DownloadUpdate {
        DownloadUpdate {
            id,
            url: "https://example.com/a.zip".into(),
            path: "/Users/me/Downloads/a.zip".into(),
            received_bytes: received,
            total_bytes: 200,
            bytes_per_second: 10,
            state,
            private: false,
        }
    }

    #[test]
    fn updates_to_a_download_change_one_row() {
        let mut list = List::default();
        let now = Instant::now();
        assert_eq!(
            list.apply(update(1, 50, DownloadState::InProgress), now),
            None
        );
        assert_eq!(
            list.apply(update(1, 100, DownloadState::InProgress), now),
            None
        );
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].progress(), Some(0.5));
    }

    #[test]
    fn the_newest_download_comes_first() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 0, DownloadState::InProgress), now);
        list.apply(update(2, 0, DownloadState::InProgress), now);
        assert_eq!(list.items[0].engine_id, Some(2));
    }

    #[test]
    fn finishing_gives_one_notice() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 50, DownloadState::InProgress), now);
        assert_eq!(
            list.apply(update(1, 200, DownloadState::Complete), now),
            Some(Notice::Finished("a.zip".into()))
        );
        // CEF repeats the last state.
        assert_eq!(
            list.apply(update(1, 200, DownloadState::Complete), now),
            None
        );
        list.apply(update(2, 1, DownloadState::InProgress), now);
        assert_eq!(
            list.apply(update(2, 1, DownloadState::Failed), now),
            Some(Notice::Failed("a.zip".into()))
        );
    }

    #[test]
    fn cancelling_is_not_something_to_announce() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 50, DownloadState::InProgress), now);
        assert_eq!(
            list.apply(update(1, 50, DownloadState::Cancelled), now),
            None
        );
    }

    #[test]
    fn a_finished_download_leaves_the_sidebar_after_a_while() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 50, DownloadState::InProgress), now);
        assert_eq!(list.in_sidebar(now, false).count(), 1);
        list.apply(update(1, 200, DownloadState::Complete), now);
        assert_eq!(list.in_sidebar(now, false).count(), 1);
        assert_eq!(list.in_sidebar(now + NOTICE_TIME, false).count(), 0);
        assert_eq!(list.items.len(), 1);
    }

    #[test]
    fn a_private_download_stays_in_private_windows_and_leaves_no_trace() {
        let mut list = List::default();
        let now = Instant::now();
        let private = |state| DownloadUpdate {
            private: true,
            ..update(1, 200, state)
        };
        list.apply(private(DownloadState::InProgress), now);
        assert_eq!(list.in_sidebar(now, false).count(), 0);
        assert_eq!(list.in_sidebar(now, true).count(), 1);
        list.apply(private(DownloadState::Complete), now);
        assert_eq!(list.to_saved(), json!([]));
        assert_eq!(list.to_page(), json!([]));
        list.drop_private(now);
        assert_eq!(list.items.len(), 1);
        list.drop_private(now + NOTICE_TIME);
        assert!(list.items.is_empty());
    }

    #[test]
    fn an_empty_path_does_not_replace_a_known_one() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 0, DownloadState::InProgress), now);
        let mut later = update(1, 1, DownloadState::InProgress);
        later.path = PathBuf::new();
        list.apply(later, now);
        assert_eq!(list.items[0].name(), "a.zip");
    }

    #[test]
    fn a_download_without_a_path_goes_by_its_site() {
        let mut list = List::default();
        let mut first = update(1, 0, DownloadState::InProgress);
        first.path = PathBuf::new();
        list.apply(first, Instant::now());
        assert_eq!(list.items[0].name(), "example.com");
    }

    #[test]
    fn a_name_shows_in_the_order_it_is_written() {
        let mut list = List::default();
        list.apply(update(1, 0, DownloadState::InProgress), Instant::now());
        let mut item = list.items[0].clone();
        item.path = "/Users/me/Downloads/invoice\u{202e}fdp.exe".into();
        assert_eq!(item.name(), "invoicefdp.exe");
    }

    #[test]
    fn a_huge_address_is_not_kept() {
        let mut list = List::default();
        let mut first = update(1, 0, DownloadState::InProgress);
        first.url = format!("data:text/plain,{}", "x".repeat(MAX_URL));
        list.apply(first, Instant::now());
        assert_eq!(list.items[0].url, "");
    }

    #[test]
    fn what_is_running_cannot_be_forgotten() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 0, DownloadState::InProgress), now);
        list.apply(update(2, 200, DownloadState::Complete), now);
        let running = list.items[1].key;
        let done = list.items[0].key;
        list.forget(running);
        list.forget(done);
        assert_eq!(list.items.len(), 1);
        list.apply(update(1, 200, DownloadState::Complete), now);
        list.forget_finished();
        assert!(list.items.is_empty());
    }

    #[test]
    fn what_finished_comes_back_in_order_and_cannot_be_controlled() {
        let mut list = List::default();
        let now = Instant::now();
        list.apply(update(1, 200, DownloadState::Complete), now);
        let mut second = update(2, 200, DownloadState::Complete);
        second.path = "/Users/me/Downloads/b.zip".into();
        list.apply(second, now);
        list.apply(update(3, 10, DownloadState::InProgress), now);
        let restored = List::from_saved(&list.to_saved());
        let names: Vec<_> = restored.items.iter().map(Item::name).collect();
        assert_eq!(names, ["b.zip", "a.zip"]);
        assert!(restored.items.iter().all(|item| item.engine_id.is_none()));
    }

    #[test]
    fn a_broken_saved_list_gives_what_can_be_read() {
        let list = List::from_saved(&json!([
            { "state": "complete", "path": "/a" },
            { "state": "active", "path": "/b" },
            { "state": "complete" },
            7,
        ]));
        assert_eq!(list.items.len(), 1);
        assert!(List::from_saved(&json!({})).items.is_empty());
    }

    #[test]
    fn sizes_read_the_way_the_finder_writes_them() {
        assert_eq!(format_bytes(0), "0 bytes");
        assert_eq!(format_bytes(999), "999 bytes");
        assert_eq!(format_bytes(1_500), "1.5 KB");
        assert_eq!(format_bytes(12_000_000), "12 MB");
        assert_eq!(format_bytes(3_400_000_000), "3.4 GB");
    }

    #[test]
    fn the_quit_warning_counts_the_downloads() {
        assert_eq!(
            quit_warning(1),
            "1 download is still in progress. Quitting stops it."
        );
        assert!(quit_warning(3).starts_with("3 downloads are"));
    }
}
