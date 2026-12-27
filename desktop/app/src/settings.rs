//! The settings someone chooses on `orbit://settings`, kept as JSON next to the
//! browser profile.
//!
//! Reading never fails: anything missing or unusable in the file becomes its
//! default, one setting at a time. Changes come from a page, so
//! [`Settings::with_change`] checks each one as if it were hostile, whoever
//! sent it.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use serde_json::{json, Value};

use crate::{
    routes::{routes_from, routes_json, LinkRoute},
    url::{is_search_template, Keyword, SearchEngine},
};

/// How long a Today tab may wait to be archived, in hours.
const TODAY_ARCHIVE_CHOICES: &[u64] = &[12, 24, 24 * 7, 24 * 30];
const DEFAULT_TODAY_ARCHIVE: u64 = 12;
/// How long a tab may sit idle before it sleeps, in minutes.
const TAB_SLEEP_CHOICES: &[u64] = &[15, 30, 60, 120, 360];
const DEFAULT_TAB_SLEEP: u64 = 60;
const MAX_KEYWORDS: usize = 64;
const MAX_LANGUAGES: usize = 8;
const MAX_NAME: usize = 64;
const MAX_TEMPLATE: usize = 2048;
/// The engine id that means the user's own.
const CUSTOM_ENGINE: &str = "custom";
/// The settings that switch on an experimental feature, as Settings ›
/// Experimental lists them. Each is off by default, and each is this Mac's
/// alone: an imported file never turns one on ([`Settings::keep_experimental`]).
/// Only the tests read it, to hold `keep_experimental` to the list.
#[cfg_attr(not(test), allow(dead_code))]
pub const EXPERIMENTAL: &[&str] = &["agents"];
/// The schema version of `settings.json` this build writes. See
/// [`crate::prefs::write_versioned`] for a file from a newer one.
const VERSION: u64 = 1;

/// How eagerly idle tabs are put to sleep to save memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MemorySaver {
    /// Only the idle-time limit; none of the resource governor's protections
    /// or pressure rules.
    Off,
    #[default]
    Moderate,
    Aggressive,
}

impl MemorySaver {
    pub const ALL: [MemorySaver; 3] = [Self::Off, Self::Moderate, Self::Aggressive];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Moderate => "moderate",
            Self::Aggressive => "aggressive",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.as_str() == text)
    }
}

/// What a launch after a normal quit opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Startup {
    /// The windows and tabs of the last run, as Chromium's "continue where you
    /// left off".
    #[default]
    Continue,
    /// One window with a new tab. After a run that did not quit, what it had
    /// still comes back: see `restore.rs`.
    New,
}

impl Startup {
    pub const ALL: [Startup; 2] = [Self::Continue, Self::New];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::New => "new",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.as_str() == text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// A built-in engine's id, or `custom`.
    pub search_engine: String,
    pub custom_engine_name: String,
    pub custom_engine_template: String,
    /// Whether what is typed in the command bar goes to the engine for
    /// suggestions.
    pub suggestions: bool,
    pub keywords: Vec<Keyword>,
    /// `None` means `~/Downloads`.
    pub downloads_dir: Option<PathBuf>,
    /// Language tags like `en-US`, most preferred first. Empty leaves it to
    /// Chromium.
    pub languages: Vec<String>,
    pub block_third_party_cookies: bool,
    pub do_not_track: bool,
    /// Hours until an idle Today tab is archived. `None` keeps them.
    pub today_archive_hours: Option<u64>,
    /// Minutes until an idle tab sleeps. `None` keeps them awake.
    pub tab_sleep_minutes: Option<u64>,
    /// Memory saver: how the resource governor treats idle tabs.
    pub memory_saver: MemorySaver,
    /// Whether a video being watched floats when its tab is left.
    pub float_videos: bool,
    /// Whether the top bar layout shows a bookmarks bar: the space's
    /// favorites as a row of links under the toolbar.
    pub bookmarks_bar: bool,
    /// Whether agents outside Orbit may use it: Orbit then listens on its
    /// agent socket (see `crate::agent`). Off until the person turns it on,
    /// under Settings › Experimental (see [`EXPERIMENTAL`]).
    pub agents: bool,
    /// Sites whose links from other apps open in a space of their own.
    pub link_routes: Vec<LinkRoute>,
    /// The welcome page has been shown.
    pub onboarded: bool,
    /// Which of [`crate::app_icon::ICONS`] the Dock shows.
    pub app_icon: String,
    /// Which of [`crate::theme::Theme`] the UI wears, by id.
    pub theme: String,
    /// Which of [`crate::layout::Layout`] the browser window is arranged in,
    /// by id.
    pub layout: String,
    /// What a launch opens. Added after version 1 of the file; a file without
    /// it keeps the old behavior, [`Startup::Continue`].
    pub startup: Startup,
    /// Whether anonymous usage counts may be sent (see `telemetry`). `None`
    /// until the person has answered, and nothing is sent until then.
    pub usage_counts: Option<bool>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            search_engine: "google".into(),
            custom_engine_name: String::new(),
            custom_engine_template: String::new(),
            suggestions: true,
            keywords: vec![Keyword {
                keyword: "gh".into(),
                name: "GitHub".into(),
                template: "https://github.com/search?q=%s".into(),
            }],
            downloads_dir: None,
            languages: Vec::new(),
            block_third_party_cookies: false,
            do_not_track: false,
            today_archive_hours: Some(DEFAULT_TODAY_ARCHIVE),
            tab_sleep_minutes: Some(DEFAULT_TAB_SLEEP),
            memory_saver: MemorySaver::default(),
            float_videos: true,
            bookmarks_bar: false,
            agents: false,
            link_routes: Vec::new(),
            onboarded: false,
            app_icon: crate::app_icon::DEFAULT.into(),
            theme: crate::theme::Theme::default().id().into(),
            layout: crate::layout::Layout::default().id().into(),
            startup: Startup::default(),
            usage_counts: None,
        }
    }
}

/// A language tag, roughly: it ends up on Chromium's command line.
fn is_language_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let first = parts.next().unwrap_or_default();
    (2..=3).contains(&first.len())
        && first.bytes().all(|byte| byte.is_ascii_alphabetic())
        && parts.all(|part| {
            (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

/// A keyword is one word, so it can be told from what it searches for.
fn keyword_from(value: &Value) -> Option<Keyword> {
    let text = |key: &str| value.get(key)?.as_str().map(str::trim);
    let keyword = text("keyword")?;
    let name = text("name")?;
    let template = text("template")?;
    let usable = !keyword.is_empty()
        && keyword.len() <= MAX_NAME
        && !keyword.contains(char::is_whitespace)
        && !name.is_empty()
        && name.len() <= MAX_NAME
        && template.len() <= MAX_TEMPLATE
        && is_search_template(template);
    usable.then(|| Keyword {
        keyword: keyword.to_string(),
        name: name.to_string(),
        template: template.to_string(),
    })
}

fn keywords_from(value: &Value) -> Option<Vec<Keyword>> {
    let list = value.as_array().filter(|list| list.len() <= MAX_KEYWORDS)?;
    list.iter().map(keyword_from).collect()
}

fn languages_from(value: &Value) -> Option<Vec<String>> {
    let list = value
        .as_array()
        .filter(|list| list.len() <= MAX_LANGUAGES)?;
    list.iter()
        .map(|tag| tag.as_str().filter(|tag| is_language_tag(tag)))
        .map(|tag| tag.map(str::to_string))
        .collect()
}

/// A choice from a short list, or null for never. `None` when it is neither.
fn choice_from(value: &Value, choices: &[u64]) -> Option<Option<u64>> {
    match value {
        Value::Null => Some(None),
        value => value
            .as_u64()
            .filter(|choice| choices.contains(choice))
            .map(Some),
    }
}

fn is_engine(id: &str) -> bool {
    id == CUSTOM_ENGINE || SearchEngine::built_in(id).is_some()
}

impl Settings {
    /// Settings from a parsed file. What is missing or unusable is its default.
    pub fn from_json(value: &Value) -> Self {
        let mut settings = Self::default();
        let boolean = |key: &str, fallback: bool| value[key].as_bool().unwrap_or(fallback);
        if let Some(engine) = value["search_engine"].as_str().filter(|id| is_engine(id)) {
            settings.search_engine = engine.to_string();
        }
        let custom = (
            value["custom_engine_name"].as_str().unwrap_or_default(),
            value["custom_engine_template"].as_str().unwrap_or_default(),
        );
        if is_search_template(custom.1) {
            settings.custom_engine_name = custom.0.to_string();
            settings.custom_engine_template = custom.1.to_string();
        } else if settings.search_engine == CUSTOM_ENGINE {
            settings.search_engine = Self::default().search_engine;
        }
        settings.suggestions = boolean("suggestions", settings.suggestions);
        if let Some(keywords) = keywords_from(&value["keywords"]) {
            settings.keywords = keywords;
        }
        settings.downloads_dir = value["downloads_dir"]
            .as_str()
            .map(PathBuf::from)
            .filter(|path| path.is_absolute());
        if let Some(languages) = languages_from(&value["languages"]) {
            settings.languages = languages;
        }
        settings.block_third_party_cookies = boolean(
            "block_third_party_cookies",
            settings.block_third_party_cookies,
        );
        settings.do_not_track = boolean("do_not_track", settings.do_not_track);
        if value.get("today_archive_hours").is_some() {
            if let Some(hours) = choice_from(&value["today_archive_hours"], TODAY_ARCHIVE_CHOICES) {
                settings.today_archive_hours = hours;
            }
        }
        if value.get("tab_sleep_minutes").is_some() {
            if let Some(minutes) = choice_from(&value["tab_sleep_minutes"], TAB_SLEEP_CHOICES) {
                settings.tab_sleep_minutes = minutes;
            }
        }
        if let Some(level) = value["memory_saver"].as_str().and_then(MemorySaver::parse) {
            settings.memory_saver = level;
        }
        settings.float_videos = boolean("float_videos", settings.float_videos);
        settings.bookmarks_bar = boolean("bookmarks_bar", settings.bookmarks_bar);
        settings.agents = boolean("agents", settings.agents);
        if let Some(routes) = routes_from(&value["link_routes"]) {
            settings.link_routes = routes;
        }
        settings.onboarded = boolean("onboarded", settings.onboarded);
        if let Some(icon) = value["app_icon"].as_str().and_then(crate::app_icon::find) {
            settings.app_icon = icon.id.to_string();
        }
        if let Some(theme) = value["theme"].as_str().and_then(crate::theme::Theme::find) {
            settings.theme = theme.id().to_string();
        }
        if let Some(layout) = value["layout"]
            .as_str()
            .and_then(crate::layout::Layout::find)
        {
            settings.layout = layout.id().to_string();
        }
        if let Some(startup) = value["startup"].as_str().and_then(Startup::parse) {
            settings.startup = startup;
        }
        settings.usage_counts = value["usage_counts"].as_bool();
        settings
    }

    /// The theme chosen, System if the file named one that is gone.
    pub fn theme(&self) -> crate::theme::Theme {
        crate::theme::Theme::find(&self.theme).unwrap_or_default()
    }

    /// The layout chosen, the sidebar if the file named one that is gone.
    pub fn layout(&self) -> crate::layout::Layout {
        crate::layout::Layout::find(&self.layout).unwrap_or_default()
    }

    pub fn to_json(&self) -> Value {
        let keywords: Vec<_> = self
            .keywords
            .iter()
            .map(|keyword| {
                json!({
                    "keyword": keyword.keyword,
                    "name": keyword.name,
                    "template": keyword.template,
                })
            })
            .collect();
        json!({
            "search_engine": self.search_engine,
            "custom_engine_name": self.custom_engine_name,
            "custom_engine_template": self.custom_engine_template,
            "suggestions": self.suggestions,
            "keywords": keywords,
            "downloads_dir": self.downloads_dir.as_ref().map(|path| path.to_string_lossy()),
            "languages": self.languages,
            "block_third_party_cookies": self.block_third_party_cookies,
            "do_not_track": self.do_not_track,
            "today_archive_hours": self.today_archive_hours,
            "tab_sleep_minutes": self.tab_sleep_minutes,
            "memory_saver": self.memory_saver.as_str(),
            "float_videos": self.float_videos,
            "bookmarks_bar": self.bookmarks_bar,
            "agents": self.agents,
            "link_routes": routes_json(&self.link_routes),
            "onboarded": self.onboarded,
            "app_icon": self.app_icon,
            "theme": self.theme,
            "layout": self.layout,
            "startup": self.startup.as_str(),
            "usage_counts": self.usage_counts,
        })
    }

    /// These settings with one change a page asked for, if it is a change a
    /// page may make. The downloads folder is not: only the folder picker
    /// sets that, so no page ever names a path.
    pub fn with_change(&self, key: &str, value: &Value) -> Result<Self, String> {
        let invalid = || format!("{key} cannot be that");
        let flag = || value.as_bool().ok_or_else(invalid);
        let mut next = self.clone();
        match key {
            "search_engine" => {
                let id = value
                    .as_str()
                    .filter(|id| is_engine(id))
                    .ok_or_else(invalid)?;
                if id == CUSTOM_ENGINE && self.custom_engine_template.is_empty() {
                    return Err("Add a custom engine's address first".into());
                }
                next.search_engine = id.to_string();
            }
            "custom_engine" => {
                let text = |key: &str| value[key].as_str().map(str::trim);
                let name = text("name").unwrap_or_default();
                let template = text("template").unwrap_or_default();
                if name.is_empty()
                    || name.len() > MAX_NAME
                    || template.len() > MAX_TEMPLATE
                    || !is_search_template(template)
                {
                    return Err("The address needs to be a web address with %s in it".into());
                }
                next.custom_engine_name = name.to_string();
                next.custom_engine_template = template.to_string();
                next.search_engine = CUSTOM_ENGINE.to_string();
            }
            "suggestions" => next.suggestions = flag()?,
            "keywords" => {
                next.keywords = keywords_from(value)
                    .ok_or("A keyword is one word, and its address needs %s in it")?;
            }
            "languages" => {
                next.languages = languages_from(value)
                    .ok_or("Languages are tags like en-US, separated by commas")?;
            }
            "block_third_party_cookies" => next.block_third_party_cookies = flag()?,
            "do_not_track" => next.do_not_track = flag()?,
            "today_archive_hours" => {
                next.today_archive_hours =
                    choice_from(value, TODAY_ARCHIVE_CHOICES).ok_or_else(invalid)?;
            }
            "tab_sleep_minutes" => {
                next.tab_sleep_minutes =
                    choice_from(value, TAB_SLEEP_CHOICES).ok_or_else(invalid)?;
            }
            "memory_saver" => {
                next.memory_saver = value
                    .as_str()
                    .and_then(MemorySaver::parse)
                    .ok_or_else(invalid)?;
            }
            "float_videos" => next.float_videos = flag()?,
            "bookmarks_bar" => next.bookmarks_bar = flag()?,
            "agents" => next.agents = flag()?,
            "usage_counts" => next.usage_counts = Some(flag()?),
            "app_icon" => {
                let icon = value.as_str().and_then(crate::app_icon::find);
                next.app_icon = icon.ok_or_else(invalid)?.id.to_string();
            }
            "theme" => {
                let theme = value.as_str().and_then(crate::theme::Theme::find);
                next.theme = theme.ok_or_else(invalid)?.id().to_string();
            }
            "layout" => {
                let layout = value.as_str().and_then(crate::layout::Layout::find);
                next.layout = layout.ok_or_else(invalid)?.id().to_string();
            }
            "startup" => {
                next.startup = value
                    .as_str()
                    .and_then(Startup::parse)
                    .ok_or_else(invalid)?;
            }
            "link_routes" => {
                next.link_routes = routes_from(value)
                    .ok_or("A site is an address like github.com or github.com/acme")?;
            }
            _ => return Err(format!("There is no setting called {key}")),
        }
        Ok(next)
    }

    /// Puts back every experimental switch as `here` has it. Something
    /// experimental is turned on by the person on this Mac, never by a file
    /// from somewhere else.
    pub fn keep_experimental(&mut self, here: &Settings) {
        // One line for each of `EXPERIMENTAL`.
        self.agents = here.agents;
    }

    /// The engine searches go to.
    pub fn engine(&self) -> SearchEngine {
        SearchEngine::built_in(&self.search_engine).unwrap_or_else(|| {
            SearchEngine::custom(&self.custom_engine_name, &self.custom_engine_template)
        })
    }
}

/// What the Settings page can offer that is not itself a setting.
pub fn choices() -> Value {
    let engines: Vec<_> = SearchEngine::built_in_names()
        .map(|(id, name)| json!({ "id": id, "name": name }))
        .collect();
    let icons: Vec<_> = crate::app_icon::ICONS
        .iter()
        .map(|icon| {
            json!({
                "id": icon.id,
                "name": icon.name,
                "file": crate::app_icon::page_file(icon.id),
            })
        })
        .collect();
    json!({
        "engines": engines,
        "app_icons": icons,
        "themes": crate::theme::choices(),
        "layouts": crate::layout::choices(),
        "today_archive_hours": TODAY_ARCHIVE_CHOICES,
        "tab_sleep_minutes": TAB_SLEEP_CHOICES,
        "memory_saver": MemorySaver::ALL.map(MemorySaver::as_str),
        "startup": Startup::ALL.map(Startup::as_str),
    })
}

fn path() -> Option<PathBuf> {
    Some(crate::prefs::profile_dir()?.join("settings.json"))
}

/// Reads settings from a file, through the same loader as the rest of the
/// profile: a damaged file is moved aside and its last good copy put back,
/// so one bad write does not reset every setting and bring the welcome page
/// back. Only with no good copy at all does this give the defaults.
pub fn read_from(path: &Path) -> Settings {
    let file = crate::prefs::load_object(path).into_map();
    if crate::prefs::version_of(&file) > VERSION {
        log::warn!("the settings file is from a newer version; using what can be read");
    }
    Settings::from_json(&Value::Object(file))
}

/// Saves settings into the file, over what it had for each, and leaves the
/// keys this build does not know as they were: a newer build's settings
/// survive this one saving its own.
pub fn write_to(path: &Path, settings: &Settings) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = crate::prefs::load_object(path).into_map();
    if let Value::Object(known) = settings.to_json() {
        file.extend(known);
    }
    crate::prefs::write_versioned(path, file, VERSION)
}

static CURRENT: RwLock<Option<Arc<Settings>>> = RwLock::new(None);

/// The settings in force. The first call reads the file; after that this is
/// cheap enough to call anywhere.
pub fn current() -> Arc<Settings> {
    if let Some(settings) = CURRENT.read().ok().and_then(|current| current.clone()) {
        return settings;
    }
    let settings = Arc::new(path().map_or_else(Settings::default, |path| read_from(&path)));
    if let Ok(mut current) = CURRENT.write() {
        *current = Some(settings.clone());
    }
    settings
}

/// Puts settings in force and saves them.
pub fn set(settings: Settings) {
    if let Some(path) = path() {
        if let Err(error) = write_to(&path, &settings) {
            log::warn!("could not save settings: {error}");
        }
    }
    if let Ok(mut current) = CURRENT.write() {
        *current = Some(Arc::new(settings));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_broken_file_gives_the_defaults() {
        let dir = std::env::temp_dir().join(format!("orbit-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_from(&dir.join("none.json")), Settings::default());
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "{ not json").unwrap();
        assert_eq!(read_from(&broken), Settings::default());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_broken_file_comes_back_from_its_last_good_copy() {
        let dir = std::env::temp_dir().join(format!("orbit-settings-bak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let mut settings = Settings::default();
        settings.suggestions = !settings.suggestions;
        // Two saves, so the first is kept as the last good copy.
        write_to(&path, &settings).unwrap();
        write_to(&path, &settings).unwrap();
        std::fs::write(&path, "{ not json").unwrap();
        assert_eq!(read_from(&path), settings);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn settings_come_back_from_their_file_unchanged() {
        let dir = std::env::temp_dir().join(format!("orbit-settings-rt-{}", std::process::id()));
        let path = dir.join("settings.json");
        let settings = Settings {
            search_engine: "custom".into(),
            custom_engine_name: "Mine".into(),
            custom_engine_template: "https://example.com/?q=%s".into(),
            suggestions: false,
            keywords: Vec::new(),
            downloads_dir: Some("/Users/me/Stuff".into()),
            languages: vec!["sv-SE".into(), "en".into()],
            block_third_party_cookies: true,
            do_not_track: true,
            today_archive_hours: None,
            tab_sleep_minutes: Some(60),
            memory_saver: MemorySaver::Aggressive,
            float_videos: false,
            bookmarks_bar: true,
            agents: true,
            link_routes: vec![LinkRoute {
                site: "github.com/acme".into(),
                space: 1_730_000_000_000,
            }],
            onboarded: true,
            app_icon: "cyber".into(),
            theme: "neon".into(),
            layout: "topbar".into(),
            startup: Startup::New,
            usage_counts: Some(false),
        };
        write_to(&path, &settings).unwrap();
        assert_eq!(read_from(&path), settings);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_layout_is_chosen_stored_and_defaults_to_the_sidebar() {
        assert_eq!(Settings::default().layout(), crate::layout::Layout::Sidebar);
        let top = Settings::default()
            .with_change("layout", &json!("topbar"))
            .unwrap();
        assert_eq!(top.layout(), crate::layout::Layout::Topbar);
        assert_eq!(top.to_json()["layout"], "topbar");
        // It survives being written and read back.
        assert_eq!(Settings::from_json(&top.to_json()).layout, "topbar");
        // Back again.
        let side = top.with_change("layout", &json!("sidebar")).unwrap();
        assert_eq!(side.layout(), crate::layout::Layout::Sidebar);
        // A layout from the future, or nonsense, falls back to the default
        // and leaves the rest of the file alone.
        let unknown = Settings::from_json(&json!({ "layout": "ribbon", "float_videos": false }));
        assert_eq!(unknown.layout(), crate::layout::Layout::Sidebar);
        assert!(!unknown.float_videos);
        assert_eq!(
            Settings::from_json(&json!({ "layout": 3 })).layout(),
            crate::layout::Layout::Sidebar
        );
        // A file from before layouts existed has the default.
        assert_eq!(Settings::from_json(&json!({})).layout, "sidebar");
        assert_eq!(choices()["layouts"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn the_startup_choice_defaults_to_continue_and_takes_only_known_values() {
        assert_eq!(Settings::default().startup, Startup::Continue);
        // A file from before the setting existed keeps the old behavior.
        let old = Settings::from_json(&json!({ "suggestions": false }));
        assert_eq!(old.startup, Startup::Continue);
        // Unusable values fall back one setting at a time.
        for bad in [json!("pages"), json!(3), json!(null), json!(true)] {
            let read = Settings::from_json(&json!({ "startup": bad, "suggestions": false }));
            assert_eq!(read.startup, Startup::Continue);
            assert!(!read.suggestions);
            assert!(Settings::default().with_change("startup", &bad).is_err());
        }
        let new = Settings::default()
            .with_change("startup", &json!("new"))
            .unwrap();
        assert_eq!(new.startup, Startup::New);
        assert_eq!(new.to_json()["startup"], "new");
        assert_eq!(Settings::from_json(&new.to_json()), new);
        assert_eq!(choices()["startup"], json!(["continue", "new"]));
    }

    #[test]
    fn the_theme_is_chosen_stored_and_defaults_to_system() {
        assert_eq!(Settings::default().theme(), crate::theme::Theme::System);
        let neon = Settings::default()
            .with_change("theme", &json!("neon"))
            .unwrap();
        assert_eq!(neon.theme(), crate::theme::Theme::Neon);
        assert_eq!(Settings::from_json(&neon.to_json()), neon);
        // A theme from the future falls back to the default.
        let unknown = Settings::from_json(&json!({ "theme": "sepia" }));
        assert_eq!(unknown.theme(), crate::theme::Theme::System);
        assert_eq!(choices()["themes"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn usage_counts_stay_unanswered_until_answered() {
        assert_eq!(Settings::from_json(&json!({})).usage_counts, None);
        let answered = Settings::default()
            .with_change("usage_counts", &json!(false))
            .unwrap();
        assert_eq!(answered.usage_counts, Some(false));
        assert!(Settings::default()
            .with_change("usage_counts", &json!("yes"))
            .is_err());
    }

    #[test]
    fn a_save_keeps_settings_this_build_does_not_know() {
        let dir =
            std::env::temp_dir().join(format!("orbit-settings-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"suggestions":true,"sidebar_side":"right"}"#).unwrap();
        // A file from before versions reads as it always did.
        assert_eq!(read_from(&path), Settings::default());
        let mut settings = read_from(&path);
        settings.suggestions = false;
        write_to(&path, &settings).unwrap();
        let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file["version"], VERSION);
        assert_eq!(file["sidebar_side"], "right");
        assert_eq!(read_from(&path), settings);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_newer_settings_file_is_not_lost_to_a_save() {
        let dir = std::env::temp_dir().join(format!("orbit-settings-newer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let newer = r#"{"version":2,"do_not_track":true,"engine":{"id":"duckduckgo"}}"#;
        std::fs::write(&path, newer).unwrap();
        let settings = read_from(&path);
        assert!(settings.do_not_track);
        write_to(&path, &settings).unwrap();
        let aside = dir.join("settings.json.v2");
        assert_eq!(std::fs::read_to_string(aside).unwrap(), newer);
        let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file["engine"]["id"], "duckduckgo");
        assert_eq!(file["version"], VERSION);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn one_bad_setting_does_not_cost_the_others() {
        let settings = Settings::from_json(&json!({
            "search_engine": "altavista",
            "suggestions": false,
            "keywords": [{ "keyword": "a b", "name": "x", "template": "https://x/%s" }],
            "languages": ["en; rm -rf"],
            "today_archive_hours": 5,
            "tab_sleep_minutes": null,
            "downloads_dir": "relative/path",
            "link_routes": [{ "site": "not a site", "space": 1 }],
            "app_icon": "../../etc/passwd",
        }));
        let defaults = Settings::default();
        assert_eq!(settings.search_engine, defaults.search_engine);
        assert!(!settings.suggestions);
        assert_eq!(settings.keywords, defaults.keywords);
        assert_eq!(settings.languages, defaults.languages);
        assert_eq!(settings.today_archive_hours, defaults.today_archive_hours);
        assert_eq!(settings.tab_sleep_minutes, None);
        assert_eq!(settings.downloads_dir, None);
        assert_eq!(settings.link_routes, defaults.link_routes);
        assert_eq!(settings.app_icon, defaults.app_icon);
    }

    #[test]
    fn the_memory_saver_defaults_to_moderate_and_takes_only_known_levels() {
        assert_eq!(Settings::default().memory_saver, MemorySaver::Moderate);
        let bad = Settings::from_json(&json!({ "memory_saver": "turbo" }));
        assert_eq!(bad.memory_saver, MemorySaver::Moderate);
        let set = Settings::default()
            .with_change("memory_saver", &json!("aggressive"))
            .unwrap();
        assert_eq!(set.memory_saver, MemorySaver::Aggressive);
        assert_eq!(set.to_json()["memory_saver"], "aggressive");
        assert!(Settings::default()
            .with_change("memory_saver", &json!(3))
            .is_err());
    }

    #[test]
    fn a_custom_engine_without_an_address_is_not_chosen() {
        let settings = Settings::from_json(&json!({ "search_engine": "custom" }));
        assert_eq!(settings.search_engine, "google");
        let settings = Settings::from_json(&json!({
            "search_engine": "custom",
            "custom_engine_template": "javascript:x(%s)",
        }));
        assert_eq!(settings.search_engine, "google");
        assert_eq!(settings.custom_engine_template, "");
    }

    #[test]
    fn agents_stay_out_until_let_in() {
        assert!(!Settings::default().agents);
        assert!(!Settings::from_json(&json!({})).agents);
        let on = Settings::default()
            .with_change("agents", &json!(true))
            .unwrap();
        assert!(on.agents);
        assert!(Settings::from_json(&on.to_json()).agents);
    }

    #[test]
    fn experimental_switches_are_off_and_stay_as_this_mac_has_them() {
        let defaults = Settings::default().to_json();
        let mut all_on = Settings::default();
        for key in EXPERIMENTAL {
            assert_eq!(defaults[key], json!(false), "{key} is off by default");
            all_on = all_on.with_change(key, &json!(true)).unwrap();
        }
        // From a file with every one on, onto a Mac with them off: off.
        let mut from_file = all_on.clone();
        from_file.keep_experimental(&Settings::default());
        for key in EXPERIMENTAL {
            assert_eq!(from_file.to_json()[key], json!(false), "{key}");
        }
        // And on stays on.
        let mut from_file = Settings::default();
        from_file.keep_experimental(&all_on);
        for key in EXPERIMENTAL {
            assert_eq!(from_file.to_json()[key], json!(true), "{key}");
        }
    }

    #[test]
    fn a_page_can_only_make_changes_that_check_out() {
        let settings = Settings::default();
        let refused = |key: &str, value: Value| settings.with_change(key, &value).is_err();
        assert!(refused("downloads_dir", json!("/etc")));
        assert!(refused("onboarded", json!(true)));
        assert!(refused("nonsense", json!(1)));
        assert!(refused("suggestions", json!("yes")));
        assert!(refused("float_videos", json!(1)));
        assert!(refused("bookmarks_bar", json!("on")));
        assert!(refused("agents", json!("on")));
        assert!(refused("app_icon", json!("rainbow")));
        assert!(refused("app_icon", json!(3)));
        assert!(refused("theme", json!("sepia")));
        assert!(refused("theme", json!(1)));
        assert!(refused("layout", json!("tabs-on-the-moon")));
        assert!(refused("layout", json!(2)));
        assert!(refused("layout", json!("Topbar")));
        assert!(refused("search_engine", json!("altavista")));
        assert!(refused("search_engine", json!("custom")));
        assert!(refused("today_archive_hours", json!(13)));
        assert!(refused("tab_sleep_minutes", json!(-1)));
        assert!(refused("languages", json!(["../../x"])));
        assert!(refused(
            "link_routes",
            json!([{ "site": "javascript:x", "space": 1 }])
        ));
        assert!(refused(
            "link_routes",
            json!([{ "site": "a.example", "space": "Work" }])
        ));
        assert!(refused(
            "custom_engine",
            json!({ "name": "x", "template": "javascript:alert('%s')" })
        ));
        assert!(refused(
            "keywords",
            json!([{ "keyword": "x", "name": "y", "template": "file:///%s" }])
        ));
    }

    #[test]
    fn choosing_a_custom_engine_makes_searches_go_there() {
        let settings = Settings::default()
            .with_change(
                "custom_engine",
                &json!({ "name": "Mine", "template": " https://example.com/?q=%s " }),
            )
            .unwrap();
        assert_eq!(settings.search_engine, "custom");
        assert_eq!(settings.engine().name, "Mine");
        assert_eq!(settings.engine().url("a"), "https://example.com/?q=a");
        let settings = settings
            .with_change("search_engine", &json!("brave"))
            .unwrap();
        assert_eq!(settings.engine().name, "Brave");
        // It stays there to go back to.
        assert!(settings
            .with_change("search_engine", &json!("custom"))
            .is_ok());
    }

    #[test]
    fn an_icon_can_be_chosen_from_the_list() {
        let settings = Settings::default()
            .with_change("app_icon", &json!("cyber"))
            .unwrap();
        assert_eq!(settings.app_icon, "cyber");
        let listed = choices()["app_icons"].as_array().unwrap().len();
        assert_eq!(listed, crate::app_icon::ICONS.len());
    }

    #[test]
    fn times_can_be_chosen_or_turned_off() {
        let settings = Settings::default()
            .with_change("today_archive_hours", &json!(24))
            .unwrap()
            .with_change("tab_sleep_minutes", &Value::Null)
            .unwrap();
        assert_eq!(settings.today_archive_hours, Some(24));
        assert_eq!(settings.tab_sleep_minutes, None);
    }

    #[test]
    fn a_site_can_be_sent_to_a_space() {
        let settings = Settings::default()
            .with_change(
                "link_routes",
                &json!([{ "site": "https://GitHub.com/acme/", "space": 7 }]),
            )
            .unwrap();
        let route = &settings.link_routes[0];
        assert_eq!((route.site.as_str(), route.space), ("github.com/acme", 7));
    }

    #[test]
    fn language_tags_are_checked() {
        for good in ["en", "sv-SE", "zh-Hant-TW"] {
            assert!(is_language_tag(good), "{good}");
        }
        for bad in ["", "e", "english", "en_US", "en--US", "en,sv", "--x"] {
            assert!(!is_language_tag(bad), "{bad}");
        }
    }

    /// Every id the page's script looks up is in its HTML (a missing one
    /// would stop the whole script), and every id is only used once.
    #[test]
    fn the_settings_script_only_names_elements_the_page_has() {
        let html = include_str!("extensions/settings.html");
        let script = include_str!("extensions/settings.js");
        let mut ids = Vec::new();
        for part in html.split(" id=\"").skip(1) {
            ids.push(part.split('"').next().unwrap());
        }
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "an id is used twice");
        for part in script.split("element('").skip(1) {
            let id = part.split('\'').next().unwrap();
            // Built from a tab's name: `pane-…` and `tab-…`.
            if !id.ends_with('-') {
                assert!(ids.contains(&id), "settings.js needs #{id}");
            }
        }
        for tab in html.split("data-tab=\"").skip(1) {
            let name = tab.split('"').next().unwrap();
            assert!(ids.contains(&format!("pane-{name}").as_str()), "{name}");
            assert!(ids.contains(&format!("tab-{name}").as_str()), "{name}");
        }
    }

    /// The search box's matching is plain JavaScript with its own tests,
    /// which run under node where there is one.
    #[test]
    fn the_settings_search_passes_its_script_tests() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/extensions/settings_search.test.js"
        );
        match std::process::Command::new("node").arg(file).output() {
            Ok(done) => assert!(
                done.status.success(),
                "{}",
                String::from_utf8_lossy(&done.stderr)
            ),
            Err(_) => eprintln!("node is not installed: settings_search.test.js not run"),
        }
    }
}
