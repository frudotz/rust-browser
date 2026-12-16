//! Taking Spaces, pins and settings to another Mac, as a file.
//!
//! An imported file is treated like anything else from outside: pins only go
//! to the web, and settings go through the same reading as Orbit's own file.

use serde_json::{json, Value};

use crate::{
    prefs::{read_pins, read_spaces, SavedPin, SavedSpace},
    settings::Settings,
};

/// What marks a file as Orbit's, and which form it is in.
const FORMAT_KEY: &str = "orbit_export";
/// The same, in a file exported while the browser was Bark.
const OLD_FORMAT_KEY: &str = "bark_export";
const FORMAT: u64 = 1;
const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_SPACES: usize = 64;
const MAX_PINS: usize = 1000;
const MAX_NAME: usize = 64;
const MAX_TITLE: usize = 300;
const MAX_URL: usize = 2048;

/// The file's contents.
pub fn export(portable: Value, settings: &Settings) -> Value {
    json!({
        FORMAT_KEY: FORMAT,
        "spaces": portable["spaces"],
        "favorites": portable["favorites"],
        "settings": settings.to_json(),
    })
}

/// What a file brought.
pub struct Imported {
    pub spaces: Vec<SavedSpace>,
    /// Favorites from a file made when every space shared them.
    pub favorites: Vec<SavedPin>,
    /// The settings in the file, on top of the ones here.
    pub settings: Settings,
}

fn clipped(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Only pins that go to the web, and only so many of them.
fn usable(pins: Vec<SavedPin>) -> Vec<SavedPin> {
    pins.into_iter()
        .filter(|pin| {
            pin.url.len() <= MAX_URL
                && (pin.url.starts_with("https://") || pin.url.starts_with("http://"))
        })
        .take(MAX_PINS)
        .map(|pin| SavedPin {
            title: clipped(&pin.title, MAX_TITLE),
            name: pin.name.map(|name| clipped(&name, MAX_TITLE)),
            ..pin
        })
        .collect()
}

/// Whether a file is small enough to read at all.
pub fn is_reasonable_size(bytes: u64) -> bool {
    bytes <= MAX_FILE
}

const NOT_AN_EXPORT: &str = concat!(
    "That file was not exported from ",
    crate::brand::short_name!()
);

/// Reads a file. Things specific to this Mac stay as `here` has them.
pub fn parse(text: &str, here: &Settings) -> Result<Imported, String> {
    let file: Value = serde_json::from_str(text).map_err(|_| NOT_AN_EXPORT)?;
    if file[FORMAT_KEY] != FORMAT && file[OLD_FORMAT_KEY] != FORMAT {
        return Err(NOT_AN_EXPORT.into());
    }
    let spaces = file["spaces"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let spaces = spaces
        .get(..MAX_SPACES.min(spaces.len()))
        .unwrap_or_default();
    let spaces = read_spaces(spaces)
        .into_iter()
        .map(|space| SavedSpace {
            name: clipped(&space.name, MAX_NAME),
            icon: clipped(&space.icon, MAX_NAME),
            pins: usable(space.pins),
            favorites: usable(space.favorites),
            ..space
        })
        .collect();
    let mut settings = Settings::from_json(&file["settings"]);
    settings.downloads_dir.clone_from(&here.downloads_dir);
    settings.onboarded = here.onboarded;
    // Whether to send usage counts was asked on this Mac, of whoever uses it.
    settings.usage_counts = here.usage_counts;
    // A route names a space by an id only this Mac knows it by.
    settings.link_routes.clone_from(&here.link_routes);
    // Something experimental, such as letting agents in, is turned on here
    // by the person, never by a file.
    settings.keep_experimental(here);
    Ok(Imported {
        spaces,
        favorites: usable(read_pins(Some(&file["favorites"]))),
        settings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_out_comes_back() {
        let settings = Settings {
            suggestions: false,
            ..Settings::default()
        };
        let portable = json!({
            "spaces": [{
                "name": "Work",
                "icon": "briefcase",
                "pinned_tabs": [{ "url": "https://example.com/", "title": "Example" }],
            }],
            "favorites": [{ "url": "https://example.org/", "title": "Org" }],
        });
        let file = export(portable, &settings).to_string();
        let imported = parse(&file, &Settings::default()).unwrap();
        assert_eq!(imported.spaces.len(), 1);
        assert_eq!(imported.spaces[0].name, "Work");
        assert_eq!(imported.spaces[0].pins[0].title, "Example");
        assert_eq!(imported.favorites[0].url, "https://example.org/");
        assert!(!imported.settings.suggestions);
    }

    #[test]
    fn a_file_that_is_not_orbits_is_turned_away() {
        let here = Settings::default();
        assert!(parse("not json", &here).is_err());
        assert!(parse("{}", &here).is_err());
        assert!(parse(r#"{"orbit_export":2}"#, &here).is_err());
    }

    #[test]
    fn a_file_exported_under_the_old_name_is_still_read() {
        let here = Settings::default();
        assert!(parse(r#"{"bark_export":1,"spaces":[]}"#, &here).is_ok());
        assert!(parse(r#"{"bark_export":2,"spaces":[]}"#, &here).is_err());
    }

    #[test]
    fn pins_that_do_not_go_to_the_web_stay_out() {
        let file = json!({
            "orbit_export": 1,
            "spaces": [{ "name": "S", "pinned_tabs": [
                { "url": "javascript:alert(1)" },
                { "url": "file:///etc/passwd" },
                { "url": "https://ok.example/" },
            ]}],
            "favorites": [{ "url": "chrome://settings" }],
        })
        .to_string();
        let imported = parse(&file, &Settings::default()).unwrap();
        assert_eq!(imported.spaces[0].pins.len(), 1);
        assert!(imported.favorites.is_empty());
    }

    #[test]
    fn this_macs_own_settings_are_not_replaced() {
        let here = Settings {
            downloads_dir: Some("/Users/me/Here".into()),
            onboarded: true,
            ..Settings::default()
        };
        let file = json!({
            "orbit_export": 1,
            "settings": { "downloads_dir": "/Users/them/There", "onboarded": false },
        })
        .to_string();
        let imported = parse(&file, &here).unwrap();
        assert_eq!(imported.settings.downloads_dir, here.downloads_dir);
        assert!(imported.settings.onboarded);
    }

    #[test]
    fn a_file_never_turns_agents_on() {
        let file = json!({
            "orbit_export": 1,
            "settings": { "agents": true, "suggestions": false },
        })
        .to_string();
        let imported = parse(&file, &Settings::default()).unwrap();
        assert!(!imported.settings.agents);
        // The rest of the file's settings still come.
        assert!(!imported.settings.suggestions);
        // Nor off, where they are on here.
        let here = Settings {
            agents: true,
            ..Settings::default()
        };
        let file = json!({ "orbit_export": 1, "settings": { "agents": false } }).to_string();
        assert!(parse(&file, &here).unwrap().settings.agents);
    }

    #[test]
    fn names_and_counts_are_kept_within_reason() {
        let spaces: Vec<_> = (0..MAX_SPACES + 5)
            .map(|_| json!({ "name": "x".repeat(MAX_NAME * 2) }))
            .collect();
        let file = json!({ "orbit_export": 1, "spaces": spaces }).to_string();
        let imported = parse(&file, &Settings::default()).unwrap();
        assert_eq!(imported.spaces.len(), MAX_SPACES);
        assert_eq!(imported.spaces[0].name.len(), MAX_NAME);
    }
}
