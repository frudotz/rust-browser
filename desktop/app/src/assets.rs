//! Tabler icons, compiled into the binary so the bundle needs no resources
//! directory. Add a file to `assets/icons/` and a line here to use a new one.

use std::borrow::Cow;

use gpui::{AssetSource, SharedString};

pub struct Assets;

macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        &[$((
            concat!("icons/", $name, ".svg"),
            include_bytes!(concat!("../assets/icons/", $name, ".svg")),
        )),*]
    };
}

const ICONS: &[(&str, &[u8])] = icons![
    "adjustments-horizontal",
    "alert-triangle",
    "arrow-clockwise",
    "arrow-left",
    "arrow-right",
    "ball-football",
    "ball-football-filled",
    "bell",
    "book",
    "book-filled",
    "bookmark",
    "brand-google",
    "brand-rust",
    "briefcase",
    "briefcase-filled",
    "bulb",
    "bulb-filled",
    "camera",
    "camera-filled",
    "chart-bar",
    "chart-bar-filled",
    "chevron-down",
    "chevron-left",
    "chevron-right",
    "clipboard",
    "code",
    "code-circle-2",
    "code-circle-2-filled",
    "coffee",
    "coffee-filled",
    "contrast-2",
    "copy",
    "cursor",
    "cursor-edge",
    "device-gamepad-2",
    "device-gamepad-2-filled",
    "device-tv",
    "device-tv-filled",
    "dots",
    "download",
    "external-link",
    "eye-off",
    "flask",
    "flask-filled",
    "folder",
    "folder-open",
    "heart",
    "heart-filled",
    "history",
    "home",
    "home-filled",
    "hourglass",
    "key",
    "layout-columns",
    "layout-sidebar-left-collapse",
    "layout-sidebar-left-expand",
    "loader",
    "lock",
    "map-pin",
    "message-circle",
    "microphone",
    "microphone-off",
    "minus",
    "moon",
    "moon-filled",
    "music",
    "music-filled",
    "palette",
    "palette-filled",
    "paw",
    "paw-filled",
    "pencil",
    "pencil-filled",
    "phone-off",
    "pin",
    "plane",
    "plane-filled",
    "plant",
    "plant-filled",
    "player-pause",
    "player-play",
    "plus",
    "puzzle",
    "refresh",
    "rocket",
    "rocket-filled",
    "school",
    "school-filled",
    "screen-share",
    "search",
    "settings",
    "shopping-cart",
    "shopping-cart-filled",
    "star",
    "trash",
    "users",
    "users-filled",
    "video",
    "video-off",
    "volume",
    "volume-3",
    "world",
    "x",
];

/// Where space icons someone uploaded are kept, under the profile. They are
/// drawn as the same kind of one-color mask as the built-in icons.
pub const SPACE_ICON_DIR: &str = "space-icons";

/// An uploaded space icon's file name: what Orbit named it, a hash and
/// `.svg`, never anything that reaches outside its folder.
pub fn is_space_icon_name(name: &str) -> bool {
    let stem = name.strip_suffix(".svg").unwrap_or("");
    !stem.is_empty() && stem.len() <= 64 && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        if let Some(name) = path.strip_prefix(&format!("{SPACE_ICON_DIR}/")) {
            if !is_space_icon_name(name) {
                return Ok(None);
            }
            let file = crate::prefs::profile_dir().map(|dir| dir.join(SPACE_ICON_DIR).join(name));
            return Ok(file
                .and_then(|file| std::fs::read(file).ok())
                .map(Cow::Owned));
        }
        Ok(ICONS
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, bytes)| Cow::Borrowed(*bytes)))
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(ICONS
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| (*name).into())
            .collect())
    }
}

#[cfg(test)]
mod space_icon_tests {
    use super::is_space_icon_name;

    #[test]
    fn only_orbit_s_own_names_reach_the_folder() {
        assert!(is_space_icon_name("0123abcdef.svg"));
        assert!(!is_space_icon_name("../ui-preferences.json"));
        assert!(!is_space_icon_name("a/b.svg"));
        assert!(!is_space_icon_name(".svg"));
        assert!(!is_space_icon_name("logo.svg"));
    }
}
