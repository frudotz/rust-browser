//! Where the browser's chrome sits: which of the two layouts is chosen.
//!
//! `Sidebar` is the Arc-style layout: tabs, address and spaces in a column
//! beside the page. `Topbar` is the Chrome-style one: a tab strip across the
//! top of the window with the toolbar under it. Both are views of the same
//! tabs and spaces; this only says which one is drawn.
//!
//! The choice is a setting (`layout`), applied the moment it is made by
//! [`set_current`] and a window refresh.

use std::sync::atomic::{AtomicU8, Ordering};

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Layout {
    /// Tabs in a sidebar beside the page.
    #[default]
    Sidebar = 0,
    /// Tabs in a strip across the top, the toolbar under it.
    Topbar = 1,
}

impl Layout {
    pub const ALL: [Layout; 2] = [Layout::Sidebar, Layout::Topbar];

    /// The id stored in `settings.json`.
    pub fn id(self) -> &'static str {
        match self {
            Layout::Sidebar => "sidebar",
            Layout::Topbar => "topbar",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Layout::Sidebar => "Sidebar (Arc-style)",
            Layout::Topbar => "Top bar (Chrome-style)",
        }
    }

    pub fn find(id: &str) -> Option<Layout> {
        Self::ALL.into_iter().find(|layout| layout.id() == id)
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(Layout::Sidebar as u8);

/// The layout in use.
pub fn current() -> Layout {
    Layout::ALL
        .into_iter()
        .find(|layout| *layout as u8 == CURRENT.load(Ordering::Relaxed))
        .unwrap_or_default()
}

/// Switches layout. Returns whether it changed, and so whether windows need
/// drawing again.
pub fn set_current(layout: Layout) -> bool {
    CURRENT.swap(layout as u8, Ordering::Relaxed) != layout as u8
}

/// The layouts as the Settings page wants them.
pub fn choices() -> Value {
    Value::Array(
        Layout::ALL
            .into_iter()
            .map(|layout| json!({ "id": layout.id(), "name": layout.name() }))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_are_found_by_their_stored_id() {
        for layout in Layout::ALL {
            assert_eq!(Layout::find(layout.id()), Some(layout));
        }
        assert_eq!(Layout::find("sidebar"), Some(Layout::Sidebar));
        assert_eq!(Layout::find("topbar"), Some(Layout::Topbar));
        assert_eq!(Layout::find("Topbar"), None);
        assert_eq!(Layout::find(""), None);
    }

    #[test]
    fn the_sidebar_is_the_default() {
        assert_eq!(Layout::default(), Layout::Sidebar);
    }

    #[test]
    fn the_page_is_offered_both_layouts_with_names() {
        let offered = choices();
        let offered = offered.as_array().unwrap();
        assert_eq!(offered.len(), 2);
        assert_eq!(offered[0]["id"], "sidebar");
        assert_eq!(offered[1]["id"], "topbar");
        assert!(offered[1]["name"].as_str().unwrap().contains("Chrome"));
    }
}
