//! Pure tab-strip state and logic: shortcut mapping, tab cycling, ordinal
//! selection and Unicode-safe title truncation. The GPUI view in `gpui_view`
//! only renders what this module computes; it owns no tab logic of its own.

use crate::ui_state::BLANK;
use rb_desktop::shell::TabSummary;

/// Characters kept from a tab title before the ellipsis.
pub const STRIP_TITLE_CHARS: usize = 24;

/// Keyboard shortcuts owned by the tab strip. Everything else (omnibox
/// editing, Cmd-L, Cmd-Q) is mapped elsewhere and must stay `None` here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripShortcut {
    NewTab,
    CloseTab,
    NextTab,
    PreviousTab,
    /// 1-based ordinal (Cmd/Ctrl + 1..=9); see [`nth_tab_id`].
    SelectIndex(usize),
    None,
}

/// Map a keydown to a tab-strip shortcut. `platform` is the Cmd key on macOS
/// (the GPUI shell is macOS-only), matching [`crate::ui_state::edit_key`]:
/// unmodified keys are never shortcuts, and keys owned by the omnibox or the
/// window (a, v, l, q, enter, escape) fall through as `None`. Tab cycling
/// also accepts `control` because macOS intercepts Cmd-Tab for app switching
/// before the window sees it (the Chrome/macOS convention).
pub fn strip_shortcut(platform: bool, control: bool, shift: bool, key: &str) -> StripShortcut {
    if !platform && !control {
        return StripShortcut::None;
    }
    match key {
        "t" if platform && !shift => StripShortcut::NewTab,
        "w" if platform && !shift => StripShortcut::CloseTab,
        "tab" if shift => StripShortcut::PreviousTab,
        "tab" => StripShortcut::NextTab,
        digit
            if platform
                && !shift
                && matches!(digit, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9") =>
        {
            StripShortcut::SelectIndex(digit.parse().unwrap_or(0))
        }
        _ => StripShortcut::None,
    }
}

/// Resolve Cmd/Ctrl + N over the strip order: 1..=8 select that exact
/// position, 9 selects the last tab (Chrome convention, any tab count).
pub fn nth_tab_id(tabs: &[u64], ordinal: usize) -> Option<u64> {
    match ordinal {
        1..=8 => tabs.get(ordinal - 1).copied(),
        9 => tabs.last().copied(),
        _ => None,
    }
}

/// Next/previous tab in strip order, wrapping around both ends. A single tab
/// (or an unknown active id) yields no action rather than re-selecting.
pub fn cycle_tab_id(tabs: &[u64], active: u64, forward: bool) -> Option<u64> {
    if tabs.len() <= 1 {
        return None;
    }
    let pos = tabs.iter().position(|&id| id == active)?;
    let len = tabs.len();
    let next = if forward { pos + 1 } else { pos + len - 1 } % len;
    Some(tabs[next])
}

/// One tab-strip row, derived from shell state in strip order. The view draws
/// rows in order and styles `is_active` without recomputing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabRow {
    pub id: u64,
    pub label: String,
    pub is_active: bool,
    pub is_pinned: bool,
    pub is_suspended: bool,
    pub is_loading: bool,
}

/// Build the ordered strip rows for the current shell state.
pub fn strip_rows(tabs: &[TabSummary], active_id: u64) -> Vec<TabRow> {
    tabs.iter()
        .map(|tab| TabRow {
            id: tab.id,
            label: tab_label(tab),
            is_active: tab.id == active_id,
            is_pinned: tab.is_pinned,
            is_suspended: tab.is_suspended,
            is_loading: tab.is_loading,
        })
        .collect()
}

/// Display label for one tab: pinned/status markers plus an ellipsized title,
/// falling back to the URL when the title is empty (and to `about:blank` when
/// both are empty, so a row is never blank).
pub fn tab_label(tab: &TabSummary) -> String {
    let title = tab.title.trim();
    let base = if !title.is_empty() {
        title
    } else if !tab.url.is_empty() {
        tab.url.as_str()
    } else {
        BLANK
    };
    let mut label = String::new();
    if tab.is_pinned {
        label.push_str("★ ");
    }
    if tab.is_suspended {
        label.push_str("Resume ");
    } else if tab.is_loading {
        label.push_str("Loading ");
    }
    label.push_str(&truncate_label(base, STRIP_TITLE_CHARS));
    label
}

/// Truncate to at most `max_chars` characters plus one ellipsis. Truncation is
/// by `char`, so a UTF-8 sequence is never split, and trailing zero-width
/// joiners, variation selectors, emoji modifiers and combining marks are
/// dropped so the ellipsis cannot fuse with or orphan them.
fn truncate_label(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut kept: String = text.chars().take(max_chars).collect();
    while kept.chars().next_back().is_some_and(grapheme_glue) {
        kept.pop();
    }
    if kept.is_empty() {
        return "…".into();
    }
    kept.push('…');
    kept
}

/// Codepoints that only continue a grapheme cluster; ending on one would
/// render the ellipsis as part of that cluster.
fn grapheme_glue(c: char) -> bool {
    matches!(c,
        '\u{200D}'                  // zero-width joiner
        | '\u{FE0E}'..='\u{FE0F}'   // variation selectors
        | '\u{1F3FB}'..='\u{1F3FF}' // emoji skin-tone modifiers
        | '\u{0300}'..='\u{036F}'   // combining diacritical marks
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(id: u64, title: &str, url: &str) -> TabSummary {
        TabSummary {
            id,
            title: title.into(),
            url: url.into(),
            is_loading: false,
            awaiting_safe_reset: false,
            is_suspended: false,
            can_go_back: false,
            can_go_forward: false,
            is_pinned: false,
            is_dirty_protected: false,
        }
    }

    #[test]
    fn shortcuts_map_platform_keys_and_leave_other_owners_alone() {
        assert_eq!(
            strip_shortcut(true, false, false, "t"),
            StripShortcut::NewTab
        );
        assert_eq!(
            strip_shortcut(true, false, false, "w"),
            StripShortcut::CloseTab
        );
        assert_eq!(
            strip_shortcut(true, false, false, "tab"),
            StripShortcut::NextTab
        );
        assert_eq!(
            strip_shortcut(true, false, true, "tab"),
            StripShortcut::PreviousTab
        );
        // macOS swallows Cmd-Tab for app switching, so cycling also accepts
        // the control modifier (Chrome/macOS convention).
        assert_eq!(
            strip_shortcut(false, true, false, "tab"),
            StripShortcut::NextTab
        );
        assert_eq!(
            strip_shortcut(false, true, true, "tab"),
            StripShortcut::PreviousTab
        );
        for n in 1..=9 {
            assert_eq!(
                strip_shortcut(true, false, false, &n.to_string()),
                StripShortcut::SelectIndex(n)
            );
        }
        // Unmodified keys are typing, never shortcuts.
        for key in ["t", "w", "tab", "1", "9"] {
            assert_eq!(
                strip_shortcut(false, false, false, key),
                StripShortcut::None
            );
            assert_eq!(strip_shortcut(false, false, true, key), StripShortcut::None);
        }
        // Owned by the omnibox or the window, not the strip.
        for key in ["a", "v", "l", "q", "enter", "escape"] {
            assert_eq!(strip_shortcut(true, false, false, key), StripShortcut::None);
        }
        // Unmapped variants: new/close/ordinal stay Cmd-only.
        assert_eq!(strip_shortcut(true, false, true, "t"), StripShortcut::None);
        assert_eq!(strip_shortcut(true, false, true, "w"), StripShortcut::None);
        assert_eq!(strip_shortcut(true, false, false, "0"), StripShortcut::None);
        assert_eq!(strip_shortcut(true, false, false, "!"), StripShortcut::None);
        assert_eq!(strip_shortcut(false, true, false, "t"), StripShortcut::None);
        assert_eq!(strip_shortcut(false, true, false, "w"), StripShortcut::None);
        assert_eq!(strip_shortcut(false, true, false, "1"), StripShortcut::None);
    }

    #[test]
    fn ordinal_selection_follows_the_chrome_convention() {
        let tabs: Vec<u64> = (1..=7).collect();
        assert_eq!(nth_tab_id(&tabs, 1), Some(1));
        assert_eq!(nth_tab_id(&tabs, 3), Some(3));
        assert_eq!(nth_tab_id(&tabs, 7), Some(7));
        assert_eq!(nth_tab_id(&tabs, 8), None, "only 7 tabs exist");
        assert_eq!(
            nth_tab_id(&tabs, 9),
            Some(7),
            "9 always selects the last tab"
        );

        let many: Vec<u64> = (1..=12).collect();
        assert_eq!(nth_tab_id(&many, 8), Some(8));
        assert_eq!(nth_tab_id(&many, 9), Some(12), "9 selects the last tab");
        assert_eq!(nth_tab_id(&many, 10), None);
        assert_eq!(nth_tab_id(&many, 0), None);

        assert_eq!(nth_tab_id(&[], 1), None);
        assert_eq!(nth_tab_id(&[42], 1), Some(42));
        assert_eq!(nth_tab_id(&[42], 9), Some(42));
    }

    #[test]
    fn cycling_wraps_and_needs_more_than_one_tab() {
        let tabs = [1u64, 2, 3];
        assert_eq!(cycle_tab_id(&tabs, 2, true), Some(3));
        assert_eq!(cycle_tab_id(&tabs, 3, true), Some(1), "wraps forward");
        assert_eq!(cycle_tab_id(&tabs, 1, false), Some(3), "wraps backward");
        assert_eq!(cycle_tab_id(&tabs, 1, true), Some(2));
        assert_eq!(cycle_tab_id(&tabs, 2, false), Some(1));

        assert_eq!(cycle_tab_id(&[7], 7, true), None);
        assert_eq!(cycle_tab_id(&[7], 7, false), None);
        assert_eq!(cycle_tab_id(&[], 0, true), None);
        assert_eq!(cycle_tab_id(&tabs, 99, true), None, "unknown active");
    }

    #[test]
    fn labels_ellipsize_long_titles_and_fall_back_to_url() {
        let long = "x".repeat(STRIP_TITLE_CHARS + 40);
        let cut = tab_label(&tab(1, &long, "https://example.org/"));
        assert_eq!(cut.chars().count(), STRIP_TITLE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert!(cut.starts_with(&"x".repeat(STRIP_TITLE_CHARS)));

        let exact = "y".repeat(STRIP_TITLE_CHARS);
        assert_eq!(tab_label(&tab(1, &exact, "https://example.org/")), exact);

        // Empty title shows the URL; both empty shows about:blank.
        assert_eq!(
            tab_label(&tab(1, "", "https://example.org/page")),
            "https://example.org/page"
        );
        assert_eq!(tab_label(&tab(1, "", "")), BLANK);
        assert_eq!(
            tab_label(&tab(1, "   ", "https://example.org/")),
            "https://example.org/"
        );

        // A long URL fallback is truncated exactly like a title.
        let long_url = format!("https://example.org/{}", "z".repeat(60));
        let cut_url = tab_label(&tab(1, "", &long_url));
        assert!(cut_url.ends_with('…'));
        assert!(cut_url.starts_with("https://example.org/z"));
    }

    #[test]
    fn labels_are_unicode_safe_for_emoji_and_combining_marks() {
        // A family emoji is joined by zero-width joiners; the cut must not
        // end on a joiner that would fuse with the ellipsis.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}"; // 5 chars
        let joined = family.repeat(10);
        let cut = tab_label(&tab(1, &joined, ""));
        assert!(cut.ends_with('…'));
        assert!(!cut.trim_end_matches('…').ends_with('\u{200D}'));
        // The kept part is a prefix of the original by whole characters.
        let kept: String = cut.trim_end_matches('…').to_owned();
        assert!(joined.starts_with(&kept));

        // Skin-tone modifiers and variation selectors are never the last
        // kept codepoint.
        let toned = "\u{1F44D}\u{1F3FD}".repeat(20); // thumbs up + modifier
        let cut = tab_label(&tab(1, &toned, ""));
        assert!(cut.ends_with('…'));
        assert!(
            !cut.trim_end_matches('…')
                .ends_with(|c: char| grapheme_glue(c))
        );

        // Decomposed accents: no dangling combining mark before the ellipsis.
        let accented = "e\u{0301}".repeat(30);
        let cut = tab_label(&tab(1, &accented, ""));
        assert!(cut.ends_with('…'));
        assert!(!cut.trim_end_matches('…').ends_with('\u{0301}'));

        // Short strings pass through untouched.
        assert_eq!(tab_label(&tab(1, family, "")), family);
        assert_eq!(tab_label(&tab(1, "café", "")), "café");
    }

    #[test]
    fn labels_truncate_rtl_and_cjk_text_by_character() {
        // Hebrew/Arabic titles keep their character order as a prefix; bidi
        // reordering is a rendering concern, the label must stay a prefix.
        let hebrew = "\u{05D0}\u{05D1}\u{05D2}".repeat(20);
        let cut = tab_label(&tab(1, &hebrew, ""));
        assert!(cut.ends_with('…'));
        let kept: String = cut.trim_end_matches('…').to_owned();
        assert!(hebrew.starts_with(&kept));
        assert_eq!(kept.chars().count(), STRIP_TITLE_CHARS);

        let cjk = "瀏覽器分頁標題測試".repeat(10);
        let cut = tab_label(&tab(1, &cjk, ""));
        assert!(cut.ends_with('…'));
        let kept: String = cut.trim_end_matches('…').to_owned();
        assert!(cjk.starts_with(&kept));
        // Every truncation stays on UTF-8 char boundaries.
        assert!(cut.is_char_boundary(cut.len()));
    }

    #[test]
    fn rows_preserve_strip_order_flags_and_active_highlight() {
        let mut first = tab(1, "First", "https://first.example/");
        first.is_pinned = true;
        let mut second = tab(2, "", "https://second.example/");
        second.is_loading = true;
        let mut third = tab(3, "Third", "https://third.example/");
        third.is_suspended = true;
        let rows = strip_rows(&[first.clone(), second.clone(), third], 2);

        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(rows[0].label, "★ First");
        assert!(rows[0].is_pinned && !rows[0].is_active);
        assert_eq!(rows[1].label, "Loading https://second.example/");
        assert!(rows[1].is_active && rows[1].is_loading);
        assert_eq!(rows[2].label, "Resume Third");
        assert!(rows[2].is_suspended && !rows[2].is_active);

        // No shell tab matches the active id: nothing is highlighted.
        let none = strip_rows(&[first, second], 99);
        assert!(none.iter().all(|r| !r.is_active));
        assert!(strip_rows(&[], 1).is_empty());
    }
}
