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

/// The single status marker shown for a tab. Exactly one marker is derived per
/// tab by [`status_marker`] using a strict priority order, so a tab can never
/// render two prefixes at once (the old "Discarded · Resume" bug).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabMarker {
    /// Tab contents were discarded to relieve pressure; selecting reloads it.
    Discarded,
    /// Tab is explicitly suspended until the user selects it (e.g. Safe Mode).
    Suspended,
    /// Tab is currently loading.
    Loading,
    /// Tab has dirty state protected from discard.
    Protected,
    /// Tab is pinned.
    Pinned,
    /// No marker; the title alone is shown.
    None,
}

impl TabMarker {
    /// Plain-text glyph drawn in the strip, with no network or icon font.
    pub fn glyph(self) -> &'static str {
        match self {
            TabMarker::Discarded => "◌",
            TabMarker::Suspended => "▸",
            TabMarker::Loading => "◷",
            TabMarker::Protected => "◆",
            TabMarker::Pinned => "★",
            TabMarker::None => "",
        }
    }

    /// Human-readable marker name for tooltips and accessibility labels.
    pub fn label(self) -> &'static str {
        match self {
            TabMarker::Discarded => "Discarded",
            TabMarker::Suspended => "Resume",
            TabMarker::Loading => "Loading",
            TabMarker::Protected => "Protected",
            TabMarker::Pinned => "Pinned",
            TabMarker::None => "",
        }
    }
}

/// Derive the one status marker for a tab (plus the controller's out-of-band
/// `discarded` flag). Priority is strict and total:
/// `Discarded > Suspended > Loading > Protected > Pinned > None`.
pub fn status_marker(tab: &TabSummary, discarded: bool) -> TabMarker {
    if discarded {
        TabMarker::Discarded
    } else if tab.is_suspended {
        TabMarker::Suspended
    } else if tab.is_loading {
        TabMarker::Loading
    } else if tab.is_dirty_protected {
        TabMarker::Protected
    } else if tab.is_pinned {
        TabMarker::Pinned
    } else {
        TabMarker::None
    }
}

/// Stable pinned-first ordering of tabs: pinned tabs keep their relative shell
/// order and come first, followed by unpinned tabs in relative shell order.
/// The shell/controller tab order itself is never mutated.
pub fn pinned_first(tabs: &[TabSummary]) -> Vec<&TabSummary> {
    tabs.iter()
        .filter(|tab| tab.is_pinned)
        .chain(tabs.iter().filter(|tab| !tab.is_pinned))
        .collect()
}

/// Tab ids in visible strip order (pinned first, stable). Keyboard shortcuts
/// resolve ordinals and cycling over this order, never over raw shell order.
pub fn strip_ids(tabs: &[TabSummary]) -> Vec<u64> {
    pinned_first(tabs).into_iter().map(|tab| tab.id).collect()
}

/// One tab-strip row, derived from shell state in visible strip order. The view
/// draws rows in order and styles `is_active` without recomputing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabRow {
    pub id: u64,
    pub label: String,
    pub favicon: String,
    pub marker: TabMarker,
    pub is_active: bool,
    pub is_pinned: bool,
    pub is_suspended: bool,
    pub is_loading: bool,
    /// Pinned rows collapse to a favicon-only slot (title hidden).
    pub collapsed: bool,
}

/// Build the ordered strip rows for the current shell state. `discarded`
/// supplies the controller's lifecycle flag for a given tab id.
pub fn strip_rows(
    tabs: &[TabSummary],
    active_id: u64,
    discarded: impl Fn(u64) -> bool,
) -> Vec<TabRow> {
    pinned_first(tabs)
        .into_iter()
        .map(|tab| TabRow {
            id: tab.id,
            label: tab_label(tab),
            favicon: favicon_glyph(&tab.url),
            marker: status_marker(tab, discarded(tab.id)),
            is_active: tab.id == active_id,
            is_pinned: tab.is_pinned,
            is_suspended: tab.is_suspended,
            is_loading: tab.is_loading,
            collapsed: tab.is_pinned,
        })
        .collect()
}

/// Display label for one tab: an ellipsized title, falling back to the URL when
/// the title is empty (and to `about:blank` when both are empty, so a row is
/// never blank). Status markers are derived separately by [`status_marker`] so
/// a label never carries a doubled prefix.
pub fn tab_label(tab: &TabSummary) -> String {
    let title = tab.title.trim();
    let base = if !title.is_empty() {
        title
    } else if !tab.url.is_empty() {
        tab.url.as_str()
    } else {
        BLANK
    };
    truncate_label(base, STRIP_TITLE_CHARS)
}

/// Fixed-size favicon placeholder glyph: the first alphanumeric letter of the
/// host (uppercased), rendered in a rounded box. Purely local string work, no
/// favicon network fetch. Hostless or unparseable URLs fall back to `?`; IP
/// literals and bracketed IPv6 yield their first digit/hex letter; IDN hosts
/// use the Unicode host from the input, so `bücher.example` gives `B`.
pub fn favicon_glyph(url: &str) -> String {
    const FALLBACK: &str = "?";
    let trimmed = url.trim();
    let Some((_, rest)) = trimmed.split_once("://") else {
        return FALLBACK.into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.starts_with('[') {
        // Bracketed IPv6 literal: keep the address inside the brackets.
        let Some(end) = host_port.find(']') else {
            return FALLBACK.into();
        };
        return first_letter(&host_port[..=end]).unwrap_or_else(|| FALLBACK.into());
    }
    let host = host_port.split(':').next().unwrap_or("");
    first_letter(host).unwrap_or_else(|| FALLBACK.into())
}

fn first_letter(host: &str) -> Option<String> {
    let first = host.chars().find(|c| c.is_alphanumeric())?;
    Some(first.to_uppercase().next().unwrap_or(first).to_string())
}

/// Horizontal scroll offset (non-negative pixels scrolled from the strip's
/// left edge) that keeps the active tab's right edge inside the viewport.
/// Content is laid out as `(index + 1) * tab_width` up to the active tab, so
/// active tabs near the start need no scroll and one tab in a wide viewport
/// does not scroll. Zero/negative/non-finite widths yield `0`; the view passes
/// the result as GPUI's negative scroll offset.
pub fn scroll_offset(active_index: usize, tab_width: f32, viewport_width: f32) -> f32 {
    if !tab_width.is_finite()
        || !viewport_width.is_finite()
        || tab_width <= 0.0
        || viewport_width <= 0.0
    {
        return 0.0;
    }
    ((active_index as f32 + 1.0) * tab_width - viewport_width).max(0.0)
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

    fn pinned(mut t: TabSummary) -> TabSummary {
        t.is_pinned = true;
        t
    }

    fn loading(mut t: TabSummary) -> TabSummary {
        t.is_loading = true;
        t
    }

    fn suspended(mut t: TabSummary) -> TabSummary {
        t.is_suspended = true;
        t
    }

    fn protected(mut t: TabSummary) -> TabSummary {
        t.is_dirty_protected = true;
        t
    }

    fn make_rows(tabs: &[TabSummary], active: u64) -> Vec<TabRow> {
        strip_rows(tabs, active, |_| false)
    }

    #[test]
    fn rows_preserve_strip_order_flags_and_active_highlight() {
        let first = pinned(tab(1, "First", "https://first.example/"));
        let second = loading(tab(2, "", "https://second.example/"));
        let third = suspended(tab(3, "Third", "https://third.example/"));
        let rows = make_rows(&[first.clone(), second.clone(), third.clone()], 2);

        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(rows[0].label, "First");
        assert_eq!(rows[0].favicon, "F");
        assert_eq!(rows[0].marker, TabMarker::Pinned);
        assert!(rows[0].is_pinned && rows[0].collapsed && !rows[0].is_active);
        assert_eq!(rows[1].label, "https://second.example/");
        assert_eq!(rows[1].favicon, "S");
        assert_eq!(rows[1].marker, TabMarker::Loading);
        assert!(rows[1].is_active && rows[1].is_loading && !rows[1].collapsed);
        assert_eq!(rows[2].label, "Third");
        assert_eq!(rows[2].favicon, "T");
        assert_eq!(rows[2].marker, TabMarker::Suspended);
        assert!(rows[2].is_suspended && !rows[2].is_active && !rows[2].collapsed);

        // No shell tab matches the active id: nothing is highlighted.
        let none = make_rows(&[first, second], 99);
        assert!(none.iter().all(|r| !r.is_active));
        assert!(make_rows(&[], 1).is_empty());
    }

    // --- Single status marker (S6 / B3) ------------------------------------

    #[test]
    fn marker_glyphs_and_labels_are_distinct_plain_text() {
        let all = [
            TabMarker::Discarded,
            TabMarker::Suspended,
            TabMarker::Loading,
            TabMarker::Protected,
            TabMarker::Pinned,
            TabMarker::None,
        ];
        for (i, marker) in all.iter().enumerate() {
            assert_eq!(marker.glyph().is_empty(), *marker == TabMarker::None);
            assert_eq!(marker.label().is_empty(), *marker == TabMarker::None);
            for other in &all[i + 1..] {
                assert_ne!(marker.glyph(), other.glyph());
                assert_ne!(marker.label(), other.label());
            }
        }
    }

    #[test]
    fn status_marker_prefers_discarded_over_everything() {
        let t = pinned(loading(suspended(protected(tab(
            1,
            "T",
            "https://a.test/",
        )))));
        assert_eq!(status_marker(&t, true), TabMarker::Discarded);
        assert_eq!(status_marker(&t, false), TabMarker::Suspended);
    }

    #[test]
    fn status_marker_prefers_suspended_over_loading_protected_pinned() {
        let t = pinned(loading(protected(suspended(tab(
            1,
            "T",
            "https://a.test/",
        )))));
        assert_eq!(status_marker(&t, false), TabMarker::Suspended);
    }

    #[test]
    fn status_marker_prefers_loading_over_protected_pinned() {
        let t = pinned(loading(protected(tab(1, "T", "https://a.test/"))));
        assert_eq!(status_marker(&t, false), TabMarker::Loading);
    }

    #[test]
    fn status_marker_prefers_protected_over_pinned() {
        let t = pinned(protected(tab(1, "T", "https://a.test/")));
        assert_eq!(status_marker(&t, false), TabMarker::Protected);
    }

    #[test]
    fn status_marker_pinned_when_only_pinned() {
        let t = pinned(tab(1, "T", "https://a.test/"));
        assert_eq!(status_marker(&t, false), TabMarker::Pinned);
    }

    #[test]
    fn status_marker_none_for_plain_tab() {
        let t = tab(1, "T", "https://a.test/");
        assert_eq!(status_marker(&t, false), TabMarker::None);
    }

    #[test]
    fn discarded_tab_never_renders_a_second_marker_prefix() {
        let t = pinned(loading(protected(suspended(tab(
            1,
            "Title",
            "https://a.test/",
        )))));
        let rows = strip_rows(&[t], 1, |_| true);
        let row = &rows[0];
        assert_eq!(row.marker, TabMarker::Discarded);
        assert_eq!(row.marker.label(), "Discarded");
        assert_eq!(row.label, "Title");
        assert!(!row.label.contains("Discarded"));
        assert!(!row.label.contains("Resume"));
        assert!(!row.label.contains('★'));
        assert!(!row.label.contains("Loading"));
        // Mutation proof: if strip_rows appended the discarded state to the
        // label again (old "Discarded · Resume" double marker) this fails.
        assert!(!row.label.starts_with("Discarded"));
        assert!(!row.label.starts_with("Resume"));
    }

    #[test]
    fn label_never_carries_status_prefixes_in_any_state() {
        let states = [
            tab(1, "Plain", "https://a.test/"),
            pinned(tab(2, "Pin", "https://a.test/")),
            loading(tab(3, "Load", "https://a.test/")),
            suspended(tab(4, "Suspend", "https://a.test/")),
            protected(tab(5, "Protect", "https://a.test/")),
        ];
        for t in states {
            let label = tab_label(&t);
            assert!(!label.contains('★'));
            assert!(!label.contains("Loading"));
            assert!(!label.contains("Resume"));
            assert!(!label.contains("Discarded"));
        }
    }

    #[test]
    fn marker_only_uses_discarded_predicate_for_that_tab_id() {
        let tabs = [
            tab(1, "One", "https://one.test/"),
            tab(2, "Two", "https://two.test/"),
        ];
        let rows = strip_rows(&tabs, 1, |id| id == 2);
        assert_eq!(rows[0].marker, TabMarker::None);
        assert_eq!(rows[1].marker, TabMarker::Discarded);
    }

    // --- Stable pinned-first ordering (S6 / B4) ----------------------------

    #[test]
    fn pinned_first_moves_pinned_tabs_ahead_stably() {
        let tabs = [
            tab(1, "one", "https://one.test/"),
            pinned(tab(2, "two", "https://two.test/")),
            tab(3, "three", "https://three.test/"),
            pinned(tab(4, "four", "https://four.test/")),
        ];
        let ids: Vec<u64> = pinned_first(&tabs).iter().map(|t| t.id).collect();
        assert_eq!(ids, [2, 4, 1, 3]);
    }

    #[test]
    fn pinned_first_leaves_input_order_untouched() {
        let tabs = [
            tab(1, "one", "https://one.test/"),
            pinned(tab(2, "two", "https://two.test/")),
        ];
        let before: Vec<u64> = tabs.iter().map(|t| t.id).collect();
        let _ = pinned_first(&tabs);
        let after: Vec<u64> = tabs.iter().map(|t| t.id).collect();
        assert_eq!(before, after);
        assert_eq!(before, [1, 2]);
    }

    #[test]
    fn pinned_first_handles_empty_all_pinned_all_unpinned() {
        assert!(pinned_first(&[]).is_empty());
        let all_pinned = [
            pinned(tab(1, "a", "https://a.test/")),
            pinned(tab(2, "b", "https://b.test/")),
        ];
        assert_eq!(
            pinned_first(&all_pinned)
                .iter()
                .map(|t| t.id)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        let none_pinned = [
            tab(1, "a", "https://a.test/"),
            tab(2, "b", "https://b.test/"),
        ];
        assert_eq!(
            pinned_first(&none_pinned)
                .iter()
                .map(|t| t.id)
                .collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[test]
    fn strip_ids_follow_visible_pinned_first_order() {
        let tabs = [
            tab(10, "a", "https://a.test/"),
            pinned(tab(20, "b", "https://b.test/")),
            tab(30, "c", "https://c.test/"),
            pinned(tab(40, "d", "https://d.test/")),
        ];
        assert_eq!(strip_ids(&tabs), [20, 40, 10, 30]);
        // Shortcuts use the visible order, not raw shell order.
        assert_eq!(nth_tab_id(&strip_ids(&tabs), 1), Some(20));
        assert_eq!(nth_tab_id(&strip_ids(&tabs), 9), Some(30));
        assert_eq!(cycle_tab_id(&strip_ids(&tabs), 20, true), Some(40));
        assert_eq!(cycle_tab_id(&strip_ids(&tabs), 30, true), Some(20));
    }

    #[test]
    fn strip_rows_are_ordered_pinned_first() {
        let tabs = [
            tab(1, "one", "https://one.test/"),
            pinned(tab(2, "two", "https://two.test/")),
            tab(3, "three", "https://three.test/"),
        ];
        let rows = make_rows(&tabs, 1);
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), [2, 1, 3]);
        assert!(rows[0].is_pinned && rows[0].collapsed);
        assert!(!rows[1].is_pinned && !rows[1].collapsed);
        assert!(rows[1].is_active);
        assert!(!rows[2].is_pinned && !rows[2].collapsed);
    }

    #[test]
    fn pinned_rows_collapse_to_favicon_slot_with_title_hidden() {
        let t = pinned(tab(
            5,
            "A very long pinned title",
            "https://Docs.Example/page",
        ));
        let rows = make_rows(&[t], 5);
        assert!(rows[0].collapsed);
        assert!(rows[0].is_pinned);
        assert_eq!(rows[0].favicon, "D");
        // The title is still derived (so the view can offer it via tooltip /
        // accessibility), but collapsed tells the view not to draw it.
        assert_eq!(rows[0].label, "A very long pinned title");
    }

    #[test]
    fn unpinned_rows_never_collapse() {
        let t = loading(tab(5, "Title", "https://example.test/"));
        let rows = make_rows(&[t], 5);
        assert!(!rows[0].collapsed);
        assert!(!rows[0].is_pinned);
    }

    // --- Favicon placeholder glyph (S6) ------------------------------------

    #[test]
    fn favicon_glyph_uses_first_letter_of_host_uppercased() {
        assert_eq!(favicon_glyph("https://example.org/path"), "E");
        assert_eq!(favicon_glyph("http://docs.example.org/"), "D");
        assert_eq!(favicon_glyph("https://a.test"), "A");
        assert_eq!(favicon_glyph("  https://Example.org  "), "E");
    }

    #[test]
    fn favicon_glyph_ignores_scheme_userinfo_path_query_port() {
        assert_eq!(favicon_glyph("https://user:pass@host.example/"), "H");
        assert_eq!(favicon_glyph("https://user@host.example:8443/x"), "H");
        assert_eq!(favicon_glyph("https://example.org?q=z"), "E");
        assert_eq!(favicon_glyph("https://example.org#frag"), "E");
        assert_eq!(favicon_glyph("https://user:pass@example.org/"), "E");
    }

    #[test]
    fn favicon_glyph_handles_idn_hosts_and_non_ascii_first_letter() {
        assert_eq!(favicon_glyph("https://bücher.example/"), "B");
        assert_eq!(favicon_glyph("https://例え.jp/"), "例");
        // No punycode conversion and no network lookup: purely local.
        assert_eq!(favicon_glyph("https://xn--bcher-kva.example/"), "X");
    }

    #[test]
    fn favicon_glyph_handles_ip_and_ipv6_literals() {
        assert_eq!(favicon_glyph("http://127.0.0.1:3000/"), "1");
        assert_eq!(favicon_glyph("http://10.0.0.1/"), "1");
        assert_eq!(favicon_glyph("http://[::1]:8080/"), "1");
        assert_eq!(favicon_glyph("http://[2001:db8::1]/"), "2");
    }

    #[test]
    fn favicon_glyph_falls_back_for_empty_hostless_and_unparseable_urls() {
        for url in [
            "",
            "   ",
            "about:blank",
            "data:text/html,hi",
            "file:///tmp/x",
            "https:///path",
            "https://",
            "https://?q=1",
            "https://[::1/",
            "not a url",
        ] {
            assert_eq!(favicon_glyph(url), "?", "url: {url:?}");
        }
    }

    #[test]
    fn favicon_glyph_skips_non_alphanumeric_host_edges() {
        assert_eq!(favicon_glyph("https://-lead.example/"), "L");
        assert_eq!(favicon_glyph("https://_under.example/"), "U");
        assert_eq!(favicon_glyph("https://.dot.example/"), "D");
    }

    #[test]
    fn favicon_glyph_always_single_character_or_fallback() {
        for url in [
            "https://example.org/",
            "https://bücher.example/",
            "http://127.0.0.1/",
            "about:blank",
            "",
        ] {
            let glyph = favicon_glyph(url);
            assert_eq!(glyph.chars().count(), 1, "url: {url:?} -> {glyph:?}");
            assert!(!glyph.contains("://"));
        }
    }

    // --- Scroll offset math (S6 / B5) --------------------------------------

    #[test]
    fn scroll_offset_is_zero_when_active_tab_fits_viewport() {
        assert_eq!(scroll_offset(0, 100.0, 500.0), 0.0);
        assert_eq!(scroll_offset(1, 100.0, 500.0), 0.0);
        // Exactly fills viewport: no scroll.
        assert_eq!(scroll_offset(4, 100.0, 500.0), 0.0);
        // One tab in a wide viewport never scrolls.
        assert_eq!(scroll_offset(0, 100.0, 1920.0), 0.0);
        assert_eq!(scroll_offset(0, 180.0, 180.0), 0.0);
    }

    #[test]
    fn scroll_offset_reveals_active_tab_right_edge() {
        // 3rd tab (index 2) ends at 300; viewport 200 => scroll 100.
        assert_eq!(scroll_offset(2, 100.0, 200.0), 100.0);
        assert_eq!(scroll_offset(4, 100.0, 350.0), 150.0);
        // Classic off-by-one around the boundary.
        assert_eq!(scroll_offset(2, 100.0, 300.0), 0.0);
        assert_eq!(scroll_offset(2, 100.0, 299.0), 1.0);
    }

    #[test]
    fn scroll_offset_grows_monotonically_with_active_index() {
        let mut prev = -1.0f32;
        for index in 0..10 {
            let offset = scroll_offset(index, 120.0, 250.0);
            assert!(offset >= 0.0);
            assert!(offset >= prev);
            prev = offset;
        }
    }

    #[test]
    fn scroll_offset_is_non_negative_even_when_viewport_is_huge() {
        for viewport in [1.0, 50.0, 500.0, 10_000.0] {
            for index in 0..5 {
                assert!(scroll_offset(index, 80.0, viewport) >= 0.0);
            }
        }
    }

    #[test]
    fn scroll_offset_handles_invalid_dimensions_safely() {
        for tab_width in [
            0.0,
            -1.0,
            -100.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert_eq!(
                scroll_offset(3, tab_width, 200.0),
                0.0,
                "tab_width {tab_width}"
            );
        }
        for viewport in [
            0.0,
            -1.0,
            -200.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            assert_eq!(
                scroll_offset(3, 100.0, viewport),
                0.0,
                "viewport {viewport}"
            );
        }
        assert_eq!(scroll_offset(0, 0.0, 0.0), 0.0);
    }

    #[test]
    fn scroll_offset_is_finite_for_finite_inputs() {
        for index in [0usize, 1, 7, 100] {
            for width in [1.0f32, 37.5, 180.0] {
                for viewport in [1.0f32, 640.0, 1280.0] {
                    assert!(scroll_offset(index, width, viewport).is_finite());
                }
            }
        }
    }

    // --- Title elision edge cases (S6) -------------------------------------

    #[test]
    fn title_elision_keeps_titles_at_or_below_limit_intact() {
        // A blank title falls back to the URL rather than rendering an empty cell.
        assert_eq!(
            tab_label(&tab(1, "", "https://url.test/")),
            "https://url.test/"
        );
        for len in [1usize, 2, STRIP_TITLE_CHARS - 1, STRIP_TITLE_CHARS] {
            let title = "a".repeat(len);
            assert_eq!(tab_label(&tab(1, &title, "https://url.test/")), title);
        }
    }

    #[test]
    fn title_elision_adds_exactly_one_ellipsis_past_limit() {
        let title = "a".repeat(STRIP_TITLE_CHARS + 1);
        let label = tab_label(&tab(1, &title, ""));
        assert_eq!(label.chars().count(), STRIP_TITLE_CHARS + 1);
        assert_eq!(label.chars().filter(|&c| c == '…').count(), 1);
        assert!(label.ends_with('…'));
    }

    // --- Two mutation proofs ------------------------------------------------

    #[test]
    fn mutation_proof_marker_priority_is_strict() {
        // Mutation proof: if the priority chain were reordered (e.g. Pinned
        // checked before Loading, or Discarded ignored) this expectation fails;
        // the old double-marker bug reused a prefix instead of one enum.
        let t = pinned(loading(protected(suspended(tab(
            1,
            "T",
            "https://a.test/",
        )))));
        assert_eq!(status_marker(&t, true), TabMarker::Discarded);
        assert_eq!(status_marker(&t, false), TabMarker::Suspended);
        assert_eq!(
            status_marker(
                &loading(pinned(protected(tab(2, "T", "https://a.test/")))),
                false
            ),
            TabMarker::Loading
        );
        assert_eq!(
            status_marker(&pinned(protected(tab(3, "T", "https://a.test/"))), false),
            TabMarker::Protected
        );
    }

    #[test]
    fn mutation_proof_pinned_first_ordering_and_scroll() {
        // Mutation proof: if pinned_first sorted by id or skipped stability,
        // or if scroll_offset omitted the max(0) clamp, these fail.
        let tabs = [
            tab(1, "a", "https://a.test/"),
            pinned(tab(4, "d", "https://d.test/")),
            pinned(tab(3, "c", "https://c.test/")),
            tab(2, "b", "https://b.test/"),
        ];
        assert_eq!(strip_ids(&tabs), [4, 3, 1, 2]);
        assert_eq!(scroll_offset(0, 100.0, 500.0), 0.0);
        assert_eq!(scroll_offset(2, 100.0, 200.0), 100.0);
    }
}
