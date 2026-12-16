//! Unread counts that web apps put in their titles, like "(3) Inbox",
//! "Inbox (3) - Gmail" or "Slack | 5 new". Pinned tabs and favorites show
//! the count as a badge, as Arc does, while their page is loaded.

use gpui::{div, prelude::*, px, rgba, AnyElement, App, SharedString};

use super::{BrowserWindow, Tab};
use crate::style::colors;

/// The most a badge spells out.
const MOST_SHOWN: u32 = 99;

/// The unread count in a page's title, if it has one.
///
/// Read from a leading "(N)" or "[N]", a "(N)" right after the title's first
/// words (before any " - " or " | "), or an "N new" after a separator. Zero
/// is no count. A four-digit number from 1900 to 2099 reads as a year, so
/// "Report (2024)" has none; so does anything over a million, which no inbox
/// counts to. Thousands may have commas, as Gmail writes them.
pub(super) fn unread_count(title: &str) -> Option<u32> {
    let title = title.trim();
    let found = leading(title)
        .or_else(|| after_first_words(title))
        .or_else(|| new_after_separator(title))?;
    let looks_like_year = found.digits == 4 && (1900..=2099).contains(&found.value);
    (found.value > 0 && found.value <= 1_000_000 && !looks_like_year).then_some(found.value)
}

/// What a badge says: the count, or "99+" past that.
pub(super) fn badge_text(count: u32) -> String {
    if count > MOST_SHOWN {
        format!("{MOST_SHOWN}+")
    } else {
        count.to_string()
    }
}

struct Number {
    value: u32,
    /// How many digits it was written with, commas left out.
    digits: usize,
}

/// A whole number, perhaps with thousands commas, and nothing else.
fn number(text: &str) -> Option<Number> {
    let digits: String = text.chars().filter(|c| *c != ',').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) || text.starts_with(',') {
        return None;
    }
    Some(Number {
        value: digits.parse().ok()?,
        digits: digits.len(),
    })
}

/// "(N) Inbox" or "[N] Inbox".
fn leading(title: &str) -> Option<Number> {
    let close = match title.chars().next()? {
        '(' => ')',
        '[' => ']',
        _ => return None,
    };
    let end = title.find(close)?;
    let rest = &title[end + 1..];
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    number(&title[1..end])
}

/// Where the title's first group of words ends.
fn first_group(title: &str) -> &str {
    let end = [" - ", " | ", " – ", " — ", " · ", ": "]
        .iter()
        .filter_map(|separator| title.find(separator))
        .min()
        .unwrap_or(title.len());
    &title[..end]
}

/// "Inbox (3) - Gmail": the first "(" in the first group of words, with
/// words before it.
fn after_first_words(title: &str) -> Option<Number> {
    let group = first_group(title);
    let open = group.find('(')?;
    if group[..open].trim().is_empty() {
        return None;
    }
    let close = open + group[open..].find(')')?;
    number(&group[open + 1..close])
}

/// "Slack | 5 new".
fn new_after_separator(title: &str) -> Option<Number> {
    let rest = title.get(first_group(title).len()..)?;
    let rest = rest.trim_start_matches([' ', '-', '|', '–', '—', '·', ':']);
    let (count, after) = rest.split_once(' ')?;
    let word = after.split_whitespace().next()?;
    (word.eq_ignore_ascii_case("new")).then_some(())?;
    number(count)
}

impl BrowserWindow {
    /// The unread count on a pinned tab or favorite. It comes from the page's
    /// own title, so a renamed tab still shows it.
    pub(super) fn render_unread_badge(&self, tab: &Tab, cx: &App) -> Option<AnyElement> {
        // A sleeping tab's title is the one it had when it went to sleep, so
        // its count would be out of date.
        if !tab.pinned || tab.webview.is_none() {
            return None;
        }
        let count = unread_count(&tab.title(cx))?;
        Some(
            div()
                .flex_shrink_0()
                .min_w(px(16.))
                .h(px(16.))
                .px(px(4.))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(rgba(colors().accent))
                .text_color(rgba(colors().on_accent))
                .text_size(px(10.))
                .child(SharedString::from(badge_text(count)))
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_count_is_read() {
        assert_eq!(unread_count("(3) Inbox"), Some(3));
        assert_eq!(unread_count("[12] Chat"), Some(12));
        assert_eq!(unread_count("(1,234) Inbox - Gmail"), Some(1234));
    }

    #[test]
    fn a_count_after_the_first_words_is_read() {
        assert_eq!(unread_count("Inbox (3) - Gmail"), Some(3));
        assert_eq!(unread_count("Inbox (7)"), Some(7));
    }

    #[test]
    fn so_is_one_said_in_words_after_a_separator() {
        assert_eq!(unread_count("Slack | 5 new"), Some(5));
        assert_eq!(unread_count("Slack | 5 new messages"), Some(5));
        assert_eq!(unread_count("Slack | 5 people"), None);
    }

    #[test]
    fn a_number_further_on_is_part_of_the_title() {
        assert_eq!(unread_count("Gmail - Inbox (3)"), None);
        assert_eq!(unread_count("Top 10 films"), None);
        assert_eq!(unread_count("(3)Inbox"), None);
    }

    #[test]
    fn zero_years_and_nonsense_are_not_counts() {
        assert_eq!(unread_count("(0) Inbox"), None);
        assert_eq!(unread_count("Report (2024) - Docs"), None);
        assert_eq!(unread_count("(2024) Inbox"), None);
        assert_eq!(unread_count("(99999999) Inbox"), None);
        assert_eq!(unread_count("(a) Inbox"), None);
        assert_eq!(unread_count("() Inbox"), None);
        assert_eq!(unread_count(""), None);
    }

    #[test]
    fn a_big_count_is_cut_short() {
        assert_eq!(badge_text(5), "5");
        assert_eq!(badge_text(99), "99");
        assert_eq!(badge_text(100), "99+");
    }
}
