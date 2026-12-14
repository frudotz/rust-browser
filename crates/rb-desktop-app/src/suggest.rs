//! Deterministic, allocation-frugal omnibox suggestion ranking.
//!
//! Pure logic: given a query, bookmarks and history, produce at most `limit`
//! URL suggestions. Bookmarks always outrank history, history is ordered by
//! visit frequency and recency, and only `http`/`https` URLs are suggested.

use std::collections::HashSet;

use rb_storage::bookmarks::Bookmark;
use rb_storage::history::Visit;

/// Query characters considered; longer queries are truncated on a char boundary.
pub const MAX_QUERY_CHARS: usize = 256;
/// Characters of an item's URL/title that are lowercased for matching.
pub const MAX_ITEM_CHARS: usize = 2048;
/// Total bookmarks + history entries inspected per call.
pub const MAX_SCAN_ITEMS: usize = 50_000;
/// Largest returned suggestion list.
pub const MAX_SUGGESTIONS: usize = 8;

/// Why a URL was suggested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuggestionKind {
    Bookmark,
    History,
}

/// One ranked omnibox suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub url: String,
    pub title: String,
    pub kind: SuggestionKind,
}

/// Suggest `url`/`title` pairs matching `query`.
///
/// Matching is case-insensitive substring matching on the (bounded) URL and
/// title. Bookmarks come first in input order, then history by visit count,
/// last visit and URL. Duplicate URLs are collapsed, preferring the bookmark.
pub fn suggest(
    query: &str,
    bookmarks: &[Bookmark],
    history: &[Visit],
    limit: usize,
) -> Vec<Suggestion> {
    if limit == 0 {
        return Vec::new();
    }
    let limit = limit.min(MAX_SUGGESTIONS);

    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let bounded = truncate_chars(trimmed, MAX_QUERY_CHARS);
    let needle: Vec<char> = bounded.chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return Vec::new();
    }

    let mut results: Vec<Suggestion> = Vec::with_capacity(limit);
    let mut seen: HashSet<&str> = HashSet::with_capacity(limit * 2);
    let mut scanned = 0usize;

    for bookmark in bookmarks {
        if scanned >= MAX_SCAN_ITEMS || results.len() >= limit {
            break;
        }
        scanned += 1;
        if !is_web_url(&bookmark.url) || !matches(&needle, &bookmark.url, &bookmark.title) {
            continue;
        }
        if seen.insert(bookmark.url.as_str()) {
            results.push(Suggestion {
                url: bookmark.url.clone(),
                title: bookmark.title.clone(),
                kind: SuggestionKind::Bookmark,
            });
        }
    }

    if results.len() < limit && scanned < MAX_SCAN_ITEMS {
        let mut ranked: Vec<&Visit> = history.iter().collect();
        ranked.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then_with(|| b.last_visit.cmp(&a.last_visit))
                .then_with(|| a.url.cmp(&b.url))
        });

        for visit in ranked {
            if scanned >= MAX_SCAN_ITEMS || results.len() >= limit {
                break;
            }
            scanned += 1;
            if !is_web_url(&visit.url) || !matches(&needle, &visit.url, &visit.title) {
                continue;
            }
            if seen.insert(visit.url.as_str()) {
                results.push(Suggestion {
                    url: visit.url.clone(),
                    title: visit.title.clone(),
                    kind: SuggestionKind::History,
                });
            }
        }
    }

    results
}

/// Truncate `s` to at most `max_chars` scalar values without splitting a char.
fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Case-insensitive substring test over a pre-lowered needle.
fn matches(needle: &[char], url: &str, title: &str) -> bool {
    contains_lower(url, needle) || contains_lower(title, needle)
}

fn contains_lower(haystack: &str, needle: &[char]) -> bool {
    let mut window: Vec<char> = Vec::with_capacity(needle.len());
    for c in lower_chars(haystack, MAX_ITEM_CHARS) {
        if window.len() == needle.len() {
            window.remove(0);
        }
        window.push(c);
        if window.len() == needle.len() && window == needle {
            return true;
        }
    }
    false
}

/// Lowercased chars of the first `max_chars` chars of `s`, no allocation.
fn lower_chars(s: &str, max_chars: usize) -> impl Iterator<Item = char> + '_ {
    s.char_indices()
        .take(max_chars)
        .flat_map(|(_, c)| c.to_lowercase())
}

/// Only `http`/`https` URLs are eligible.
fn is_web_url(url: &str) -> bool {
    match url.find("://") {
        Some(idx) => {
            let scheme = &url[..idx];
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bookmark(url: &str, title: &str) -> Bookmark {
        Bookmark {
            id: 1,
            url: url.to_string(),
            title: title.to_string(),
            folder: String::new(),
        }
    }

    fn visit(url: &str, title: &str, visit_count: u64, last_visit: i64) -> Visit {
        Visit {
            url: url.to_string(),
            title: title.to_string(),
            visit_count,
            first_visit: 0,
            last_visit,
        }
    }

    #[test]
    fn empty_query_yields_nothing() {
        let b = [bookmark("https://a.example", "A")];
        assert!(suggest("", &b, &[], 8).is_empty());
    }

    #[test]
    fn whitespace_query_yields_nothing() {
        let b = [bookmark("https://a.example", "A")];
        assert!(suggest("   \t\n ", &b, &[], 8).is_empty());
    }

    #[test]
    fn query_is_trimmed_before_matching() {
        let b = [bookmark("https://a.example", "Example")];
        let out = suggest("  example  ", &b, &[], 8);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn matches_url_case_insensitively() {
        let b = [bookmark("https://Example.COM/Path", "T")];
        assert_eq!(suggest("example.com", &b, &[], 8).len(), 1);
    }

    #[test]
    fn matches_title_case_insensitively() {
        let b = [bookmark("https://a.example", "Rust Browser")];
        assert_eq!(suggest("RUST brows", &b, &[], 8).len(), 1);
    }

    #[test]
    fn no_match_yields_nothing() {
        let b = [bookmark("https://a.example", "A")];
        assert!(suggest("zzz", &b, &[], 8).is_empty());
    }

    #[test]
    fn unicode_query_matches_multibyte_title() {
        let b = [bookmark("https://a.example", "Grün Ångström")];
        assert_eq!(suggest("GRÜN", &b, &[], 8).len(), 1);
        assert_eq!(suggest("ångström", &b, &[], 8).len(), 1);
    }

    #[test]
    fn unicode_case_folding_matches_uppercase_item() {
        let b = [bookmark("https://a.example", "ÇA VA")];
        assert_eq!(suggest("ça", &b, &[], 8).len(), 1);
    }

    #[test]
    fn query_truncation_is_char_boundary_safe() {
        // 300 multibyte chars: truncation at 256 must not panic.
        let long = "é".repeat(300);
        let b = [bookmark("https://a.example", "é")];
        let out = suggest(&long, &b, &[], 8);
        assert!(out.is_empty(), "256-char query cannot match a 1-char title");
    }

    #[test]
    fn query_beyond_256_chars_ignores_tail() {
        let mut q = "a".repeat(256);
        q.push_str("ZZZZ");
        let title = "a".repeat(256);
        let b = [bookmark("https://a.test", &title)];
        assert_eq!(suggest(&q, &b, &[], 8).len(), 1);
    }

    #[test]
    fn items_only_lowercase_first_2048_chars() {
        let mut title = "x".repeat(2048);
        title.push_str("NEEDLE");
        let b = [bookmark("https://a.example", &title)];
        assert!(suggest("needle", &b, &[], 8).is_empty());
    }

    #[test]
    fn long_item_prefix_still_matches() {
        let mut title = "x".repeat(2000);
        title.push_str("needle");
        let b = [bookmark("https://a.example", &title)];
        assert_eq!(suggest("needle", &b, &[], 8).len(), 1);
    }

    #[test]
    fn bookmarks_rank_before_history() {
        let b = [bookmark("https://bm.example", "match")];
        let h = [visit("https://hist.test", "match", 99, 100)];
        let out = suggest("match", &b, &h, 8);
        assert_eq!(out[0].kind, SuggestionKind::Bookmark);
        assert_eq!(out[1].kind, SuggestionKind::History);
    }

    #[test]
    fn bookmarks_keep_input_order() {
        let b = [
            bookmark("https://one.example", "m"),
            bookmark("https://two.example", "m"),
        ];
        let out = suggest("m", &b, &[], 8);
        assert_eq!(out[0].url, "https://one.example");
        assert_eq!(out[1].url, "https://two.example");
    }

    #[test]
    fn history_ordered_by_visit_count_desc() {
        let h = [
            visit("https://low.example", "m", 1, 10),
            visit("https://high.example", "m", 9, 5),
        ];
        let out = suggest("m", &[], &h, 8);
        assert_eq!(out[0].url, "https://high.example");
    }

    #[test]
    fn history_ties_break_on_last_visit_desc() {
        let h = [
            visit("https://old.example", "m", 5, 1),
            visit("https://new.example", "m", 5, 9),
        ];
        let out = suggest("m", &[], &h, 8);
        assert_eq!(out[0].url, "https://new.example");
    }

    #[test]
    fn history_ties_break_on_url_asc() {
        let h = [
            visit("https://b.example", "m", 5, 9),
            visit("https://a.example", "m", 5, 9),
        ];
        let out = suggest("m", &[], &h, 8);
        assert_eq!(out[0].url, "https://a.example");
        assert_eq!(out[1].url, "https://b.example");
    }

    #[test]
    fn dedupe_keeps_bookmark_over_history() {
        let b = [bookmark("https://dup.example", "bm")];
        let h = [visit("https://dup.example", "hist", 50, 50)];
        let out = suggest("dup", &b, &h, 8);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, SuggestionKind::Bookmark);
        assert_eq!(out[0].title, "bm");
    }

    #[test]
    fn dedupe_within_bookmarks_keeps_first() {
        let b = [
            bookmark("https://dup.example", "first"),
            bookmark("https://dup.example", "second"),
        ];
        let out = suggest("dup", &b, &[], 8);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "first");
    }

    #[test]
    fn dedupe_within_history_keeps_best_ranked() {
        let h = [
            visit("https://dup.example", "few", 1, 1),
            visit("https://dup.example", "many", 9, 9),
        ];
        let out = suggest("dup", &[], &h, 8);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "many");
    }

    #[test]
    fn non_http_schemes_are_skipped() {
        let b = [
            bookmark("javascript:alert(1)", "match"),
            bookmark("file:///tmp/match", "match"),
            bookmark("ftp://match.example", "match"),
            bookmark("about:match", "match"),
            bookmark("data:text/html,match", "match"),
            bookmark("https://ok.example", "match"),
        ];
        let out = suggest("match", &b, &[], 8);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].url, "https://ok.example");
    }

    #[test]
    fn scheme_check_is_case_insensitive() {
        let b = [bookmark("HTTPS://ok.example", "m")];
        assert_eq!(suggest("m", &b, &[], 8).len(), 1);
    }

    #[test]
    fn limit_zero_yields_nothing() {
        let b = [bookmark("https://a.example", "m")];
        assert!(suggest("m", &b, &[], 0).is_empty());
    }

    #[test]
    fn limit_one_yields_one() {
        let b = [
            bookmark("https://a.example", "m"),
            bookmark("https://b.example", "m"),
        ];
        assert_eq!(suggest("m", &b, &[], 1).len(), 1);
    }

    #[test]
    fn limit_above_eight_is_clamped() {
        let mut b = Vec::new();
        for i in 0..20 {
            b.push(bookmark(&format!("https://h{i}.example"), "m"));
        }
        assert_eq!(suggest("m", &b, &[], 100).len(), MAX_SUGGESTIONS);
    }

    #[test]
    fn scan_cap_bounds_total_items() {
        // 50_000 non-matching bookmarks must be fully scanned, and the first
        // history entry sits past the cap so it is never reached.
        let mut b = Vec::new();
        for i in 0..MAX_SCAN_ITEMS {
            b.push(bookmark(&format!("https://nope{i}.test"), "nope"));
        }
        let h = [visit("https://match.test", "needle", 1, 1)];
        assert!(suggest("needle", &b, &h, 8).is_empty());
    }

    #[test]
    fn scan_cap_still_finds_early_match() {
        let mut b = Vec::new();
        for i in 0..MAX_SCAN_ITEMS {
            b.push(bookmark(&format!("https://nope{i}.test"), "nope"));
        }
        b[0] = bookmark("https://match.test", "needle");
        let out = suggest("needle", &b, &[], 8);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn huge_inputs_stay_bounded_and_deterministic() {
        let mut h = Vec::new();
        for i in 0..10_000u64 {
            h.push(visit(
                &format!("https://h{i}.example"),
                "match",
                i,
                i as i64,
            ));
        }
        let first = suggest("match", &[], &h, 8);
        let second = suggest("match", &[], &h, 8);
        assert_eq!(first, second);
        assert_eq!(first.len(), 8);
        assert_eq!(first[0].url, "https://h9999.example");
    }

    #[test]
    fn empty_inputs_yield_nothing() {
        assert!(suggest("anything", &[], &[], 8).is_empty());
    }

    #[test]
    fn result_titles_and_kinds_are_preserved() {
        let b = [bookmark("https://a.example/x", "Title X")];
        let out = suggest("x", &b, &[], 8);
        assert_eq!(out[0].url, "https://a.example/x");
        assert_eq!(out[0].title, "Title X");
        assert_eq!(out[0].kind, SuggestionKind::Bookmark);
    }

    // Mutation proof: swapping the history rank order (visit_count ascending)
    // makes this fail, because the most-visited URL is asserted first.
    #[test]
    fn mutation_proof_history_rank_order() {
        let h = [
            visit("https://rare.example", "m", 1, 100),
            visit("https://often.example", "m", 7, 1),
        ];
        let out = suggest("m", &[], &h, 8);
        assert_eq!(out[0].url, "https://often.example");
    }

    // Mutation proof: removing the scheme filter makes this fail, because
    // best-ranked history entry is a `javascript:` URL.
    #[test]
    fn mutation_proof_scheme_filter_matters() {
        let h = [
            visit("javascript:alert(1)", "match", 1_000, 1_000),
            visit("https://safe.example", "match", 1, 1),
        ];
        let out = suggest("match", &[], &h, 8);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].url, "https://safe.example");
    }
}
