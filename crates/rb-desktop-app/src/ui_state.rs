use rb_desktop::shell::{Locale, QuarantinePrompt};
use rb_extensions::manifest::ExtensionManifest;
use rb_extensions::registry::{InstallState, InstalledExtension};
use serde::Serialize;

use rb_storage::session::MAX_TAB_URL_BYTES;
use url::Url;

pub const BLANK: &str = "about:blank";
pub const BLOCKED: &str = "Navigation blocked. Enter an HTTP or HTTPS URL, or about:blank.";

/// Never turn a malformed URL or a rejected scheme into a search request.
pub fn normalize_address(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_TAB_URL_BYTES || raw.chars().any(char::is_control) {
        return Err(BLOCKED);
    }
    let input = raw.trim();
    if input == BLANK {
        return Ok(input.into());
    }
    let (scheme, rest) = input.split_once("://").ok_or(BLOCKED)?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || rest.starts_with('/')
        || input.contains('\\')
        || input.chars().any(char::is_whitespace)
        || rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .contains('@')
    {
        return Err(BLOCKED);
    }
    let url = Url::parse(input).map_err(|_| BLOCKED)?;
    if url.host().is_none() || url.as_str().len() > MAX_TAB_URL_BYTES {
        return Err(BLOCKED);
    }
    Ok(url.into())
}

#[test]
fn address_policy() {
    assert_eq!(
        normalize_address(" HTTPS://Example.COM ").unwrap(),
        "https://example.com/"
    );
    for invalid in [
        "javascript:alert(1)",
        "data:,x",
        "file:///etc",
        "\nhttps://example.org",
        "https://user@example.org",
        "http:///bad",
        "search terms",
        &format!("https://a/{}", "a".repeat(MAX_TAB_URL_BYTES)),
    ] {
        assert_eq!(normalize_address(invalid), Err(BLOCKED));
    }
}

/// Editing keys the omnibox owns. Everything else stays with the global
/// shortcut handler (tab/window/quit) or is ignored.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditKey {
    SelectAll,
    Paste,
    Backspace,
    Delete,
    Left,
    Right,
    Home,
    End,
    None,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn edit_key(platform: bool, key: &str) -> EditKey {
    match (platform, key) {
        (true, "a") => EditKey::SelectAll,
        (true, "v") => EditKey::Paste,
        (false, "backspace") => EditKey::Backspace,
        (false, "delete") => EditKey::Delete,
        (false, "left") => EditKey::Left,
        (false, "right") => EditKey::Right,
        (false, "home") => EditKey::Home,
        (false, "end") => EditKey::End,
        _ => EditKey::None,
    }
}

/// A rendered piece of the address field. The caret is a separate span so the
/// view can draw it without splitting user text.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditSpan {
    Caret,
    Text { text: String, selected: bool },
}

/// Pure, deterministic omnibox editing state. All offsets are byte offsets that
/// stay on UTF-8 char boundaries; the view only draws what this reports.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Default)]
pub struct AddressEdit {
    text: String,
    cursor: usize,
    anchor: Option<usize>,
    rejected: bool,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl AddressEdit {
    /// Focus the address bar and place the caret at the end without selecting.
    pub fn caret_at_end(text: String) -> Self {
        let cursor = text.len();
        Self {
            text,
            cursor,
            anchor: None,
            rejected: false,
        }
    }

    /// Focus (or Cmd-L) and select the whole address.
    pub fn select_all(text: String) -> Self {
        let cursor = text.len();
        Self {
            text,
            cursor,
            anchor: Some(0),
            rejected: false,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn selection(&self) -> Option<(usize, usize)> {
        self.anchor
            .and_then(|anchor| match anchor.cmp(&self.cursor) {
                std::cmp::Ordering::Less => Some((anchor, self.cursor)),
                std::cmp::Ordering::Greater => Some((self.cursor, anchor)),
                std::cmp::Ordering::Equal => None,
            })
    }

    pub fn select_all_now(&mut self) {
        self.anchor = Some(0);
        self.cursor = self.text.len();
    }

    pub fn move_left(&mut self) {
        self.cursor = match self.selection() {
            Some((start, _)) => start,
            None => prev_boundary(&self.text, self.cursor),
        };
        self.anchor = None;
    }

    pub fn move_right(&mut self) {
        self.cursor = match self.selection() {
            Some((_, end)) => end,
            None => next_boundary(&self.text, self.cursor),
        };
        self.anchor = None;
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
        self.anchor = None;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.text.len();
        self.anchor = None;
    }

    pub fn backspace(&mut self) {
        let (start, end) = self
            .selection()
            .unwrap_or_else(|| (prev_boundary(&self.text, self.cursor), self.cursor));
        self.replace(start, end, "");
    }

    pub fn delete_forward(&mut self) {
        let (start, end) = self
            .selection()
            .unwrap_or_else(|| (self.cursor, next_boundary(&self.text, self.cursor)));
        self.replace(start, end, "");
    }

    /// Reject the entire edit rather than navigating to a modified address.
    pub fn insert(&mut self, input: &str) {
        if input.is_empty() {
            return;
        }
        let (start, end) = self.selection().unwrap_or((self.cursor, self.cursor));
        let retained = self.text.len() - (end - start);
        if input.len() > MAX_ADDRESS_INPUT_BYTES.saturating_sub(retained)
            || input.chars().any(char::is_control)
        {
            self.rejected = true;
            return;
        }
        self.replace(start, end, input);
    }

    #[cfg(all(feature = "gpui-window", target_os = "macos"))]
    pub(crate) fn paste(&mut self, item: Option<&gpui::ClipboardItem>) {
        // ClipboardItem::text can synthesize text from non-text entries.
        match item.map(gpui::ClipboardItem::entries) {
            Some([gpui::ClipboardEntry::String(value)]) if !value.text().is_empty() => {
                self.insert(value.text());
            }
            _ => self.rejected = true,
        }
    }

    pub fn submission(&self) -> Result<&str, &'static str> {
        if self.rejected {
            Err("Input rejected. Edit the address or press Escape before navigating.")
        } else {
            Ok(self.text())
        }
    }

    fn replace(&mut self, start: usize, end: usize, replacement: &str) {
        if start == end && replacement.is_empty() {
            return;
        }
        self.text.replace_range(start..end, replacement);
        self.cursor = start + replacement.len();
        self.anchor = None;
        self.rejected = false;
    }

    /// Split the field into selected/unselected text with one caret span.
    pub fn spans(&self) -> Vec<EditSpan> {
        let selection = self.selection();
        let mut spans = Vec::new();
        let mut buffer = String::new();
        let mut buffer_selected = false;

        let flush = |spans: &mut Vec<EditSpan>, buffer: &mut String, selected: bool| {
            if !buffer.is_empty() {
                spans.push(EditSpan::Text {
                    text: std::mem::take(buffer),
                    selected,
                });
            }
        };

        for (index, ch) in self.text.char_indices() {
            if index == self.cursor {
                flush(&mut spans, &mut buffer, buffer_selected);
                spans.push(EditSpan::Caret);
            }
            let selected = selection.is_some_and(|(start, end)| index >= start && index < end);
            if selected != buffer_selected {
                flush(&mut spans, &mut buffer, buffer_selected);
                buffer_selected = selected;
            }
            buffer.push(ch);
        }
        flush(&mut spans, &mut buffer, buffer_selected);
        if self.cursor == self.text.len() {
            spans.push(EditSpan::Caret);
        }
        spans
    }
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub const MAX_ADDRESS_INPUT_BYTES: usize = MAX_TAB_URL_BYTES;

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn floor_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn prev_boundary(text: &str, index: usize) -> usize {
    let index = floor_boundary(text, index);
    text[..index]
        .char_indices()
        .next_back()
        .map(|(index, _)| index)
        .unwrap_or(0)
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn next_boundary(text: &str, index: usize) -> usize {
    let index = floor_boundary(text, index);
    text[index..]
        .chars()
        .next()
        .map(|ch| index + ch.len_utf8())
        .unwrap_or(text.len())
}
#[derive(Serialize)]
pub struct ExtensionRow<'a> {
    pub id: &'a str,
    pub status: &'static str,
    pub digest: &'a str,
    pub requested: &'a ExtensionManifest,
    pub additions: Vec<String>,
}

impl<'a> From<&'a InstalledExtension> for ExtensionRow<'a> {
    fn from(e: &'a InstalledExtension) -> Self {
        let (status, digest, requested) = match &e.state {
            InstallState::Active => ("approved", &e.sha256_digest, &e.manifest),
            InstallState::Blocked => ("blocked", &e.sha256_digest, &e.manifest),
            InstallState::QuarantinedPendingHumanApproval(q) => {
                ("quarantined", &q.staged_digest, &q.staged_manifest)
            }
        };
        Self {
            id: &e.id,
            status,
            digest,
            requested,
            additions: QuarantinePrompt::from_installed(e, Locale::En)
                .map(|p| p.added_items)
                .unwrap_or_default(),
        }
    }
}

/// Transient UI intent only. The registry independently verifies the staged bytes.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Default)]
pub(crate) struct ApprovalIntent(Option<(String, String)>);

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl ApprovalIntent {
    pub fn begin(&mut self, id: &str, digest: &str) {
        self.0 = Some((id.into(), digest.into()));
    }

    pub fn matches(&self, id: &str, digest: &str) -> bool {
        self.0
            .as_ref()
            .is_some_and(|(extension, hash)| extension == id && hash == digest)
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }

    pub fn consume(&mut self, id: &str, digest: &str) -> bool {
        let valid = self.matches(id, digest);
        self.clear();
        valid
    }
}

#[test]
fn confirmation_is_cancelable_single_use_and_version_bound() {
    let mut intent = ApprovalIntent::default();
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    assert!(!intent.consume("b", "1"));
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    assert!(!intent.consume("a", "2"));
    intent.begin("a", "1");
    intent.clear();
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    intent.begin("b", "2");
    assert!(!intent.matches("a", "1"));
    assert!(intent.consume("b", "2"));
    assert!(!intent.consume("b", "2"));
}

#[test]
fn address_focus_selects_all_but_click_only_places_caret() {
    let focused = AddressEdit::select_all("https://example.org/".into());
    assert_eq!(focused.selection(), Some((0, 20)));
    assert_eq!(focused.cursor(), 20);

    let clicked = AddressEdit::caret_at_end("https://example.org/".into());
    assert_eq!(clicked.selection(), None);
    assert_eq!(clicked.cursor(), 20);
}

#[test]
fn typed_text_replaces_the_selection() {
    let mut edit = AddressEdit::select_all("https://old.example/".into());
    edit.insert("https://new.example/東");
    assert_eq!(edit.text(), "https://new.example/東");
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), edit.text().len());
    assert!(edit.text().is_char_boundary(edit.cursor()));
}

#[test]
fn rejected_paste_preserves_selection_and_blocks_stale_submission() {
    let mut edit = AddressEdit::select_all("https://old.example/".into());
    let selected = edit.selection();
    for invalid in ["https://exa\nmple.org", "https://example.org/\t", "\r\n"] {
        edit.insert(invalid);
        assert_eq!(edit.text(), "https://old.example/");
        assert_eq!(edit.selection(), selected);
        assert!(edit.submission().is_err());
    }
    edit.insert("https://example.org/東");
    assert_eq!(edit.submission(), Ok("https://example.org/東"));
}

#[test]
fn arrows_and_home_end_stay_on_char_boundaries() {
    let mut edit = AddressEdit::caret_at_end("aé東".into());
    assert_eq!(edit.cursor(), 6);
    edit.move_left();
    assert_eq!(edit.cursor(), 3);
    assert!(edit.text().is_char_boundary(edit.cursor()));
    edit.move_left();
    assert_eq!(edit.cursor(), 1);
    edit.move_left();
    assert_eq!(edit.cursor(), 0);
    edit.move_left();
    assert_eq!(edit.cursor(), 0);
    edit.move_right();
    assert_eq!(edit.cursor(), 1);
    edit.move_right();
    assert_eq!(edit.cursor(), 3);
    edit.move_end();
    assert_eq!(edit.cursor(), 6);
    edit.move_right();
    assert_eq!(edit.cursor(), 6);
    edit.move_home();
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn backspace_and_delete_remove_whole_characters() {
    let mut edit = AddressEdit::caret_at_end("aé東".into());
    edit.backspace();
    assert_eq!(edit.text(), "aé");
    edit.delete_forward();
    assert_eq!(edit.text(), "aé");
    edit.move_home();
    edit.delete_forward();
    assert_eq!(edit.text(), "é");
    edit.backspace();
    assert_eq!(edit.text(), "é");
}

#[test]
fn backspace_deletes_a_selection_instead_of_one_character() {
    let mut edit = AddressEdit::select_all("https://example.org/".into());
    edit.backspace();
    assert_eq!(edit.text(), "");
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn input_never_exceeds_the_navigator_byte_budget() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.insert(&"東".repeat(2000));
    assert!(edit.submission().is_err());
    assert_eq!(edit.text(), "");
    edit.insert(&"x".repeat(MAX_ADDRESS_INPUT_BYTES - 3));
    edit.move_home();
    edit.insert("東");
    assert_eq!(edit.submission().unwrap().len(), MAX_ADDRESS_INPUT_BYTES);
    let before = edit.text().to_owned();
    edit.insert("z");
    assert!(edit.submission().is_err());
    assert_eq!(edit.text(), before);
    assert_eq!(edit.cursor(), 3);
    assert!(edit.text().is_char_boundary(edit.cursor()));
}

#[test]
fn spans_place_one_caret_and_mark_the_selection() {
    let mut edit = AddressEdit::select_all("ab".into());
    assert_eq!(
        edit.spans(),
        vec![
            EditSpan::Text {
                text: "ab".into(),
                selected: true,
            },
            EditSpan::Caret,
        ]
    );

    edit.move_home();
    assert_eq!(
        edit.spans(),
        vec![
            EditSpan::Caret,
            EditSpan::Text {
                text: "ab".into(),
                selected: false,
            },
        ]
    );
}

#[test]
fn edit_keys_leave_tab_and_window_shortcuts_alone() {
    assert_eq!(edit_key(true, "a"), EditKey::SelectAll);
    assert_eq!(edit_key(true, "v"), EditKey::Paste);
    assert_eq!(edit_key(false, "backspace"), EditKey::Backspace);
    assert_eq!(edit_key(false, "delete"), EditKey::Delete);
    assert_eq!(edit_key(false, "left"), EditKey::Left);
    assert_eq!(edit_key(false, "right"), EditKey::Right);
    assert_eq!(edit_key(false, "home"), EditKey::Home);
    assert_eq!(edit_key(false, "end"), EditKey::End);
    assert_eq!(edit_key(true, "t"), EditKey::None);
    assert_eq!(edit_key(true, "w"), EditKey::None);
    assert_eq!(edit_key(true, "q"), EditKey::None);
    assert_eq!(edit_key(true, "l"), EditKey::None);
    assert_eq!(edit_key(false, "enter"), EditKey::None);
    assert_eq!(edit_key(false, "escape"), EditKey::None);
    assert_eq!(edit_key(false, "a"), EditKey::None);
}

#[cfg(all(test, feature = "gpui-window", target_os = "macos"))]
#[test]
fn only_single_text_clipboard_entries_can_be_submitted() {
    use gpui::{ClipboardEntry, ClipboardItem, ExternalPaths};
    let paths = ClipboardEntry::ExternalPaths(ExternalPaths(
        [std::path::PathBuf::from("fixture")].into_iter().collect(),
    ));
    let text = ClipboardEntry::from(String::from("ok"));
    for entries in [
        vec![paths.clone()],
        vec![text.clone(), paths],
        vec![text.clone(), text],
        vec![],
    ] {
        let mut edit = AddressEdit::caret_at_end("https://example.org/".into());
        edit.paste(Some(&ClipboardItem { entries }));
        assert_eq!(edit.text(), "https://example.org/");
        assert!(edit.submission().is_err());
        edit.paste(Some(&ClipboardItem::new_string("valid".into())));
        assert_eq!(edit.submission(), Ok("https://example.org/valid"));
    }
}
