#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
use crate::tab_strip::{StripShortcut, strip_shortcut};
use rb_desktop::shell::{Locale, QuarantinePrompt};
use rb_extensions::manifest::ExtensionManifest;
use rb_extensions::registry::{InstallState, InstalledExtension};
use serde::Serialize;

use rb_storage::session::MAX_TAB_URL_BYTES;
use rb_storage::settings::{SearchEngine, Settings, SettingsStore};
use url::Url;

pub const BLANK: &str = "about:blank";
pub const BLOCKED: &str = "Navigation blocked. Enter an HTTP or HTTPS URL, or about:blank.";

/// Which toolbar controls can act on the active tab right now.
///
/// This is pure decision logic: the view renders an enabled control when the
/// matching flag is `true` and a muted, unclickable one otherwise. Keeping it
/// here (rather than in the renderer) makes the states testable without gpui.
#[cfg(any(test, feature = "gpui-window"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolbarState {
    pub back: bool,
    pub forward: bool,
    pub stop: bool,
    pub pin: bool,
    /// Label for the pin control, which toggles between the two directions.
    pub pin_label: &'static str,
}

#[cfg(any(test, feature = "gpui-window"))]
pub fn toolbar_state(
    can_go_back: bool,
    can_go_forward: bool,
    is_loading: bool,
    is_pinned: bool,
) -> ToolbarState {
    ToolbarState {
        back: can_go_back,
        forward: can_go_forward,
        stop: is_loading,
        // Both directions of the toggle are valid actions, so the control is
        // always clickable; `is_pinned` only chooses which label to show.
        pin: true,
        pin_label: if is_pinned { "Unpin" } else { "Pin" },
    }
}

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

/// Upper bound on the address text either security helper will look at. Real
/// addresses are far shorter; the cap keeps a hostile 100k-char paste cheap to
/// classify and impossible to panic on (slicing always lands on a boundary).
pub const MAX_SECURITY_URL_CHARS: usize = 4096;

/// What the omnibox should say about the active page's transport.
///
/// Derived only from the real parsed scheme, never from a prefix match, so
/// `https.evil`, `httpss:` and friends cannot masquerade as secure. `Other`
/// covers unknown schemes (`javascript:`, `data:`, `file:`, `ftp:`), relative
/// junk and anything `Url::parse` rejects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSecurity {
    Secure,
    Insecure,
    Internal,
    Other,
    Editing,
}

fn security_input(url: &str) -> &str {
    let url = url.trim();
    match url.char_indices().nth(MAX_SECURITY_URL_CHARS) {
        Some((end, _)) => &url[..end],
        None => url,
    }
}

/// Classify the address currently shown in the omnibox.
///
/// While the user edits, the chip is suppressed (`Editing`) because a
/// half-typed address describes no page. Otherwise the decision comes from
/// [`Url::parse`], which lowercases the scheme and punycodes IDN hosts, so a
/// lookalike scheme (`httpss:`) or an unparseable `https.evil` is `Other`.
/// Note a userinfo trap like `https://example.com@evil.com` *is* HTTPS and
/// stays `Secure`; the chip describes the transport, while [`display_parts`]
/// makes the real host (`evil.com`) the emphasised one.
pub fn address_security(url: &str, editing: bool) -> AddressSecurity {
    if editing {
        return AddressSecurity::Editing;
    }
    let input = security_input(url);
    if input.is_empty() {
        return AddressSecurity::Other;
    }
    match Url::parse(input) {
        Ok(parsed) => match parsed.scheme() {
            "https" => AddressSecurity::Secure,
            "http" => AddressSecurity::Insecure,
            "about" => AddressSecurity::Internal,
            _ => AddressSecurity::Other,
        },
        Err(_) => AddressSecurity::Other,
    }
}

/// Split an address into `(scheme_prefix, host, rest)` for display.
///
/// The host is the parsed one, in ASCII/punycode form, so homograph IDNs render
/// as `xn--…` rather than visually confusable Unicode. Userinfo and password are
/// deliberately dropped from the visible string: only scheme, host (with port)
/// and path/query/fragment survive. Junk that does not parse collapses into
/// `rest` with no emphasised host, and every input is capped at
/// [`MAX_SECURITY_URL_CHARS`].
pub fn display_parts(url: &str) -> (String, String, String) {
    let input = security_input(url);
    match Url::parse(input) {
        Ok(parsed) => {
            let scheme = parsed.scheme();
            if let Some(host) = parsed.host_str() {
                let host = match parsed.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_owned(),
                };
                let mut rest = parsed.path().to_owned();
                if let Some(query) = parsed.query() {
                    rest.push('?');
                    rest.push_str(query);
                }
                if let Some(fragment) = parsed.fragment() {
                    rest.push('#');
                    rest.push_str(fragment);
                }
                (format!("{scheme}://"), host, rest)
            } else {
                // Non-hierarchical or hostless scheme (`about:blank`,
                // `mailto:…`): show the scheme and the remainder verbatim.
                let rest = input.split_once(':').map_or("", |(_, rest)| rest);
                (format!("{scheme}:"), String::new(), rest.to_owned())
            }
        }
        Err(_) => (String::new(), String::new(), input.to_owned()),
    }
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
    Copy,
    Cut,
    Backspace,
    Delete,
    Left,
    Right,
    Home,
    End,
    SelectLeft,
    SelectRight,
    SelectHome,
    SelectEnd,
    None,
}

/// Map a keydown to an omnibox editing command. `platform` is Cmd on macOS and
/// `control` is Ctrl; either one carries the clipboard chords so the same
/// bindings work across platforms. Shift with a navigation key extends the
/// selection instead of collapsing it.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn edit_key(platform: bool, control: bool, shift: bool, key: &str) -> EditKey {
    if platform || control {
        return match key {
            "a" => EditKey::SelectAll,
            "v" => EditKey::Paste,
            "c" => EditKey::Copy,
            "x" => EditKey::Cut,
            _ => EditKey::None,
        };
    }
    match (shift, key) {
        (true, "left") => EditKey::SelectLeft,
        (true, "right") => EditKey::SelectRight,
        (true, "home") => EditKey::SelectHome,
        (true, "end") => EditKey::SelectEnd,
        (false, "backspace") => EditKey::Backspace,
        (false, "delete") => EditKey::Delete,
        (false, "left") => EditKey::Left,
        (false, "right") => EditKey::Right,
        (false, "home") => EditKey::Home,
        (false, "end") => EditKey::End,
        _ => EditKey::None,
    }
}

/// Tab/window shortcuts the companion owns. Unlike [`EditKey`], these are
/// resolved before text editing so they work from anywhere except a focused
/// settings text field, which handles its own keys first.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabCommand {
    NewTab,
    ReopenClosed,
    CloseTab,
    /// 1-based ordinal (Cmd/Ctrl + 1..=9); 9 means "last tab".
    SelectIndex(usize),
    NextTab,
    PreviousTab,
}

/// Map a keydown to a tab command. `platform` is Cmd on macOS; `control` is
/// accepted as well so the same bindings work on other platforms and for
/// Ctrl-Tab, which macOS does not intercept for app switching. Every binding
/// requires Cmd or Ctrl, so ordinary typing is never stolen. Alt+Left/Right is
/// the Cmd-Option arrow pair.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn tab_command(
    platform: bool,
    control: bool,
    alt: bool,
    shift: bool,
    key: &str,
) -> Option<TabCommand> {
    if !platform && !control {
        return None;
    }
    let key = key.to_ascii_lowercase();
    // Option is part of the arrow shortcuts, so an Option chord must not fall
    // through to the other bindings.
    if alt {
        return match key.as_str() {
            "right" => Some(TabCommand::NextTab),
            "left" => Some(TabCommand::PreviousTab),
            _ => None,
        };
    }
    // `strip_shortcut` deliberately rejects Shift-T; the companion adds it as
    // "reopen closed tab" without widening the strip's own contract.
    if key == "t" && shift {
        return Some(TabCommand::ReopenClosed);
    }
    match strip_shortcut(platform, control, shift, &key) {
        StripShortcut::NewTab => Some(TabCommand::NewTab),
        StripShortcut::CloseTab => Some(TabCommand::CloseTab),
        StripShortcut::NextTab => Some(TabCommand::NextTab),
        StripShortcut::PreviousTab => Some(TabCommand::PreviousTab),
        StripShortcut::SelectIndex(ordinal) => Some(TabCommand::SelectIndex(ordinal)),
        StripShortcut::None => None,
    }
}

#[test]
fn tab_command_opens_and_closes_only_with_the_platform_key() {
    assert_eq!(
        tab_command(true, false, false, false, "t"),
        Some(TabCommand::NewTab)
    );
    assert_eq!(
        tab_command(true, false, false, false, "w"),
        Some(TabCommand::CloseTab)
    );
    // Ctrl-T/Ctrl-W are not tab chords: they must stay unbound.
    assert_eq!(tab_command(false, true, false, false, "t"), None);
    assert_eq!(tab_command(false, true, false, false, "w"), None);
}

#[test]
fn tab_command_cycles_on_control_tab() {
    assert_eq!(
        tab_command(false, true, false, false, "tab"),
        Some(TabCommand::NextTab)
    );
    assert_eq!(
        tab_command(false, true, false, true, "tab"),
        Some(TabCommand::PreviousTab)
    );
    assert_eq!(
        tab_command(true, false, false, false, "tab"),
        Some(TabCommand::NextTab)
    );
}

#[test]
fn tab_command_maps_command_option_arrows() {
    assert_eq!(
        tab_command(true, false, true, false, "right"),
        Some(TabCommand::NextTab)
    );
    assert_eq!(
        tab_command(true, false, true, false, "left"),
        Some(TabCommand::PreviousTab)
    );
    // The key may arrive with shifted casing for the arrow.
    assert_eq!(
        tab_command(true, false, true, false, "Right"),
        Some(TabCommand::NextTab)
    );
}

#[test]
fn tab_command_alt_chords_do_not_fall_through() {
    // Option is part of the arrow shortcuts only; Alt-T must not become a
    // new tab or reopen.
    assert_eq!(tab_command(true, false, true, false, "t"), None);
    assert_eq!(tab_command(true, false, true, false, "1"), None);
    assert_eq!(tab_command(true, false, true, true, "tab"), None);
}

#[test]
fn tab_command_selects_ordinals() {
    assert_eq!(
        tab_command(true, false, false, false, "1"),
        Some(TabCommand::SelectIndex(1))
    );
    assert_eq!(
        tab_command(true, false, false, false, "8"),
        Some(TabCommand::SelectIndex(8))
    );
    // 9 is the "last tab" ordinal; the stack math lives in tab_strip.
    assert_eq!(
        tab_command(true, false, false, false, "9"),
        Some(TabCommand::SelectIndex(9))
    );
    assert_eq!(tab_command(true, false, false, false, "0"), None);
}

#[test]
fn tab_command_ignores_shifted_ordinals_and_plain_keys() {
    assert_eq!(tab_command(true, false, false, true, "1"), None);
    assert_eq!(tab_command(false, false, false, false, "t"), None);
    assert_eq!(tab_command(false, false, false, false, "tab"), None);
    assert_eq!(tab_command(false, false, false, false, "a"), None);
}

#[test]
fn tab_command_reopens_on_shift_t() {
    assert_eq!(
        tab_command(true, false, false, true, "t"),
        Some(TabCommand::ReopenClosed)
    );
    // Ctrl-Shift-T is the same shortcut on non-macOS layouts.
    assert_eq!(
        tab_command(false, true, false, true, "t"),
        Some(TabCommand::ReopenClosed)
    );
    assert_eq!(
        tab_command(true, false, true, true, "t"),
        None,
        "Cmd-Option-Shift-T is not a reopen"
    );
}

#[test]
fn tab_command_is_case_insensitive() {
    assert_eq!(
        tab_command(true, false, false, false, "T"),
        Some(TabCommand::NewTab)
    );
    assert_eq!(
        tab_command(true, false, false, false, "W"),
        Some(TabCommand::CloseTab)
    );
    assert_eq!(
        tab_command(true, false, false, false, "Tab"),
        Some(TabCommand::NextTab)
    );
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

    /// Shift+Left/Right/Home/End. The anchor is fixed on the first shifted
    /// move and the caret walks from there, so the selection grows or shrinks
    /// in either direction without ever leaving a char boundary.
    pub fn extend_left(&mut self) {
        if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = prev_boundary(&self.text, self.cursor);
    }

    pub fn extend_right(&mut self) {
        if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = next_boundary(&self.text, self.cursor);
    }

    pub fn extend_home(&mut self) {
        if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = 0;
    }

    pub fn extend_end(&mut self) {
        if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = self.text.len();
    }

    /// The selected substring, or `None` when nothing is selected.
    pub fn selected_text(&self) -> Option<&str> {
        self.selection().map(|(start, end)| &self.text[start..end])
    }

    /// Text a Copy should place on the clipboard. Copying an empty selection
    /// is a no-op rather than copying the whole address.
    pub fn copy_text(&self) -> Option<&str> {
        self.selected_text()
    }

    /// Remove and return the selected text. Like [`Self::copy_text`], an empty
    /// selection leaves the edit untouched.
    pub fn cut_text(&mut self) -> Option<String> {
        let (start, end) = self.selection()?;
        let text = self.text[start..end].to_owned();
        self.replace(start, end, "");
        Some(text)
    }

    /// Empty the address while keeping the field in editing mode.
    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.anchor = None;
        self.rejected = false;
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
                // Pasted line breaks and other controls are dropped rather than
                // rejected: a copied multi-line snippet still yields the URL on
                // its line, and the submit path only ever sees plain text.
                let text: String = value.text().chars().filter(|ch| !ch.is_control()).collect();
                if !text.is_empty() {
                    self.insert(&text);
                }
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

/// Keyboard selection over the current omnibox suggestion list. The list
/// itself is always supplied by the controller; this only tracks which row
/// (if any) Return should navigate to.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuggestionNav {
    len: usize,
    selected: Option<usize>,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl SuggestionNav {
    pub fn new(len: usize) -> Self {
        Self {
            len,
            selected: None,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    /// Keep the row count in step with the controller's latest list. A
    /// selection that no longer exists is dropped rather than clamped, so
    /// stale rows never turn into a navigation target.
    pub fn set_len(&mut self, len: usize) {
        self.len = len;
        if self.selected.is_some_and(|selected| selected >= self.len) {
            self.selected = None;
        }
    }

    pub fn reset(&mut self) {
        self.selected = None;
    }

    pub fn up(&mut self) {
        if self.is_empty() {
            self.selected = None;
            return;
        }
        self.selected = Some(match self.selected {
            None => self.len - 1,
            Some(0) => self.len - 1,
            Some(selected) if selected >= self.len => self.len - 1,
            Some(selected) => selected - 1,
        });
    }

    pub fn down(&mut self) {
        if self.is_empty() {
            self.selected = None;
            return;
        }
        self.selected = Some(match self.selected {
            None => 0,
            Some(selected) if selected + 1 >= self.len => 0,
            Some(selected) => selected + 1,
        });
    }

    /// The URL Return should navigate to, or `None` when the typed text is
    /// still the submission (including a selection that outlived its list).
    pub fn selected_url<'a>(
        &self,
        suggestions: &'a [crate::suggest::Suggestion],
    ) -> Option<&'a str> {
        self.selected
            .and_then(|selected| suggestions.get(selected))
            .map(|suggestion| suggestion.url.as_str())
    }

    /// Same contract as [`Self::selected_url`] over assembled
    /// [`DropdownRow`]s, so the search row is a first-class Return target.
    pub fn selected_row_url<'a>(&self, rows: &'a [DropdownRow]) -> Option<&'a str> {
        self.selected
            .and_then(|selected| rows.get(selected))
            .map(|row| row.url.as_str())
    }
}

/// Shorten a label to at most `max_chars` characters, marking the cut with an
/// ellipsis. Counts characters, never bytes, so multibyte text stays valid.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn truncate_label(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut shortened: String = text.chars().take(max_chars - 1).collect();
    shortened.push('…');
    shortened
}

// ---------------------------------------------------------------------------
// Suggestions dropdown model (S5)
// ---------------------------------------------------------------------------

/// Hard bound on rows the dropdown renders (T5). Includes the search row, so
/// the overlay's worst-case height is known and never shifts page content.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub const MAX_DROPDOWN_ROWS: usize = 8;

/// Elide budget for a suggestion title, in coarse cell units. The renderer
/// draws plain text without font metrics, so width is measured in the
/// half-character-cell scale of [`char_cells`]; these budgets are sized for
/// the omnibox column at the window's minimum width.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub const DROPDOWN_TITLE_WIDTH: usize = 40;
/// Elide budget for the muted URL line under a suggestion title.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub const DROPDOWN_URL_WIDTH: usize = 52;

/// Search endpoint template for a preset engine. The `%s` placeholder is
/// replaced with the percent-encoded query. Custom engines carry their own
/// template from settings; it is never rewritten here.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
fn search_template(engine: &SearchEngine) -> &str {
    match engine {
        SearchEngine::DuckDuckGo => "https://duckduckgo.com/?q=%s",
        SearchEngine::Google => "https://www.google.com/search?q=%s",
        SearchEngine::Bing => "https://www.bing.com/search?q=%s",
        SearchEngine::Brave => "https://search.brave.com/search?q=%s",
        SearchEngine::Custom(template) => template,
    }
}

/// Build a search URL for `query` against `engine`.
///
/// The query is percent-encoded (form-style UTF-8 serialization) before it is
/// spliced into the template, so it can never escape the query parameter it
/// belongs to: spaces, `&`, `#`, `%`, `+` and non-ASCII text all become
/// inert encoded bytes. The finished URL is put through the same
/// [`normalize_address`] policy the omnibox submission uses, so a template
/// that is not https (or a Custom one that degraded somehow) yields `None`
/// instead of a navigable row.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn search_query_url(engine: &SearchEngine, query: &str) -> Option<String> {
    let template = search_template(engine);
    let (prefix, suffix) = template.split_once("%s")?;
    // Never splice a query into a template with a second stray placeholder:
    // the tail `%s` would ship to the engine verbatim.
    if suffix.contains("%s") {
        return None;
    }
    let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
    let candidate = format!("{prefix}{encoded}{suffix}");
    let normalized = normalize_address(&candidate).ok()?;
    // Search is https-only even though plain-HTTP navigation stays allowed.
    (url::Url::parse(&normalized).ok()?.scheme() == "https").then_some(normalized)
}

/// Why a dropdown row exists: a ranked history/bookmark hit, or the
/// "search with the configured engine" fallback (T7).
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropdownRowKind {
    Bookmark,
    History,
    Search,
}

/// One rendered dropdown row. The search row is just another row: the
/// keyboard selects it, Return opens `url`, and the view draws it the same
/// way — through the existing navigation path.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropdownRow {
    pub title: String,
    pub url: String,
    pub kind: DropdownRowKind,
}

/// Assemble the dropdown for the omnibox text `text`.
///
/// Ranked suggestions come first; when the typed text is *not* a URL —
/// decided by [`normalize_address`], never a re-implemented classifier — a
/// trailing `Search {engine}: {text}` row is appended, and one suggestion
/// slot is surrendered so the list still honours [`MAX_DROPDOWN_ROWS`]. When
/// the search URL cannot be built safely the row simply does not exist.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn dropdown_rows(
    text: &str,
    suggestions: &[crate::suggest::Suggestion],
    engine: &SearchEngine,
) -> Vec<DropdownRow> {
    let trimmed = text.trim();
    let search = if trimmed.is_empty() || normalize_address(trimmed).is_ok() {
        None
    } else {
        search_query_url(engine, trimmed).map(|url| DropdownRow {
            title: format!("Search {}: {trimmed}", search_engine_name(engine)),
            url,
            kind: DropdownRowKind::Search,
        })
    };
    let slots = MAX_DROPDOWN_ROWS.saturating_sub(usize::from(search.is_some()));
    let mut rows: Vec<DropdownRow> = suggestions
        .iter()
        .take(slots)
        .map(|suggestion| DropdownRow {
            title: suggestion.title.clone(),
            url: suggestion.url.clone(),
            kind: match suggestion.kind {
                crate::suggest::SuggestionKind::Bookmark => DropdownRowKind::Bookmark,
                crate::suggest::SuggestionKind::History => DropdownRowKind::History,
            },
        })
        .collect();
    rows.extend(search);
    rows
}

/// Highlight state for one dropdown row (T6). Keyboard selection wins over
/// hover: the two must never render through the same token, and when the
/// pointer happens to rest on the selected row the selection still shows.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowHighlight {
    Selected,
    Hovered,
    Idle,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn row_highlight(selected: bool, hovered: bool) -> RowHighlight {
    if selected {
        RowHighlight::Selected
    } else if hovered {
        RowHighlight::Hovered
    } else {
        RowHighlight::Idle
    }
}

/// Approximate advance width of one character in half-cell units:
/// `0` for combining marks and zero-width characters, `2` for East Asian
/// wide/fullwidth characters and emoji, `1` otherwise. Deliberately a small,
/// documented table rather than a full East Asian Width dependency: it only
/// has to be monotone and stable so eliding cuts text at plausible, always
/// char-boundary-safe points.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn char_cells(c: char) -> usize {
    const ZERO_WIDTH: &[(u32, u32)] = &[
        (0x00AD, 0x00AD), // soft hyphen
        (0x0300, 0x036F), // combining diacritical marks
        (0x200B, 0x200F), // zero-width space/joiner/marks, RLM
        (0x2060, 0x2064), // word joiner and invisibles
        (0xFE00, 0xFE0F), // variation selectors
        (0xFEFF, 0xFEFF), // byte-order mark
    ];
    const WIDE: &[(u32, u32)] = &[
        (0x1100, 0x115F),   // Hangul Jamo
        (0x2E80, 0x303E),   // CJK radicals, punctuation
        (0x3041, 0x33FF),   // kana, CJK symbols
        (0x3400, 0x4DBF),   // CJK ext. A
        (0x4E00, 0x9FFF),   // CJK unified
        (0xA000, 0xA4CF),   // Yi
        (0xAC00, 0xD7A3),   // Hangul syllables
        (0xF900, 0xFAFF),   // CJK compatibility
        (0xFE30, 0xFE4F),   // CJK compatibility forms
        (0x2600, 0x26FF),   // misc symbols: emoji-default glyphs (☕ ⛄ …)
        (0xFF00, 0xFF60),   // fullwidth forms
        (0xFFE0, 0xFFE6),   // fullwidth signs
        (0x1F000, 0x1FAFF), // emoji blocks
        (0x20000, 0x3FFFD), // CJK ext. B+
    ];
    let c = c as u32;
    if ZERO_WIDTH.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c)) {
        0
    } else if WIDE.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c)) {
        2
    } else {
        1
    }
}

/// Total [`char_cells`] width of `text`.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn text_cells(text: &str) -> usize {
    text.chars().map(char_cells).sum()
}

/// Elide `text` so its rendered width never exceeds `max_cells` (T8).
///
/// Cuts land on `char` boundaries by construction. A cut may never strand a
/// zero-width character (a combining mark or ZWJ whose base was dropped):
/// such trailing characters are pulled back before the ellipsis is appended,
/// so an emoji ZWJ sequence is dropped whole instead of leaking a dangling
/// joiner. Returns the input untouched when it already fits.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub fn elide_to_width(text: &str, max_cells: usize) -> String {
    if text_cells(text) <= max_cells {
        return text.to_string();
    }
    if max_cells == 0 {
        return String::new();
    }
    // The ellipsis itself occupies one cell.
    let mut used = 0;
    let mut kept = String::new();
    for c in text.chars() {
        let width = char_cells(c);
        if used + width > max_cells - 1 {
            break;
        }
        used += width;
        kept.push(c);
    }
    while kept.ends_by_width_zero() {
        kept.pop();
    }
    kept.push('…');
    kept
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
trait EndsByWidthZero {
    fn ends_by_width_zero(&self) -> bool;
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl EndsByWidthZero for String {
    fn ends_by_width_zero(&self) -> bool {
        self.chars().next_back().is_some_and(|c| char_cells(c) == 0)
    }
}

/// Shown at the top of the settings panel for a private window.
pub const SETTINGS_PRIVATE_NOTICE: &str = "private window: settings are not saved";
/// Restart note attached to the content-blocking row.
pub const SETTINGS_RESTART_NOTE: &str = "restart required";
/// Explanation attached to the tab-governor row.
pub const SETTINGS_TAB_GOVERNOR_NOTE: &str = "experimental, native discard stays disabled";

/// One row of the settings panel, in render order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsRow {
    Homepage,
    SearchEngine,
    ContentBlocking,
    TabGovernor,
    RestoreSession,
    DoNotTrack,
}

impl SettingsRow {
    /// Every row, top to bottom.
    pub const ALL: [SettingsRow; 6] = [
        SettingsRow::Homepage,
        SettingsRow::SearchEngine,
        SettingsRow::ContentBlocking,
        SettingsRow::TabGovernor,
        SettingsRow::RestoreSession,
        SettingsRow::DoNotTrack,
    ];

    /// Stable human label rendered in the panel.
    pub fn label(self) -> &'static str {
        match self {
            SettingsRow::Homepage => "Homepage",
            SettingsRow::SearchEngine => "Search engine",
            SettingsRow::ContentBlocking => "Content blocking",
            SettingsRow::TabGovernor => "Tab governor",
            SettingsRow::RestoreSession => "Restore session",
            SettingsRow::DoNotTrack => "Do Not Track",
        }
    }

    /// True when the row is a plain on/off toggle.
    pub fn is_toggle(self) -> bool {
        matches!(
            self,
            SettingsRow::ContentBlocking
                | SettingsRow::TabGovernor
                | SettingsRow::RestoreSession
                | SettingsRow::DoNotTrack
        )
    }
}

/// Short display name for a search provider.
pub fn search_engine_name(engine: &SearchEngine) -> &'static str {
    match engine {
        SearchEngine::DuckDuckGo => "DuckDuckGo",
        SearchEngine::Google => "Google",
        SearchEngine::Bing => "Bing",
        SearchEngine::Brave => "Brave",
        SearchEngine::Custom(_) => "Custom",
    }
}

/// Panel value for the search-engine row. A user template is read-only.
pub fn search_engine_value(engine: &SearchEngine) -> String {
    match engine {
        SearchEngine::Custom(_) => "Custom (read-only)".to_string(),
        other => search_engine_name(other).to_string(),
    }
}

/// Next provider in the fixed preset ring. Custom is read-only and returns `None`.
pub fn cycle_search_engine(engine: &SearchEngine, forward: bool) -> Option<SearchEngine> {
    let presets = [
        SearchEngine::DuckDuckGo,
        SearchEngine::Google,
        SearchEngine::Bing,
        SearchEngine::Brave,
    ];
    let index = presets.iter().position(|preset| preset == engine)?;
    let next = if forward {
        (index + 1) % presets.len()
    } else {
        (index + presets.len() - 1) % presets.len()
    };
    Some(presets[next].clone())
}

/// Current value rendered for a row.
pub fn settings_row_value(settings: &Settings, row: SettingsRow) -> String {
    match row {
        SettingsRow::Homepage => settings.homepage.clone(),
        SettingsRow::SearchEngine => search_engine_value(&settings.search_engine),
        SettingsRow::ContentBlocking => on_off(settings.content_blocking_enabled),
        SettingsRow::TabGovernor => on_off(settings.tab_governor_enabled),
        SettingsRow::RestoreSession => on_off(settings.restore_session),
        SettingsRow::DoNotTrack => on_off(settings.do_not_track),
    }
}

fn on_off(enabled: bool) -> String {
    if enabled {
        "On".to_string()
    } else {
        "Off".to_string()
    }
}

/// Secondary note under a row, if the row has one.
pub fn settings_row_note(settings: &Settings, row: SettingsRow) -> Option<String> {
    match row {
        SettingsRow::ContentBlocking => {
            let path = settings
                .content_blocking_list_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "none".to_string());
            Some(format!(
                "filter list: {path} (read-only) · {SETTINGS_RESTART_NOTE}"
            ))
        }
        SettingsRow::TabGovernor => Some(SETTINGS_TAB_GOVERNOR_NOTE.to_string()),
        _ => None,
    }
}

/// Flip a toggle row. Non-toggle rows are left untouched and reported as `false`.
pub fn toggle_setting(settings: &mut Settings, row: SettingsRow) -> bool {
    let target = match row {
        SettingsRow::ContentBlocking => &mut settings.content_blocking_enabled,
        SettingsRow::TabGovernor => &mut settings.tab_governor_enabled,
        SettingsRow::RestoreSession => &mut settings.restore_session,
        SettingsRow::DoNotTrack => &mut settings.do_not_track,
        SettingsRow::Homepage | SettingsRow::SearchEngine => return false,
    };
    *target = !*target;
    true
}

/// Notice rendered above the rows when the profile cannot persist settings.
pub fn settings_private_notice(store: &SettingsStore) -> Option<&'static str> {
    store.is_ephemeral().then_some(SETTINGS_PRIVATE_NOTICE)
}

/// Commit an edited homepage through the store. On rejection the previous value is kept by
/// [`SettingsStore::update`] and the validation text is returned for inline display.
pub fn commit_homepage(store: &mut SettingsStore, draft: &str) -> Result<(), String> {
    store
        .update(|settings| settings.homepage = draft.to_string())
        .map_err(|error| error.to_string())
}

/// Commit the next search provider through the store. Custom is read-only and a no-op.
pub fn commit_search_cycle(store: &mut SettingsStore, forward: bool) -> Result<(), String> {
    let Some(next) = cycle_search_engine(&store.get().search_engine, forward) else {
        return Ok(());
    };
    store
        .update(|settings| settings.search_engine = next)
        .map_err(|error| error.to_string())
}

/// Commit a toggle row through the store.
pub fn commit_toggle(store: &mut SettingsStore, row: SettingsRow) -> Result<(), String> {
    store
        .update(|settings| {
            toggle_setting(settings, row);
        })
        .map_err(|error| error.to_string())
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
fn address_focus_and_single_click_both_select_all() {
    // Cmd-L and a single click share the same constructor so the first
    // keystroke replaces the whole address in both cases.
    for edit in [
        AddressEdit::select_all("https://example.org/".into()),
        AddressEdit::select_all("https://example.org/".into()),
    ] {
        assert_eq!(edit.selection(), Some((0, 20)));
        assert_eq!(edit.cursor(), 20);
    }

    let caret = AddressEdit::caret_at_end("https://example.org/".into());
    assert_eq!(caret.selection(), None);
    assert_eq!(caret.cursor(), 20);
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
    assert_eq!(edit_key(true, false, false, "a"), EditKey::SelectAll);
    assert_eq!(edit_key(true, false, false, "v"), EditKey::Paste);
    assert_eq!(edit_key(false, true, false, "v"), EditKey::Paste);
    assert_eq!(edit_key(true, false, false, "c"), EditKey::Copy);
    assert_eq!(edit_key(false, true, false, "c"), EditKey::Copy);
    assert_eq!(edit_key(true, false, false, "x"), EditKey::Cut);
    assert_eq!(edit_key(false, true, false, "x"), EditKey::Cut);
    assert_eq!(
        edit_key(false, false, false, "backspace"),
        EditKey::Backspace
    );
    assert_eq!(edit_key(false, false, false, "delete"), EditKey::Delete);
    assert_eq!(edit_key(false, false, false, "left"), EditKey::Left);
    assert_eq!(edit_key(false, false, false, "right"), EditKey::Right);
    assert_eq!(edit_key(false, false, false, "home"), EditKey::Home);
    assert_eq!(edit_key(false, false, false, "end"), EditKey::End);
    assert_eq!(edit_key(false, false, true, "left"), EditKey::SelectLeft);
    assert_eq!(edit_key(false, false, true, "right"), EditKey::SelectRight);
    assert_eq!(edit_key(false, false, true, "home"), EditKey::SelectHome);
    assert_eq!(edit_key(false, false, true, "end"), EditKey::SelectEnd);
    assert_eq!(edit_key(true, false, false, "t"), EditKey::None);
    assert_eq!(edit_key(true, false, false, "w"), EditKey::None);
    assert_eq!(edit_key(true, false, false, "q"), EditKey::None);
    assert_eq!(edit_key(true, false, false, "l"), EditKey::None);
    assert_eq!(edit_key(false, false, true, "a"), EditKey::None);
    assert_eq!(edit_key(false, false, false, "enter"), EditKey::None);
    assert_eq!(edit_key(false, false, false, "escape"), EditKey::None);
    assert_eq!(edit_key(false, false, false, "a"), EditKey::None);
}

#[test]
fn shift_left_extends_the_selection_backwards() {
    let mut edit = AddressEdit::caret_at_end("abc".into());
    edit.extend_left();
    assert_eq!(edit.selection(), Some((2, 3)));
    assert_eq!(edit.selected_text(), Some("c"));
    edit.extend_left();
    assert_eq!(edit.selection(), Some((1, 3)));
    assert_eq!(edit.selected_text(), Some("bc"));
}

#[test]
fn shift_right_extends_the_selection_forwards() {
    let mut edit = AddressEdit::caret_at_end("abc".into());
    edit.move_home();
    edit.extend_right();
    assert_eq!(edit.selection(), Some((0, 1)));
    assert_eq!(edit.selected_text(), Some("a"));
    edit.extend_right();
    assert_eq!(edit.selection(), Some((0, 2)));
    assert_eq!(edit.selected_text(), Some("ab"));
}

#[test]
fn shift_direction_flip_shrinks_then_collapses() {
    let mut edit = AddressEdit::caret_at_end("abcd".into());
    edit.extend_left();
    edit.extend_left();
    assert_eq!(edit.selection(), Some((2, 4)));
    // Reversing the caret direction shrinks the same selection.
    edit.extend_right();
    assert_eq!(edit.selection(), Some((3, 4)));
    edit.extend_right();
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 4);
}

#[test]
fn shift_left_never_walks_before_the_start() {
    let mut edit = AddressEdit::caret_at_end("ab".into());
    edit.extend_home();
    assert_eq!(edit.selection(), Some((0, 2)));
    edit.extend_left();
    assert_eq!(edit.selection(), Some((0, 2)));
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn shift_right_never_walks_past_the_end() {
    let mut edit = AddressEdit::caret_at_end("ab".into());
    edit.extend_end();
    assert_eq!(edit.selection(), None);
    edit.extend_right();
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 2);
}

#[test]
fn shift_home_selects_back_to_the_start() {
    let mut edit = AddressEdit::caret_at_end("https://example.org".into());
    edit.extend_home();
    assert_eq!(edit.selection(), Some((0, 19)));
    assert_eq!(edit.selected_text(), Some("https://example.org"));
}

#[test]
fn shift_end_selects_forward_to_the_end() {
    let mut edit = AddressEdit::caret_at_end("https://example.org".into());
    edit.move_home();
    edit.extend_end();
    assert_eq!(edit.selection(), Some((0, 19)));
    assert_eq!(edit.cursor(), 19);
}

#[test]
fn shift_end_then_shift_home_shrinks_back_to_a_caret() {
    let mut edit = AddressEdit::caret_at_end("abc".into());
    edit.move_home();
    edit.extend_end();
    assert_eq!(edit.selection(), Some((0, 3)));
    edit.extend_home();
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn shift_selection_steps_over_multibyte_characters() {
    let mut edit = AddressEdit::caret_at_end("aé東".into());
    edit.extend_left();
    assert_eq!(edit.selection(), Some((3, 6)));
    assert_eq!(edit.selected_text(), Some("東"));
    edit.extend_left();
    assert_eq!(edit.selection(), Some((1, 6)));
    assert_eq!(edit.selected_text(), Some("é東"));
    edit.extend_left();
    assert_eq!(edit.selection(), Some((0, 6)));
    assert!(edit.text().is_char_boundary(edit.cursor()));
}

#[test]
fn selected_text_is_none_for_a_collapsed_caret() {
    let mut edit = AddressEdit::caret_at_end("abc".into());
    assert_eq!(edit.selected_text(), None);
    edit.move_home();
    assert_eq!(edit.selected_text(), None);
}

#[test]
fn selected_text_returns_the_selected_slice() {
    let mut edit = AddressEdit::caret_at_end("abcdef".into());
    edit.extend_left();
    edit.extend_left();
    // The anchor stays at 6 and the caret walks back to 4.
    assert_eq!(edit.selected_text(), Some("ef"));
    edit.extend_right();
    assert_eq!(edit.selected_text(), Some("f"));
}

#[test]
fn copy_text_returns_only_the_selection() {
    let mut edit = AddressEdit::caret_at_end("abcdef".into());
    edit.move_home();
    edit.extend_right();
    edit.extend_right();
    assert_eq!(edit.copy_text(), Some("ab"));
}

#[test]
fn copy_text_is_none_without_a_selection() {
    // Mutation proof: copying must never fall back to the whole address.
    let edit = AddressEdit::caret_at_end("abcdef".into());
    assert_eq!(edit.copy_text(), None);
}

#[test]
fn copy_text_is_none_for_an_empty_edit() {
    let edit = AddressEdit::select_all(String::new());
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.copy_text(), None);
}

#[test]
fn cut_text_removes_and_returns_the_selection() {
    let mut edit = AddressEdit::caret_at_end("abcdef".into());
    edit.move_home();
    edit.extend_right();
    edit.extend_right();
    assert_eq!(edit.cut_text().as_deref(), Some("ab"));
    assert_eq!(edit.text(), "cdef");
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn cut_text_mid_address_leaves_the_surrounding_text() {
    let mut edit = AddressEdit::caret_at_end("https://example.org/".into());
    edit.move_home();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    edit.extend_right();
    assert_eq!(edit.cut_text().as_deref(), Some("https://"));
    assert_eq!(edit.text(), "example.org/");
}

#[test]
fn cut_text_is_none_without_a_selection() {
    // Mutation proof: a bare caret cuts nothing and must not empty the field.
    let mut edit = AddressEdit::caret_at_end("abcdef".into());
    assert_eq!(edit.cut_text(), None);
    assert_eq!(edit.text(), "abcdef");
}

#[test]
fn cut_text_handles_multibyte_characters() {
    let mut edit = AddressEdit::select_all("aé東".into());
    assert_eq!(edit.cut_text().as_deref(), Some("aé東"));
    assert_eq!(edit.text(), "");
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn clear_empties_the_address_and_cursor() {
    let mut edit = AddressEdit::select_all("https://example.org/".into());
    edit.clear();
    assert_eq!(edit.text(), "");
    assert_eq!(edit.cursor(), 0);
    assert_eq!(edit.selection(), None);
}

#[test]
fn clear_keeps_the_field_editable() {
    let mut edit = AddressEdit::select_all("https://example.org/".into());
    edit.clear();
    edit.insert("https://next.example/");
    assert_eq!(edit.submission(), Ok("https://next.example/"));
}

#[test]
fn clear_resets_a_rejected_edit() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.insert("\n");
    assert!(edit.submission().is_err());
    edit.clear();
    assert!(!edit.submission().is_err());
    assert_eq!(edit.text(), "");
}

#[test]
fn clear_on_an_empty_edit_is_a_noop() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.clear();
    assert_eq!(edit.text(), "");
    assert_eq!(edit.cursor(), 0);
    edit.insert("a");
    assert_eq!(edit.text(), "a");
}

#[test]
fn select_all_then_typing_replaces_the_whole_address() {
    let mut edit = AddressEdit::select_all("https://old.example/".into());
    edit.insert("example.org");
    assert_eq!(edit.text(), "example.org");
    assert_eq!(edit.cursor(), 11);
    assert_eq!(edit.selection(), None);
}

#[test]
fn select_all_then_backspace_empties_the_address() {
    let mut edit = AddressEdit::select_all("https://example.org/".into());
    edit.backspace();
    assert_eq!(edit.text(), "");
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn select_all_then_cut_returns_the_whole_address() {
    let mut edit = AddressEdit::select_all("https://example.org/".into());
    assert_eq!(edit.cut_text().as_deref(), Some("https://example.org/"));
    assert_eq!(edit.text(), "");
}

#[test]
fn select_all_then_copy_copies_everything() {
    let edit = AddressEdit::select_all("https://example.org/".into());
    assert_eq!(edit.copy_text(), Some("https://example.org/"));
}

#[test]
fn shift_home_on_an_empty_edit_stays_empty() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.extend_home();
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn shift_end_on_an_empty_edit_stays_empty() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.extend_end();
    assert_eq!(edit.selection(), None);
    assert_eq!(edit.cursor(), 0);
}

#[test]
fn extend_left_and_right_on_an_empty_edit_never_move() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.extend_left();
    assert_eq!(edit.cursor(), 0);
    assert_eq!(edit.selection(), None);
    edit.extend_right();
    assert_eq!(edit.cursor(), 0);
    assert_eq!(edit.selection(), None);
}

#[test]
fn the_byte_cap_still_applies_after_clear() {
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.insert(&"x".repeat(MAX_ADDRESS_INPUT_BYTES));
    assert!(edit.submission().is_ok());
    edit.clear();
    edit.insert(&"x".repeat(MAX_ADDRESS_INPUT_BYTES + 1));
    assert!(edit.submission().is_err());
    assert_eq!(edit.text(), "");
}

#[cfg(all(test, feature = "gpui-window", target_os = "macos"))]
#[test]
fn pasted_control_characters_are_stripped() {
    use gpui::ClipboardItem;
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.paste(Some(&ClipboardItem::new_string(
        "https://exa\nmple.org/\t".into(),
    )));
    assert_eq!(edit.text(), "https://example.org/");
    assert_eq!(edit.submission(), Ok("https://example.org/"));
}

#[cfg(all(test, feature = "gpui-window", target_os = "macos"))]
#[test]
fn pasted_newlines_keep_the_url_text() {
    use gpui::ClipboardItem;
    let mut edit = AddressEdit::caret_at_end(String::new());
    edit.paste(Some(&ClipboardItem::new_string(
        "https://example.org/\r\nnext".into(),
    )));
    assert_eq!(edit.text(), "https://example.org/next");
}

#[cfg(all(test, feature = "gpui-window", target_os = "macos"))]
#[test]
fn pasting_only_control_characters_is_a_noop() {
    use gpui::ClipboardItem;
    let mut edit = AddressEdit::caret_at_end("keep".into());
    edit.paste(Some(&ClipboardItem::new_string("\n\r\t".into())));
    assert_eq!(edit.text(), "keep");
    assert_eq!(edit.submission(), Ok("keep"));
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

#[cfg(test)]
fn suggestion(url: &str) -> crate::suggest::Suggestion {
    crate::suggest::Suggestion {
        url: url.into(),
        title: String::new(),
        kind: crate::suggest::SuggestionKind::History,
    }
}

#[test]
fn suggestion_nav_starts_with_nothing_selected() {
    let nav = SuggestionNav::new(8);
    assert_eq!(nav.selected(), None);
    assert_eq!(nav.len(), 8);
    assert!(!nav.is_empty());
}

#[test]
fn suggestion_nav_down_selects_the_first_row() {
    let mut nav = SuggestionNav::new(3);
    nav.down();
    assert_eq!(nav.selected(), Some(0));
}

#[test]
fn suggestion_nav_up_from_nothing_wraps_to_the_last_row() {
    let mut nav = SuggestionNav::new(3);
    nav.up();
    assert_eq!(nav.selected(), Some(2));
}

#[test]
fn suggestion_nav_down_wraps_past_the_last_row() {
    let mut nav = SuggestionNav::new(3);
    nav.down();
    nav.down();
    nav.down();
    assert_eq!(nav.selected(), Some(2));
    nav.down();
    assert_eq!(nav.selected(), Some(0));
}

#[test]
fn suggestion_nav_up_wraps_past_the_first_row() {
    let mut nav = SuggestionNav::new(3);
    nav.up();
    nav.up();
    assert_eq!(nav.selected(), Some(1));
    nav.up();
    assert_eq!(nav.selected(), Some(0));
    nav.up();
    assert_eq!(nav.selected(), Some(2));
}

#[test]
fn suggestion_nav_up_from_the_first_row_wraps_to_the_last() {
    let mut nav = SuggestionNav::new(5);
    nav.down();
    assert_eq!(nav.selected(), Some(0));
    nav.up();
    assert_eq!(nav.selected(), Some(4));
}

#[test]
fn suggestion_nav_walking_down_visits_each_row_in_order() {
    let mut nav = SuggestionNav::new(4);
    for expected in [0, 1, 2, 3] {
        nav.down();
        assert_eq!(nav.selected(), Some(expected));
    }
}

#[test]
fn suggestion_nav_moves_on_an_empty_list_stay_empty() {
    let mut nav = SuggestionNav::new(0);
    assert!(nav.is_empty());
    nav.down();
    assert_eq!(nav.selected(), None);
    nav.up();
    assert_eq!(nav.selected(), None);
}

#[test]
fn suggestion_nav_reset_clears_the_selection() {
    let mut nav = SuggestionNav::new(3);
    nav.down();
    nav.down();
    nav.reset();
    assert_eq!(nav.selected(), None);
}

#[test]
fn suggestion_nav_typing_resets_after_a_move() {
    let mut nav = SuggestionNav::new(3);
    nav.down();
    nav.reset();
    // A later move starts from the top again, as a fresh list would.
    nav.down();
    assert_eq!(nav.selected(), Some(0));
}

#[test]
fn suggestion_nav_shrinking_the_list_drops_an_out_of_range_selection() {
    let mut nav = SuggestionNav::new(4);
    for _ in 0..4 {
        nav.down();
    }
    assert_eq!(nav.selected(), Some(3));
    nav.set_len(2);
    assert_eq!(nav.selected(), None);
    assert_eq!(nav.len(), 2);
}

#[test]
fn suggestion_nav_keeping_the_list_keeps_a_valid_selection() {
    let mut nav = SuggestionNav::new(4);
    nav.down();
    nav.down();
    assert_eq!(nav.selected(), Some(1));
    nav.set_len(4);
    assert_eq!(nav.selected(), Some(1));
}

#[test]
fn suggestion_nav_set_len_to_zero_clears_the_selection() {
    let mut nav = SuggestionNav::new(3);
    nav.down();
    nav.set_len(0);
    assert_eq!(nav.selected(), None);
}

#[test]
fn suggestion_nav_selected_url_is_none_without_a_selection() {
    let nav = SuggestionNav::new(2);
    let rows = [
        suggestion("https://a.example/"),
        suggestion("https://b.example/"),
    ];
    assert_eq!(nav.selected_url(&rows), None);
}

#[test]
fn suggestion_nav_selected_url_returns_the_selected_row() {
    let mut nav = SuggestionNav::new(2);
    nav.down();
    nav.down();
    let rows = [
        suggestion("https://a.example/"),
        suggestion("https://b.example/"),
    ];
    assert_eq!(nav.selected_url(&rows), Some("https://b.example/"));
}

#[test]
fn suggestion_nav_selected_url_is_none_when_the_list_is_shorter() {
    let mut nav = SuggestionNav::new(4);
    for _ in 0..4 {
        nav.down();
    }
    let rows = [suggestion("https://a.example/")];
    // Selection outlived its list: Return falls back to the typed text.
    assert_eq!(nav.selected_url(&rows), None);
}

#[test]
fn suggestion_nav_enter_uses_typed_text_without_a_selection() {
    let mut nav = SuggestionNav::new(3);
    let rows = [suggestion("https://a.example/")];
    assert_eq!(nav.selected_url(&rows), None);
    nav.reset();
    assert_eq!(nav.selected_url(&rows), None);
}

#[test]
fn truncate_label_keeps_text_that_fits() {
    assert_eq!(truncate_label("example.org", 11), "example.org");
}

#[test]
fn truncate_label_marks_a_shortened_label() {
    assert_eq!(truncate_label("https://example.org/path", 8), "https:/…");
}

#[test]
fn truncate_label_counts_characters_not_bytes() {
    // 4 multibyte characters under a 3-character budget must cut cleanly.
    assert_eq!(truncate_label("日本語の", 3), "日本…");
    assert_eq!(truncate_label("日本語", 3), "日本語");
}

#[test]
fn truncate_label_handles_a_zero_budget() {
    assert_eq!(truncate_label("example.org", 0), "");
}

// ---- settings panel model ----

#[test]
fn settings_rows_render_in_order_and_are_unique() {
    assert_eq!(SettingsRow::ALL.len(), 6);
    let mut seen = Vec::new();
    for row in SettingsRow::ALL {
        assert!(!seen.contains(&row));
        seen.push(row);
    }
    assert_eq!(seen.first(), Some(&SettingsRow::Homepage));
    assert_eq!(seen.last(), Some(&SettingsRow::DoNotTrack));
}

#[test]
fn settings_row_labels_are_non_empty() {
    for row in SettingsRow::ALL {
        assert!(!row.label().is_empty());
    }
}

#[test]
fn settings_toggle_rows_are_the_four_boolean_flags() {
    for row in SettingsRow::ALL {
        assert_eq!(
            row.is_toggle(),
            matches!(
                row,
                SettingsRow::ContentBlocking
                    | SettingsRow::TabGovernor
                    | SettingsRow::RestoreSession
                    | SettingsRow::DoNotTrack
            )
        );
    }
}

#[test]
fn search_engine_names_cover_every_preset() {
    assert_eq!(search_engine_name(&SearchEngine::DuckDuckGo), "DuckDuckGo");
    assert_eq!(search_engine_name(&SearchEngine::Google), "Google");
    assert_eq!(search_engine_name(&SearchEngine::Bing), "Bing");
    assert_eq!(search_engine_name(&SearchEngine::Brave), "Brave");
    assert_eq!(
        search_engine_name(&SearchEngine::Custom("https://x.example/?q=%s".into())),
        "Custom"
    );
}

#[test]
fn custom_search_engine_is_read_only_in_the_panel() {
    let engine = SearchEngine::Custom("https://x.example/?q=%s".into());
    assert_eq!(search_engine_value(&engine), "Custom (read-only)");
}

#[test]
fn cycle_search_engine_forward_walks_the_ring() {
    assert_eq!(
        cycle_search_engine(&SearchEngine::DuckDuckGo, true),
        Some(SearchEngine::Google)
    );
    assert_eq!(
        cycle_search_engine(&SearchEngine::Google, true),
        Some(SearchEngine::Bing)
    );
    assert_eq!(
        cycle_search_engine(&SearchEngine::Bing, true),
        Some(SearchEngine::Brave)
    );
}

#[test]
fn cycle_search_engine_forward_wraps_from_brave() {
    assert_eq!(
        cycle_search_engine(&SearchEngine::Brave, true),
        Some(SearchEngine::DuckDuckGo)
    );
}

#[test]
fn cycle_search_engine_backward_wraps_from_duckduckgo() {
    assert_eq!(
        cycle_search_engine(&SearchEngine::DuckDuckGo, false),
        Some(SearchEngine::Brave)
    );
}

#[test]
fn cycle_search_engine_backward_walks_the_ring() {
    assert_eq!(
        cycle_search_engine(&SearchEngine::Brave, false),
        Some(SearchEngine::Bing)
    );
    assert_eq!(
        cycle_search_engine(&SearchEngine::Google, false),
        Some(SearchEngine::DuckDuckGo)
    );
}

#[test]
fn cycle_search_engine_never_moves_custom() {
    let engine = SearchEngine::Custom("https://x.example/?q=%s".into());
    assert_eq!(cycle_search_engine(&engine, true), None);
    assert_eq!(cycle_search_engine(&engine, false), None);
}

#[test]
fn settings_values_reflect_defaults() {
    let settings = Settings::default();
    assert_eq!(
        settings_row_value(&settings, SettingsRow::Homepage),
        "about:blank"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::SearchEngine),
        "DuckDuckGo"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::ContentBlocking),
        "Off"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::TabGovernor),
        "Off"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::RestoreSession),
        "On"
    );
    assert_eq!(settings_row_value(&settings, SettingsRow::DoNotTrack), "On");
}

#[test]
fn settings_values_reflect_enabled_toggles() {
    let settings = Settings {
        content_blocking_enabled: true,
        tab_governor_enabled: true,
        restore_session: false,
        do_not_track: false,
        ..Settings::default()
    };
    assert_eq!(
        settings_row_value(&settings, SettingsRow::ContentBlocking),
        "On"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::TabGovernor),
        "On"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::RestoreSession),
        "Off"
    );
    assert_eq!(
        settings_row_value(&settings, SettingsRow::DoNotTrack),
        "Off"
    );
}

#[test]
fn content_blocking_note_mentions_restart_and_read_only_path() {
    let settings = Settings {
        content_blocking_list_path: Some(std::path::PathBuf::from("/tmp/list.txt")),
        ..Settings::default()
    };
    let note = settings_row_note(&settings, SettingsRow::ContentBlocking).unwrap();
    assert!(note.contains("restart required"));
    assert!(note.contains("/tmp/list.txt"));
    assert!(note.contains("read-only"));
}

#[test]
fn content_blocking_note_handles_a_missing_path() {
    let note = settings_row_note(&Settings::default(), SettingsRow::ContentBlocking).unwrap();
    assert!(note.contains("none"));
}

#[test]
fn tab_governor_note_is_experimental_and_keeps_discard_off() {
    let note = settings_row_note(&Settings::default(), SettingsRow::TabGovernor).unwrap();
    assert!(note.contains("experimental"));
    assert!(note.contains("native discard stays disabled"));
}

#[test]
fn rows_without_notes_report_none() {
    for row in [
        SettingsRow::Homepage,
        SettingsRow::SearchEngine,
        SettingsRow::RestoreSession,
        SettingsRow::DoNotTrack,
    ] {
        assert_eq!(settings_row_note(&Settings::default(), row), None);
    }
}

#[test]
fn toggle_setting_flips_each_boolean_row() {
    let mut settings = Settings::default();
    assert!(toggle_setting(&mut settings, SettingsRow::ContentBlocking));
    assert!(settings.content_blocking_enabled);
    assert!(toggle_setting(&mut settings, SettingsRow::TabGovernor));
    assert!(settings.tab_governor_enabled);
    assert!(toggle_setting(&mut settings, SettingsRow::RestoreSession));
    assert!(!settings.restore_session);
    assert!(toggle_setting(&mut settings, SettingsRow::DoNotTrack));
    assert!(!settings.do_not_track);
}

#[test]
fn toggle_setting_ignores_non_toggle_rows() {
    let mut settings = Settings::default();
    let before = settings.clone();
    assert!(!toggle_setting(&mut settings, SettingsRow::Homepage));
    assert!(!toggle_setting(&mut settings, SettingsRow::SearchEngine));
    assert_eq!(settings, before);
}

#[test]
fn ephemeral_store_renders_the_private_notice() {
    let store = SettingsStore::ephemeral();
    assert_eq!(
        settings_private_notice(&store),
        Some(SETTINGS_PRIVATE_NOTICE)
    );
}

#[test]
fn on_disk_store_has_no_private_notice() {
    let root = tempfile::tempdir().unwrap();
    let store = SettingsStore::open(root.path()).unwrap();
    assert_eq!(settings_private_notice(&store), None);
}

#[test]
fn commit_homepage_accepts_an_http_url() {
    let mut store = SettingsStore::ephemeral();
    commit_homepage(&mut store, "https://example.com/home").unwrap();
    assert_eq!(store.get().homepage, "https://example.com/home");
}

#[test]
fn commit_homepage_rejects_javascript_and_keeps_the_old_value() {
    let mut store = SettingsStore::ephemeral();
    let old = store.get().homepage.clone();
    let error = commit_homepage(&mut store, "javascript:alert(1)").unwrap_err();
    assert!(error.contains("invalid homepage"));
    assert_eq!(store.get().homepage, old);
}

#[test]
fn commit_homepage_rejects_file_and_keeps_the_old_value() {
    let mut store = SettingsStore::ephemeral();
    commit_homepage(&mut store, "https://example.com/").unwrap();
    let error = commit_homepage(&mut store, "file:///etc/passwd").unwrap_err();
    assert!(error.contains("invalid homepage"));
    assert_eq!(store.get().homepage, "https://example.com/");
}

#[test]
fn commit_homepage_rejects_empty_input() {
    let mut store = SettingsStore::ephemeral();
    let error = commit_homepage(&mut store, "   ").unwrap_err();
    assert!(error.contains("invalid homepage"));
    assert_eq!(store.get().homepage, "about:blank");
}

#[test]
fn commit_search_cycle_advances_and_wraps() {
    let mut store = SettingsStore::ephemeral();
    commit_search_cycle(&mut store, true).unwrap();
    assert_eq!(store.get().search_engine, SearchEngine::Google);
    commit_search_cycle(&mut store, false).unwrap();
    assert_eq!(store.get().search_engine, SearchEngine::DuckDuckGo);
    commit_search_cycle(&mut store, false).unwrap();
    assert_eq!(store.get().search_engine, SearchEngine::Brave);
}

#[test]
fn commit_search_cycle_is_a_no_op_for_custom() {
    let mut store = SettingsStore::ephemeral();
    commit_search_cycle(&mut store, true).unwrap();
    store
        .update(|s| {
            s.search_engine = SearchEngine::Custom("https://x.example/?q=%s".into());
        })
        .unwrap();
    commit_search_cycle(&mut store, true).unwrap();
    assert_eq!(
        store.get().search_engine,
        SearchEngine::Custom("https://x.example/?q=%s".into())
    );
}

#[test]
fn commit_toggle_persists_to_the_store() {
    let mut store = SettingsStore::ephemeral();
    commit_toggle(&mut store, SettingsRow::ContentBlocking).unwrap();
    assert!(store.get().content_blocking_enabled);
    commit_toggle(&mut store, SettingsRow::TabGovernor).unwrap();
    assert!(store.get().tab_governor_enabled);
    commit_toggle(&mut store, SettingsRow::RestoreSession).unwrap();
    assert!(!store.get().restore_session);
    commit_toggle(&mut store, SettingsRow::DoNotTrack).unwrap();
    assert!(!store.get().do_not_track);
}

#[test]
fn ephemeral_commits_never_touch_disk() {
    let mut store = SettingsStore::ephemeral();
    commit_homepage(&mut store, "https://example.com/").unwrap();
    assert!(store.path().is_none());
    assert!(store.is_ephemeral());
}

#[test]
fn invalid_ephemeral_commit_keeps_memory_value() {
    let mut store = SettingsStore::ephemeral();
    commit_homepage(&mut store, "https://example.com/").unwrap();
    assert!(commit_homepage(&mut store, "javascript:alert(1)").is_err());
    assert_eq!(store.get().homepage, "https://example.com/");
}

#[test]
fn settings_row_values_never_panic_for_a_default_document() {
    let settings = Settings::default();
    for row in SettingsRow::ALL {
        let value = settings_row_value(&settings, row);
        assert!(!value.is_empty());
        let _ = settings_row_note(&settings, row);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageKey {
    Zoom(i8),
}

pub fn page_key(key: &str, command: bool) -> Option<PageKey> {
    match (command, key) {
        (true, "+" | "=") => Some(PageKey::Zoom(1)),
        (true, "-" | "_") => Some(PageKey::Zoom(-1)),
        (true, "0") => Some(PageKey::Zoom(0)),
        _ => None,
    }
}

pub fn zoom_step(level: i8, delta: i8) -> i8 {
    if delta == 0 {
        0
    } else {
        level.saturating_add(delta.signum()).clamp(-3, 5)
    }
}

pub fn zoom_percent(level: impl Into<f64>) -> String {
    format!("{:.0}%", 100.0 * 1.2_f64.powf(level.into()))
}

#[cfg(test)]
mod toolbar_tests {
    use super::toolbar_state;

    #[test]
    fn back_enabled_when_can_go_back() {
        assert!(toolbar_state(true, false, false, false).back);
    }

    #[test]
    fn back_disabled_at_history_root() {
        assert!(!toolbar_state(false, true, false, false).back);
    }

    #[test]
    fn forward_enabled_when_can_go_forward() {
        assert!(toolbar_state(false, true, false, false).forward);
    }

    #[test]
    fn forward_disabled_at_history_tip() {
        assert!(!toolbar_state(true, false, true, false).forward);
    }

    #[test]
    fn stop_enabled_while_loading() {
        assert!(toolbar_state(false, false, true, false).stop);
    }

    #[test]
    fn stop_disabled_when_idle() {
        assert!(!toolbar_state(true, true, false, false).stop);
    }

    #[test]
    fn pin_is_actionable_when_unpinned() {
        assert!(toolbar_state(false, false, false, false).pin);
    }

    #[test]
    fn unpin_is_actionable_when_pinned() {
        assert!(toolbar_state(false, false, false, true).pin);
    }

    #[test]
    fn unpinned_tab_shows_pin_label() {
        assert_eq!(toolbar_state(false, false, false, false).pin_label, "Pin");
    }

    #[test]
    fn pinned_tab_shows_unpin_label() {
        assert_eq!(toolbar_state(false, false, false, true).pin_label, "Unpin");
    }

    #[test]
    fn fresh_tab_disables_everything_but_pin() {
        let state = toolbar_state(false, false, false, false);
        assert!(!state.back && !state.forward && !state.stop && state.pin);
    }

    #[test]
    fn loading_tab_enables_stop_and_history_flags() {
        let state = toolbar_state(true, true, true, false);
        assert!(state.back && state.forward && state.stop && state.pin);
    }

    /// Exhaustive matrix: each control tracks exactly its own live flag and
    /// does not leak into the others.
    #[test]
    fn enablement_matrix_tracks_individual_flags() {
        for back in [false, true] {
            for forward in [false, true] {
                for loading in [false, true] {
                    for pinned in [false, true] {
                        let state = toolbar_state(back, forward, loading, pinned);
                        assert_eq!(state.back, back);
                        assert_eq!(state.forward, forward);
                        assert_eq!(state.stop, loading);
                        assert!(state.pin);
                        assert_eq!(state.pin_label, if pinned { "Unpin" } else { "Pin" });
                    }
                }
            }
        }
    }

    #[test]
    fn back_and_forward_are_independent() {
        let back_only = toolbar_state(true, false, false, false);
        assert!(back_only.back);
        assert!(!back_only.forward);
        let forward_only = toolbar_state(false, true, false, false);
        assert!(!forward_only.back);
        assert!(forward_only.forward);
    }

    #[test]
    fn pin_state_does_not_affect_history_or_stop() {
        let pinned = toolbar_state(true, false, true, true);
        let unpinned = toolbar_state(true, false, true, false);
        assert_eq!(
            (pinned.back, pinned.forward, pinned.stop),
            (unpinned.back, unpinned.forward, unpinned.stop)
        );
    }
}

#[cfg(test)]
mod page_tests {
    use super::{PageKey::*, page_key, zoom_percent, zoom_step};
    macro_rules! check {
        ($name:ident, $actual:expr, $expected:expr) => {
            #[test]
            fn $name() {
                assert_eq!($actual, $expected);
            }
        };
    }
    check!(upper, zoom_step(5, 1), 5);
    check!(lower, zoom_step(-3, -1), -3);
    check!(to_upper, zoom_step(4, 1), 5);
    check!(to_lower, zoom_step(-2, -1), -3);
    check!(reset_positive, zoom_step(5, 0), 0);
    check!(reset_negative, zoom_step(-3, 0), 0);
    check!(single_step, zoom_step(0, 100), 1);
    check!(normal, zoom_percent(0), "100%");
    check!(smaller, zoom_percent(-1), "83%");
    check!(larger, zoom_percent(1), "120%");
    check!(max_percent, zoom_percent(5), "249%");
    check!(min_percent, zoom_percent(-3), "58%");
    check!(plus, page_key("+", true), Some(Zoom(1)));
    check!(equals, page_key("=", true), Some(Zoom(1)));
    check!(minus, page_key("-", true), Some(Zoom(-1)));
    check!(zero, page_key("0", true), Some(Zoom(0)));
    check!(plain_zero, page_key("0", false), None);
}

#[cfg(test)]
mod security_tests {
    use super::{AddressSecurity::*, MAX_SECURITY_URL_CHARS, address_security, display_parts};

    #[test]
    fn https_is_secure() {
        assert_eq!(address_security("https://example.com/a?b=c", false), Secure);
    }

    #[test]
    fn uppercase_scheme_is_secure() {
        assert_eq!(address_security("HTTPS://Example.COM/Path", false), Secure);
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(address_security("  https://example.com  ", false), Secure);
        assert_eq!(
            address_security("\u{a0}https://example.com\t", false),
            Secure
        );
    }

    #[test]
    fn http_is_insecure() {
        assert_eq!(address_security("http://example.com/", false), Insecure);
    }

    #[test]
    fn uppercase_http_is_insecure() {
        // Mutation proof #1: a classifier that matched the literal lowercase
        // scheme, or fell through to Other for uppercase, fails here.
        assert_eq!(address_security("HTTP://example.com/", false), Insecure);
    }

    #[test]
    fn about_blank_is_internal() {
        assert_eq!(address_security("about:blank", false), Internal);
        assert_eq!(address_security("ABOUT:BLANK", false), Internal);
    }

    #[test]
    fn about_scheme_is_internal() {
        assert_eq!(address_security("about:config", false), Internal);
    }

    #[test]
    fn empty_is_other() {
        assert_eq!(address_security("", false), Other);
        assert_eq!(address_security("   ", false), Other);
    }

    #[test]
    fn plain_text_is_other() {
        assert_eq!(address_security("search terms", false), Other);
        assert_eq!(address_security("example.com", false), Other);
    }

    #[test]
    fn javascript_is_other() {
        assert_eq!(address_security("javascript:alert(1)", false), Other);
        assert_eq!(address_security("JavaScript:alert(1)", false), Other);
    }

    #[test]
    fn data_is_other() {
        assert_eq!(address_security("data:text/html,<b>x</b>", false), Other);
    }

    #[test]
    fn file_is_other() {
        assert_eq!(address_security("file:///etc/passwd", false), Other);
    }

    #[test]
    fn mailto_and_ftp_are_other() {
        assert_eq!(address_security("mailto:a@b.example", false), Other);
        assert_eq!(address_security("ftp://example.com/", false), Other);
    }

    #[test]
    fn lookalike_domain_is_not_secure() {
        // Mutation proof #2: prefix matching or `starts_with("https")` would
        // call this secure; parsing the scheme does not.
        assert_eq!(address_security("https.evil", false), Other);
        assert_eq!(address_security("https.evil.com/login", false), Other);
    }

    #[test]
    fn lookalike_scheme_is_not_secure() {
        assert_eq!(address_security("httpss://evil.com", false), Other);
        assert_eq!(address_security("htps://evil.com", false), Other);
    }

    #[test]
    fn single_slash_https_is_a_real_https_url() {
        // `https:/evil.com` is not a lookalike scheme: the parser normalises it
        // to `https://evil.com`, which really is HTTPS to host `evil.com`.
        assert_eq!(address_security("https:/evil.com", false), Secure);
        let (prefix, host, _) = display_parts("https:/evil.com");
        assert_eq!(prefix, "https://");
        assert_eq!(host, "evil.com");
    }

    #[test]
    fn scheme_only_is_not_secure() {
        assert_ne!(address_security("https:", false), Secure);
    }

    #[test]
    fn editing_always_wins() {
        assert_eq!(address_security("https://example.com", true), Editing);
        assert_eq!(address_security("junk", true), Editing);
        assert_eq!(address_security("", true), Editing);
    }

    #[test]
    fn userinfo_trap_keeps_true_scheme() {
        // The transport really is HTTPS even though the host is evil.com.
        assert_eq!(
            address_security("https://example.com@evil.com/", false),
            Secure
        );
    }

    #[test]
    fn userinfo_trap_shows_real_host() {
        let (prefix, host, rest) = display_parts("https://example.com@evil.com/login");
        assert_eq!(prefix, "https://");
        assert_eq!(host, "evil.com");
        assert_eq!(rest, "/login");
    }

    #[test]
    fn password_is_never_displayed() {
        let (prefix, host, rest) = display_parts("https://user:secret@example.com/");
        assert_eq!(prefix, "https://");
        assert_eq!(host, "example.com");
        assert_eq!(rest, "/");
        assert!(!prefix.contains("secret") && !host.contains("secret") && !rest.contains("secret"));
    }

    #[test]
    fn display_parts_splits_https() {
        let (prefix, host, rest) = display_parts("https://example.com/path?q=1#top");
        assert_eq!(prefix, "https://");
        assert_eq!(host, "example.com");
        assert_eq!(rest, "/path?q=1#top");
    }

    #[test]
    fn display_parts_keeps_port() {
        let (prefix, host, rest) = display_parts("http://localhost:8080/x");
        assert_eq!(prefix, "http://");
        assert_eq!(host, "localhost:8080");
        assert_eq!(rest, "/x");
    }

    #[test]
    fn display_parts_lowercases_and_strips_whitespace() {
        let (_, host, _) = display_parts("  HTTPS://EXAMPLE.COM/  ");
        assert_eq!(host, "example.com");
    }

    #[test]
    fn display_parts_idn_is_punycode() {
        // Homograph avoidance: Unicode host is shown in ASCII/punycode form.
        let (_, host, _) = display_parts("https://bücher.example/");
        assert_eq!(host, "xn--bcher-kva.example");
        assert!(host.is_ascii());
    }

    #[test]
    fn display_parts_about_has_no_host() {
        let (prefix, host, rest) = display_parts("about:blank");
        assert_eq!(prefix, "about:");
        assert_eq!(host, "");
        assert_eq!(rest, "blank");
    }

    #[test]
    fn display_parts_junk_has_no_host() {
        let (prefix, host, rest) = display_parts("https.evil");
        assert_eq!(prefix, "");
        assert_eq!(host, "");
        assert_eq!(rest, "https.evil");
    }

    #[test]
    fn huge_input_never_panics_and_is_capped() {
        let huge = format!("https://example.com/{}", "a".repeat(100_000));
        assert_eq!(address_security(&huge, false), Secure);
        let (_, host, rest) = display_parts(&huge);
        assert_eq!(host, "example.com");
        assert!(rest.chars().count() <= MAX_SECURITY_URL_CHARS);
        // And a huge unbroken junk string whose truncation could split a char.
        let junk = "é".repeat(100_000);
        assert_eq!(address_security(&junk, false), Other);
        let (_, _, rest) = display_parts(&junk);
        assert!(rest.chars().count() <= MAX_SECURITY_URL_CHARS);
    }

    #[test]
    fn empty_display_parts_are_empty() {
        assert_eq!(
            display_parts(""),
            (String::new(), String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod dropdown_tests {
    use super::{
        MAX_DROPDOWN_ROWS, RowHighlight, SuggestionNav, char_cells, dropdown_rows, elide_to_width,
        normalize_address, row_highlight, search_query_url, text_cells,
    };
    use crate::suggest::{Suggestion, SuggestionKind};
    use rb_storage::session::MAX_TAB_URL_BYTES;
    use rb_storage::settings::SearchEngine;

    fn hit(url: &str, title: &str, kind: SuggestionKind) -> Suggestion {
        Suggestion {
            url: url.into(),
            title: title.into(),
            kind,
        }
    }

    // -- search row presence by input kind ----------------------------------

    #[test]
    fn non_url_input_appends_a_search_row() {
        let rows = dropdown_rows("rust browser", &[], &SearchEngine::DuckDuckGo);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, super::DropdownRowKind::Search);
        assert_eq!(rows[0].title, "Search DuckDuckGo: rust browser");
    }

    #[test]
    fn url_input_gets_no_search_row() {
        for url in ["https://example.com/a", "http://example.com"] {
            let rows = dropdown_rows(url, &[], &SearchEngine::Google);
            assert!(
                normalize_address(url).is_ok(),
                "fixture {url} must classify as a URL"
            );
            assert!(rows.is_empty(), "{url} must not produce a search row");
        }
    }

    #[test]
    fn blank_input_gets_no_search_row() {
        for blank in ["", "   ", "\t"] {
            assert!(dropdown_rows(blank, &[], &SearchEngine::Bing).is_empty());
        }
    }

    #[test]
    fn bare_domain_is_not_a_url_so_it_searches() {
        let rows = dropdown_rows("example.com", &[], &SearchEngine::Brave);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, super::DropdownRowKind::Search);
        assert!(rows[0].url.starts_with("https://search.brave.com/"));
    }

    #[test]
    fn suggestions_keep_order_and_the_search_row_is_last() {
        let hits = vec![
            hit("https://b.example/", "B", SuggestionKind::Bookmark),
            hit("https://a.example/", "A", SuggestionKind::History),
        ];
        let rows = dropdown_rows("search terms", &hits, &SearchEngine::Google);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].kind, super::DropdownRowKind::Bookmark);
        assert_eq!(rows[1].kind, super::DropdownRowKind::History);
        assert_eq!(rows[2].kind, super::DropdownRowKind::Search);
    }

    // -- query encoding -------------------------------------------------------

    #[test]
    fn spaces_are_encoded_in_the_search_url() {
        assert_eq!(
            search_query_url(&SearchEngine::DuckDuckGo, "rust browser").as_deref(),
            Some("https://duckduckgo.com/?q=rust+browser")
        );
    }

    #[test]
    fn unicode_queries_are_percent_encoded_as_utf8() {
        assert_eq!(
            search_query_url(&SearchEngine::DuckDuckGo, "café ☕").as_deref(),
            Some("https://duckduckgo.com/?q=caf%C3%A9+%E2%98%95")
        );
    }

    /// Mutation proof: remove the byte_serialize call and this URL either
    /// breaks the query (`&`, `#`), smuggles whitespace (rejected outright,
    /// yielding `None`), or leaks `%` verbatim — every branch fails the test.
    #[test]
    fn query_metacharacters_can_never_escape_their_parameter() {
        assert_eq!(
            search_query_url(&SearchEngine::Google, "a b&c#d%e+f").as_deref(),
            Some("https://www.google.com/search?q=a+b%26c%23d%25e%2Bf")
        );
    }

    #[test]
    fn a_hostile_query_never_appears_raw_in_the_url() {
        let hostile = "x /y?z&w=v#h 日本 %41";
        let url = search_query_url(&SearchEngine::Bing, hostile).expect("row");
        assert!(!url.contains(' '));
        assert!(!url.contains("&w="));
        assert!(!url.contains("#h"));
        assert!(!url.contains("%41&"));
        assert!(url.starts_with("https://www.bing.com/search?q="));
    }

    #[test]
    fn every_preset_engine_searches_over_https() {
        for engine in [
            SearchEngine::DuckDuckGo,
            SearchEngine::Google,
            SearchEngine::Bing,
            SearchEngine::Brave,
        ] {
            let url = search_query_url(&engine, "q").expect("preset URL");
            assert!(url.starts_with("https://"), "{url} is not https");
        }
    }

    // -- engine variants, incl. Custom templates -------------------------------

    #[test]
    fn custom_template_is_used_verbatim_around_the_encoded_query() {
        let engine = SearchEngine::Custom("https://x.example/?q=%s&ref=ui".into());
        assert_eq!(
            search_query_url(&engine, "a&b").as_deref(),
            Some("https://x.example/?q=a%26b&ref=ui")
        );
    }

    #[test]
    fn template_without_placeholder_yields_no_search_url() {
        let engine = SearchEngine::Custom("https://x.example/search".into());
        assert_eq!(search_query_url(&engine, "q"), None);
    }

    #[test]
    fn template_with_two_placeholders_yields_no_search_url() {
        let engine = SearchEngine::Custom("https://x.example/?a=%s&b=%s".into());
        assert_eq!(search_query_url(&engine, "q"), None);
    }

    #[test]
    fn plain_http_template_never_produces_a_search_url() {
        let engine = SearchEngine::Custom("http://x.example/?q=%s".into());
        assert_eq!(search_query_url(&engine, "q"), None);
    }

    #[test]
    fn oversized_query_yields_no_search_url() {
        let huge = "a".repeat(MAX_TAB_URL_BYTES);
        assert_eq!(search_query_url(&SearchEngine::DuckDuckGo, &huge), None);
    }

    #[test]
    fn search_row_title_names_the_engine() {
        let cases = [
            (SearchEngine::DuckDuckGo, "Search DuckDuckGo: q"),
            (SearchEngine::Google, "Search Google: q"),
            (SearchEngine::Bing, "Search Bing: q"),
            (SearchEngine::Brave, "Search Brave: q"),
            (
                SearchEngine::Custom("https://x.example/?q=%s".into()),
                "Search Custom: q",
            ),
        ];
        for (engine, title) in cases {
            let rows = dropdown_rows("q", &[], &engine);
            assert_eq!(rows[0].title, title);
        }
    }

    #[test]
    fn dropdown_rows_follow_the_configured_custom_engine() {
        let engine = SearchEngine::Custom("https://s.example/find?q=%s".into());
        let rows = dropdown_rows("rust docs", &[], &engine);
        assert_eq!(rows[0].url, "https://s.example/find?q=rust+docs");
    }

    // -- bounded row count -----------------------------------------------------

    #[test]
    fn rows_are_capped_and_the_search_row_keeps_its_slot() {
        let hits: Vec<Suggestion> = (0..MAX_DROPDOWN_ROWS + 4)
            .map(|i| {
                hit(
                    &format!("https://example.com/{i}"),
                    "Example",
                    SuggestionKind::History,
                )
            })
            .collect();
        let rows = dropdown_rows("example", &hits, &SearchEngine::DuckDuckGo);
        assert_eq!(rows.len(), MAX_DROPDOWN_ROWS);
        assert_eq!(rows.last().unwrap().kind, super::DropdownRowKind::Search);
        assert_eq!(
            rows.iter()
                .filter(|r| r.kind == super::DropdownRowKind::Search)
                .count(),
            1
        );
    }

    #[test]
    fn url_input_keeps_every_suggestion_slot() {
        let hits: Vec<Suggestion> = (0..MAX_DROPDOWN_ROWS + 2)
            .map(|i| {
                hit(
                    &format!("https://example.com/{i}"),
                    "",
                    SuggestionKind::History,
                )
            })
            .collect();
        let rows = dropdown_rows("https://example.com/0", &hits, &SearchEngine::DuckDuckGo);
        assert_eq!(rows.len(), MAX_DROPDOWN_ROWS);
        assert_eq!(rows.last().unwrap().kind, super::DropdownRowKind::History);
    }

    // -- selection vs hover in the pure nav state ------------------------------

    #[test]
    fn highlight_prefers_the_keyboard_selection() {
        assert_eq!(row_highlight(true, true), RowHighlight::Selected);
        assert_eq!(row_highlight(true, false), RowHighlight::Selected);
        assert_eq!(row_highlight(false, true), RowHighlight::Hovered);
        assert_eq!(row_highlight(false, false), RowHighlight::Idle);
        // The two states must never collapse onto one another.
        assert_ne!(RowHighlight::Selected, RowHighlight::Hovered);
    }

    #[test]
    fn exactly_one_row_is_selected_while_a_different_row_hovers() {
        let hits = vec![
            hit("https://a.example/", "A", SuggestionKind::Bookmark),
            hit("https://b.example/", "B", SuggestionKind::History),
        ];
        let rows = dropdown_rows("terms", &hits, &SearchEngine::DuckDuckGo);
        let mut nav = SuggestionNav::new(rows.len());
        nav.down();
        nav.down();
        let hover = 0;
        let highlights: Vec<RowHighlight> = (0..rows.len())
            .map(|i| row_highlight(nav.selected() == Some(i), i == hover))
            .collect();
        assert_eq!(
            highlights
                .iter()
                .filter(|h| **h == RowHighlight::Selected)
                .count(),
            1
        );
        assert_eq!(highlights[0], RowHighlight::Hovered); // hovered, not selected
        assert_eq!(highlights[1], RowHighlight::Selected); // keyboard row
        assert_eq!(highlights[2], RowHighlight::Idle);
        assert_eq!(nav.selected(), Some(1));
    }

    #[test]
    fn enter_on_the_search_row_navigates_to_the_search_url() {
        let hits = vec![hit("https://a.example/", "A", SuggestionKind::Bookmark)];
        let rows = dropdown_rows("rust docs", &hits, &SearchEngine::DuckDuckGo);
        let mut nav = SuggestionNav::new(rows.len());
        nav.down(); // first suggestion
        nav.down(); // wraps forward onto the search row
        assert_eq!(nav.selected(), Some(1));
        assert_eq!(
            nav.selected_row_url(&rows),
            Some("https://duckduckgo.com/?q=rust+docs")
        );
        // Up from the first suggestion also wraps to the search row.
        let mut nav = SuggestionNav::new(rows.len());
        nav.down();
        nav.up();
        assert_eq!(nav.selected_row_url(&rows), Some(rows[1].url.as_str()));
    }

    #[test]
    fn a_stale_selection_over_the_search_row_falls_back_to_typed_text() {
        let rows = dropdown_rows("rust", &[], &SearchEngine::DuckDuckGo);
        let mut nav = SuggestionNav::new(rows.len());
        nav.down();
        assert!(nav.selected_row_url(&rows).is_some());
        // The list then loses the row (re-query produced nothing): the stale
        // selection must not keep the search URL as its target.
        nav.set_len(0);
        assert_eq!(nav.selected_row_url(&rows), None);
    }

    // -- width-based eliding ----------------------------------------------------

    #[test]
    fn eliding_leaves_fitting_text_untouched() {
        assert_eq!(elide_to_width("short", 40), "short");
        assert_eq!(elide_to_width("", 5), "");
    }

    #[test]
    fn eliding_cuts_ascii_with_an_ellipsis_inside_the_budget() {
        let elided = elide_to_width("hello world", 6);
        assert_eq!(elided, "hello…");
        assert!(text_cells(&elided) <= 6);
    }

    #[test]
    fn cjk_and_emoji_count_double_width() {
        assert_eq!(char_cells('日'), 2);
        assert_eq!(char_cells('☕'), 2);
        assert_eq!(char_cells('a'), 1);
        assert_eq!(char_cells('\u{200b}'), 0);
        assert_eq!(char_cells('\u{0301}'), 0);
        let elided = elide_to_width("日本語テキスト", 6);
        assert_eq!(elided, "日本…");
        assert_eq!(text_cells(&elided), 5);
    }

    #[test]
    fn combining_marks_never_dangle_after_a_cut() {
        // Accents attached to kept characters survive; a mark whose tail was
        // cut away is pulled back with it instead of dangling before the
        // ellipsis.
        let accented = "éééxample";
        let elided = elide_to_width(accented, 4);
        assert!(text_cells(&elided) <= 4);
        let last = elided.chars().last().unwrap();
        assert_eq!(last, '…');
        let before_ellipsis = elided.chars().nth(elided.chars().count() - 2).unwrap();
        assert_ne!(
            char_cells(before_ellipsis),
            0,
            "cut stranded a zero-width character: {elided:?}"
        );
        // Base char plus its mark stay together when both fit the budget.
        assert_eq!(elide_to_width("éxample", 4), "éxa…");
        // And the mark is dropped (not stranded) when only the base fits.
        assert_eq!(elide_to_width("x\u{301}yz", 2), "x…");
    }

    #[test]
    fn a_family_emoji_is_never_cut_at_its_zwj() {
        let family = "👨\u{200d}👩\u{200d}👧";
        let elided = elide_to_width(family, 4);
        assert!(text_cells(&elided) <= 4);
        assert!(
            !elided.contains('\u{200d}'),
            "dangling ZWJ leaked: {elided:?}"
        );
        assert_eq!(elided, "👨…");
    }

    #[test]
    fn zero_and_one_cell_budgets_stay_sane() {
        assert_eq!(elide_to_width("hello", 0), "");
        assert_eq!(elide_to_width("hello", 1), "…");
        assert_eq!(text_cells(&elide_to_width("hello", 1)), 1);
    }

    #[test]
    fn elided_output_never_exceeds_its_budget() {
        let inputs = [
            "hello",
            "日本語テキスト",
            "👨‍👩‍👧 family 👩🏽‍🚀 café ☕",
            "éxample",
            "~!@#$%^&*()_+-=",
            "mix日本🇯🇵️mixed",
            "a\u{200b}b\u{0301}c\u{fe0f}d",
        ];
        for input in inputs {
            for budget in 0..=16 {
                let elided = elide_to_width(input, budget);
                assert!(
                    text_cells(&elided) <= budget,
                    "{input:?} @ {budget} produced {elided:?} ({} cells)",
                    text_cells(&elided)
                );
            }
        }
    }

    #[test]
    fn elided_output_is_always_valid_unicode_and_starts_the_input() {
        let input = "日本語テキスト 👨‍👩‍👧 ☕";
        for budget in 1..=text_cells(input) {
            let elided = elide_to_width(input, budget);
            let base = elided.strip_suffix('…').unwrap_or(&elided);
            assert!(
                input.starts_with(base),
                "{base:?} is not a prefix of the input"
            );
        }
    }
}
