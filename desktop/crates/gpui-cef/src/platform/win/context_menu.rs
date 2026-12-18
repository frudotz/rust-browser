//! Windows CEF context menu (`CefContextMenuHandler`) and download-save
//! plumbing for `RuntimeStyle::ALLOY`.
//!
//! Pure menu-selection, URL safety, label formatting, and DIB-encoding logic
//! lives in [`logic`] with zero CEF or Win32 dependencies so it is unit-tested
//! without a browser.

use std::{cell::RefCell, path::PathBuf, rc::Rc};

use cef::{rc::Rc as _, *};
use windows::Win32::{
    Foundation::{GlobalFree, HANDLE},
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
    },
};

use super::handlers::Shared;

/// Standard Win32 clipboard format constants (`CF_DIB = 8`, `CF_UNICODETEXT = 13`).
const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;

/// Context-menu actions that must be handled by the host application
/// (opening tabs/windows, web search with app settings, or `view-source:` in a
/// new tab instead of Notepad).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsContextAction {
    /// Open `url` in a new tab of the current browser window.
    OpenTab { url: String, background: bool },
    /// Open `url` in a new browser window.
    OpenWindow { url: String },
    /// Search the web for `query` using the app's configured default search
    /// engine, opening the results in a new tab.
    SearchWeb { query: String },
    /// Open `view-source:<url>` in a new tab of the app (never Notepad).
    ViewSource { url: String },
}

/// Queued download disposition requested by "Save as…" context-menu items or
/// `Webview::download_to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingSaveAs {
    /// Show Windows' native Save As dialog pre-populated in Downloads.
    PromptDialog(String),
    /// Save directly to `path` without prompting.
    ToPath { url: String, path: PathBuf },
}

/// Pure, CEF-free context-menu selection, command mapping, URL safety, and
/// clipboard-DIB formatting logic.
pub(crate) mod logic {
    /// CEF `cef_menu_id_t` built-in command IDs.
    pub(crate) const MENU_ID_BACK: i32 = 100;
    pub(crate) const MENU_ID_FORWARD: i32 = 101;
    pub(crate) const MENU_ID_RELOAD: i32 = 102;
    pub(crate) const MENU_ID_UNDO: i32 = 110;
    pub(crate) const MENU_ID_REDO: i32 = 111;
    pub(crate) const MENU_ID_CUT: i32 = 112;
    pub(crate) const MENU_ID_COPY: i32 = 113;
    pub(crate) const MENU_ID_PASTE: i32 = 114;
    pub(crate) const MENU_ID_PASTE_MATCH_STYLE: i32 = 115;
    pub(crate) const MENU_ID_SELECT_ALL: i32 = 117;
    pub(crate) const MENU_ID_PRINT: i32 = 131;
    pub(crate) const MENU_ID_VIEW_SOURCE: i32 = 132;
    pub(crate) const MENU_ID_USER_FIRST: i32 = 26500;

    /// Maximum spelling suggestions shown in the context menu.
    pub(crate) const MAX_SPELLING_SUGGESTIONS: usize = 5;
    /// Maximum characters of a selection shown in the "Search the web for '…'"
    /// menu label.
    const MAX_SEARCH_LABEL_CHARS: usize = 28;
    /// Maximum characters forwarded to the search engine query.
    const MAX_SEARCH_QUERY_CHARS: usize = 1000;

    const FIRST_SPELLING_ID: i32 = MENU_ID_USER_FIRST + 100;

    /// Media element type under the cursor.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) enum ContextMediaKind {
        #[default]
        None,
        Image,
        Video,
        Audio,
    }

    /// Enabled editing operations reported by CEF's `edit_state_flags`.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct EditFlags {
        pub(crate) can_undo: bool,
        pub(crate) can_redo: bool,
        pub(crate) can_cut: bool,
        pub(crate) can_copy: bool,
        pub(crate) can_paste: bool,
        pub(crate) can_select_all: bool,
    }

    /// Plain-data snapshot of a right-click context, decoupled from CEF FFI.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct ContextParams {
        pub(crate) page_url: String,
        pub(crate) frame_url: String,
        pub(crate) is_subframe: bool,
        pub(crate) link_url: String,
        pub(crate) source_url: String,
        pub(crate) has_image_contents: bool,
        pub(crate) media: ContextMediaKind,
        pub(crate) selection_text: String,
        pub(crate) is_editable: bool,
        pub(crate) misspelled_word: String,
        pub(crate) dictionary_suggestions: Vec<String>,
        pub(crate) can_go_back: bool,
        pub(crate) can_go_forward: bool,
        pub(crate) edit_flags: EditFlags,
        pub(crate) x: i32,
        pub(crate) y: i32,
    }

    /// Command identifier for every item in the Windows context menu.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum MenuCommand {
        // CEF built-ins
        Back,
        Forward,
        Reload,
        Undo,
        Redo,
        Cut,
        Copy,
        Paste,
        PasteAsPlainText,
        SelectAll,
        Print,
        // Custom commands
        OpenLinkInNewTab,
        OpenLinkInNewWindow,
        CopyLinkAddress,
        SaveLinkAs,
        OpenImageInNewTab,
        SaveImageAs,
        CopyImage,
        CopyImageAddress,
        OpenMediaInNewTab,
        SaveMediaAs,
        CopyMediaAddress,
        SavePageAs,
        SearchWeb,
        ViewPageSource,
        ReloadFrame,
        ViewFrameSource,
        Inspect,
        AddToDictionary,
        NoSpellingSuggestions,
        SpellingSuggestion(usize),
    }

    impl MenuCommand {
        pub(crate) fn to_cef_id(self) -> i32 {
            match self {
                Self::Back => MENU_ID_BACK,
                Self::Forward => MENU_ID_FORWARD,
                Self::Reload => MENU_ID_RELOAD,
                Self::Undo => MENU_ID_UNDO,
                Self::Redo => MENU_ID_REDO,
                Self::Cut => MENU_ID_CUT,
                Self::Copy => MENU_ID_COPY,
                Self::Paste => MENU_ID_PASTE,
                Self::PasteAsPlainText => MENU_ID_PASTE_MATCH_STYLE,
                Self::SelectAll => MENU_ID_SELECT_ALL,
                Self::Print => MENU_ID_PRINT,
                Self::OpenLinkInNewTab => MENU_ID_USER_FIRST + 1,
                Self::OpenLinkInNewWindow => MENU_ID_USER_FIRST + 2,
                Self::CopyLinkAddress => MENU_ID_USER_FIRST + 3,
                Self::SaveLinkAs => MENU_ID_USER_FIRST + 4,
                Self::OpenImageInNewTab => MENU_ID_USER_FIRST + 5,
                Self::SaveImageAs => MENU_ID_USER_FIRST + 6,
                Self::CopyImage => MENU_ID_USER_FIRST + 7,
                Self::CopyImageAddress => MENU_ID_USER_FIRST + 8,
                Self::OpenMediaInNewTab => MENU_ID_USER_FIRST + 9,
                Self::SaveMediaAs => MENU_ID_USER_FIRST + 10,
                Self::CopyMediaAddress => MENU_ID_USER_FIRST + 11,
                Self::SavePageAs => MENU_ID_USER_FIRST + 12,
                Self::SearchWeb => MENU_ID_USER_FIRST + 13,
                Self::ViewPageSource => MENU_ID_USER_FIRST + 14,
                Self::ReloadFrame => MENU_ID_USER_FIRST + 15,
                Self::ViewFrameSource => MENU_ID_USER_FIRST + 16,
                Self::Inspect => MENU_ID_USER_FIRST + 17,
                Self::AddToDictionary => MENU_ID_USER_FIRST + 18,
                Self::NoSpellingSuggestions => MENU_ID_USER_FIRST + 19,
                Self::SpellingSuggestion(idx) => FIRST_SPELLING_ID + idx as i32,
            }
        }

        pub(crate) fn from_cef_id(id: i32) -> Option<Self> {
            if (FIRST_SPELLING_ID..FIRST_SPELLING_ID + MAX_SPELLING_SUGGESTIONS as i32)
                .contains(&id)
            {
                return Some(Self::SpellingSuggestion((id - FIRST_SPELLING_ID) as usize));
            }
            match id {
                MENU_ID_BACK => Some(Self::Back),
                MENU_ID_FORWARD => Some(Self::Forward),
                MENU_ID_RELOAD => Some(Self::Reload),
                MENU_ID_UNDO => Some(Self::Undo),
                MENU_ID_REDO => Some(Self::Redo),
                MENU_ID_CUT => Some(Self::Cut),
                MENU_ID_COPY => Some(Self::Copy),
                MENU_ID_PASTE => Some(Self::Paste),
                MENU_ID_PASTE_MATCH_STYLE => Some(Self::PasteAsPlainText),
                MENU_ID_SELECT_ALL => Some(Self::SelectAll),
                MENU_ID_PRINT => Some(Self::Print),
                // Always intercept CEF's default View Source ID so it routes to
                // the app's new-tab `view-source:` path instead of Notepad.
                MENU_ID_VIEW_SOURCE => Some(Self::ViewPageSource),
                x if x == MENU_ID_USER_FIRST + 1 => Some(Self::OpenLinkInNewTab),
                x if x == MENU_ID_USER_FIRST + 2 => Some(Self::OpenLinkInNewWindow),
                x if x == MENU_ID_USER_FIRST + 3 => Some(Self::CopyLinkAddress),
                x if x == MENU_ID_USER_FIRST + 4 => Some(Self::SaveLinkAs),
                x if x == MENU_ID_USER_FIRST + 5 => Some(Self::OpenImageInNewTab),
                x if x == MENU_ID_USER_FIRST + 6 => Some(Self::SaveImageAs),
                x if x == MENU_ID_USER_FIRST + 7 => Some(Self::CopyImage),
                x if x == MENU_ID_USER_FIRST + 8 => Some(Self::CopyImageAddress),
                x if x == MENU_ID_USER_FIRST + 9 => Some(Self::OpenMediaInNewTab),
                x if x == MENU_ID_USER_FIRST + 10 => Some(Self::SaveMediaAs),
                x if x == MENU_ID_USER_FIRST + 11 => Some(Self::CopyMediaAddress),
                x if x == MENU_ID_USER_FIRST + 12 => Some(Self::SavePageAs),
                x if x == MENU_ID_USER_FIRST + 13 => Some(Self::SearchWeb),
                x if x == MENU_ID_USER_FIRST + 14 => Some(Self::ViewPageSource),
                x if x == MENU_ID_USER_FIRST + 15 => Some(Self::ReloadFrame),
                x if x == MENU_ID_USER_FIRST + 16 => Some(Self::ViewFrameSource),
                x if x == MENU_ID_USER_FIRST + 17 => Some(Self::Inspect),
                x if x == MENU_ID_USER_FIRST + 18 => Some(Self::AddToDictionary),
                x if x == MENU_ID_USER_FIRST + 19 => Some(Self::NoSpellingSuggestions),
                _ => None,
            }
        }
    }

    /// One row in the built popup menu.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum MenuEntry {
        Item {
            command: MenuCommand,
            label: String,
            enabled: bool,
        },
        Separator,
    }

    impl MenuEntry {
        fn item(command: MenuCommand, label: impl Into<String>, enabled: bool) -> Self {
            Self::Item {
                command,
                label: label.into(),
                enabled,
            }
        }
    }

    pub(crate) fn is_web_url(url: &str) -> bool {
        let prefix = url.get(..8).unwrap_or(url).to_ascii_lowercase();
        prefix.starts_with("http://") || prefix.starts_with("https://")
    }

    fn starts_with_scheme(url: &str, scheme: &str) -> bool {
        url.get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    }

    /// Whether `url` clicked from `page_url` may be opened in a new tab or
    /// window (blocks `javascript:` and cross-origin `file:` escapes).
    pub(crate) fn is_openable_in_tab(url: &str, page_url: &str) -> bool {
        is_web_url(url)
            || starts_with_scheme(url, "blob:")
            || (starts_with_scheme(url, "file:") && starts_with_scheme(page_url, "file:"))
    }

    /// Whether `url` can be downloaded via "Save as…".
    pub(crate) fn is_saveable_url(url: &str) -> bool {
        is_web_url(url) || starts_with_scheme(url, "data:") || starts_with_scheme(url, "blob:")
    }

    /// Returns `Some("view-source:<url>")` when `url` is a viewable document
    /// URL (and not already a `view-source:` URL).
    pub(crate) fn view_source_url(url: &str) -> Option<String> {
        if starts_with_scheme(url, "view-source:") {
            return None;
        }
        (is_web_url(url) || starts_with_scheme(url, "file:")).then(|| format!("view-source:{url}"))
    }

    /// Escapes `&` so Win32 popup menus render literal ampersands instead of
    /// mnemonic underlines.
    pub(crate) fn escape_mnemonic(text: &str) -> String {
        text.replace('&', "&&")
    }

    fn one_line(text: &str, limit: usize) -> String {
        let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
        match collapsed.char_indices().nth(limit) {
            Some((end, _)) => format!("{}…", &collapsed[..end]),
            None => collapsed,
        }
    }

    /// Formats a selection for the `"Search the web for '<selection>'"` label.
    pub(crate) fn format_selection_label(selection: &str) -> String {
        escape_mnemonic(&one_line(selection, MAX_SEARCH_LABEL_CHARS))
    }

    /// Normalizes a text selection into the query string passed to the app's
    /// configured search engine.
    pub(crate) fn search_query_from_selection(selection: &str) -> String {
        let collapsed = selection.split_whitespace().collect::<Vec<_>>().join(" ");
        match collapsed.char_indices().nth(MAX_SEARCH_QUERY_CHARS) {
            Some((end, _)) => collapsed[..end].to_string(),
            None => collapsed,
        }
    }

    fn push_group(menu: &mut Vec<MenuEntry>, group: Vec<MenuEntry>) {
        if group.is_empty() {
            return;
        }
        if !menu.is_empty() && !matches!(menu.last(), Some(MenuEntry::Separator)) {
            menu.push(MenuEntry::Separator);
        }
        menu.extend(group);
    }

    fn spelling_group(params: &ContextParams) -> Vec<MenuEntry> {
        if !params.is_editable || params.misspelled_word.is_empty() {
            return Vec::new();
        }
        let mut entries: Vec<MenuEntry> = params
            .dictionary_suggestions
            .iter()
            .take(MAX_SPELLING_SUGGESTIONS)
            .enumerate()
            .map(|(index, word)| {
                MenuEntry::item(
                    MenuCommand::SpellingSuggestion(index),
                    escape_mnemonic(word),
                    true,
                )
            })
            .collect();
        if entries.is_empty() {
            entries.push(MenuEntry::item(
                MenuCommand::NoSpellingSuggestions,
                "No spelling suggestions",
                false,
            ));
        }
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::item(
            MenuCommand::AddToDictionary,
            "Add to dictionary",
            true,
        ));
        entries
    }

    fn link_group(params: &ContextParams) -> Vec<MenuEntry> {
        if params.link_url.is_empty() {
            return Vec::new();
        }
        let mut entries = Vec::new();
        if is_openable_in_tab(&params.link_url, &params.page_url) {
            entries.push(MenuEntry::item(
                MenuCommand::OpenLinkInNewTab,
                "Open link in new tab",
                true,
            ));
            entries.push(MenuEntry::item(
                MenuCommand::OpenLinkInNewWindow,
                "Open link in new window",
                true,
            ));
        }
        if is_saveable_url(&params.link_url) {
            entries.push(MenuEntry::item(
                MenuCommand::SaveLinkAs,
                "Save link as…",
                true,
            ));
        }
        entries.push(MenuEntry::item(
            MenuCommand::CopyLinkAddress,
            "Copy link address",
            true,
        ));
        entries
    }

    fn image_group(params: &ContextParams) -> Vec<MenuEntry> {
        if params.media != ContextMediaKind::Image {
            return Vec::new();
        }
        let mut entries = Vec::new();
        let has_src = !params.source_url.is_empty();
        if has_src && is_openable_in_tab(&params.source_url, &params.page_url) {
            entries.push(MenuEntry::item(
                MenuCommand::OpenImageInNewTab,
                "Open image in new tab",
                true,
            ));
        }
        if has_src && is_saveable_url(&params.source_url) {
            entries.push(MenuEntry::item(
                MenuCommand::SaveImageAs,
                "Save image as…",
                true,
            ));
        }
        if params.has_image_contents || has_src {
            entries.push(MenuEntry::item(
                MenuCommand::CopyImage,
                "Copy image",
                has_src,
            ));
        }
        if has_src {
            entries.push(MenuEntry::item(
                MenuCommand::CopyImageAddress,
                "Copy image address",
                true,
            ));
        }
        entries
    }

    fn media_group(params: &ContextParams) -> Vec<MenuEntry> {
        let noun = match params.media {
            ContextMediaKind::Video => "video",
            ContextMediaKind::Audio => "audio",
            ContextMediaKind::None | ContextMediaKind::Image => return Vec::new(),
        };
        if params.source_url.is_empty() {
            return Vec::new();
        }
        let mut entries = Vec::new();
        if is_openable_in_tab(&params.source_url, &params.page_url) {
            entries.push(MenuEntry::item(
                MenuCommand::OpenMediaInNewTab,
                format!("Open {noun} in new tab"),
                true,
            ));
        }
        if is_saveable_url(&params.source_url) {
            entries.push(MenuEntry::item(
                MenuCommand::SaveMediaAs,
                format!("Save {noun} as…"),
                true,
            ));
        }
        entries.push(MenuEntry::item(
            MenuCommand::CopyMediaAddress,
            format!("Copy {noun} address"),
            true,
        ));
        entries
    }

    fn editable_group(params: &ContextParams) -> Vec<MenuEntry> {
        if !params.is_editable {
            return Vec::new();
        }
        let f = params.edit_flags;
        let mut entries = vec![
            MenuEntry::item(MenuCommand::Undo, "Undo", f.can_undo),
            MenuEntry::item(MenuCommand::Redo, "Redo", f.can_redo),
            MenuEntry::Separator,
            MenuEntry::item(MenuCommand::Cut, "Cut", f.can_cut),
            MenuEntry::item(MenuCommand::Copy, "Copy", f.can_copy),
            MenuEntry::item(MenuCommand::Paste, "Paste", f.can_paste),
            MenuEntry::item(
                MenuCommand::PasteAsPlainText,
                "Paste as plain text",
                f.can_paste,
            ),
            MenuEntry::item(MenuCommand::SelectAll, "Select all", f.can_select_all),
        ];
        let label = format_selection_label(&params.selection_text);
        if !label.is_empty() {
            entries.push(MenuEntry::Separator);
            entries.push(MenuEntry::item(
                MenuCommand::SearchWeb,
                format!("Search the web for '{label}'"),
                true,
            ));
        }
        entries
    }

    fn selection_group(params: &ContextParams) -> Vec<MenuEntry> {
        if params.is_editable {
            return Vec::new();
        }
        let label = format_selection_label(&params.selection_text);
        if label.is_empty() {
            return Vec::new();
        }
        vec![
            MenuEntry::item(MenuCommand::Copy, "Copy", true),
            MenuEntry::item(
                MenuCommand::SearchWeb,
                format!("Search the web for '{label}'"),
                true,
            ),
            MenuEntry::Separator,
            MenuEntry::item(MenuCommand::Print, "Print…", true),
        ]
    }

    fn page_group(params: &ContextParams) -> Vec<MenuEntry> {
        let mut entries = vec![
            MenuEntry::item(MenuCommand::Back, "Back", params.can_go_back),
            MenuEntry::item(MenuCommand::Forward, "Forward", params.can_go_forward),
            MenuEntry::item(MenuCommand::Reload, "Reload", true),
            MenuEntry::Separator,
        ];
        if is_saveable_url(&params.page_url) {
            entries.push(MenuEntry::item(MenuCommand::SavePageAs, "Save as…", true));
        }
        entries.push(MenuEntry::item(MenuCommand::Print, "Print…", true));

        if params.is_subframe {
            entries.push(MenuEntry::Separator);
            entries.push(MenuEntry::item(
                MenuCommand::ReloadFrame,
                "Reload frame",
                true,
            ));
            if view_source_url(&params.frame_url).is_some() {
                entries.push(MenuEntry::item(
                    MenuCommand::ViewFrameSource,
                    "View frame source",
                    true,
                ));
            }
        }

        entries.push(MenuEntry::Separator);
        if view_source_url(&params.page_url).is_some() {
            entries.push(MenuEntry::item(
                MenuCommand::ViewPageSource,
                "View page source",
                true,
            ));
        }
        entries.push(MenuEntry::item(MenuCommand::Inspect, "Inspect", true));
        entries
    }

    /// Builds the complete Windows context menu for `params` (Chrome-consistent
    /// English wording, Cast-free).
    pub(crate) fn build_menu(params: &ContextParams) -> Vec<MenuEntry> {
        let mut menu = Vec::new();
        push_group(&mut menu, spelling_group(params));
        push_group(&mut menu, link_group(params));
        push_group(&mut menu, image_group(params));
        push_group(&mut menu, media_group(params));
        push_group(&mut menu, editable_group(params));
        push_group(&mut menu, selection_group(params));

        if menu.is_empty() {
            return page_group(params);
        }

        push_group(
            &mut menu,
            vec![MenuEntry::item(MenuCommand::Inspect, "Inspect", true)],
        );
        menu
    }

    /// Encodes a top-down 32bpp BGRA image (`width x height`) as a Win32
    /// bottom-up `CF_DIB` (`BITMAPINFOHEADER` + BGRA rows) payload.
    pub(crate) fn bgra_to_dib_bytes(width: i32, height: i32, bgra: &[u8]) -> Option<Vec<u8>> {
        if width <= 0 || height <= 0 {
            return None;
        }
        let w = width as usize;
        let h = height as usize;
        let row_bytes = w.checked_mul(4)?;
        let pixel_bytes = row_bytes.checked_mul(h)?;
        if bgra.len() < pixel_bytes {
            return None;
        }
        let header_size: u32 = 40;
        let image_size = u32::try_from(pixel_bytes).ok()?;
        let mut out = Vec::with_capacity(header_size as usize + pixel_bytes);
        // BITMAPINFOHEADER (40 bytes, little-endian)
        out.extend_from_slice(&header_size.to_le_bytes()); // biSize
        out.extend_from_slice(&width.to_le_bytes()); // biWidth
        out.extend_from_slice(&height.to_le_bytes()); // biHeight (>0 = bottom-up DIB)
        out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
        out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
        out.extend_from_slice(&image_size.to_le_bytes()); // biSizeImage
        out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
        out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
        out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
        out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant
                                                    // Flip top-down rows into bottom-up DIB row order.
        for row in (0..h).rev() {
            let start = row * row_bytes;
            out.extend_from_slice(&bgra[start..start + row_bytes]);
        }
        Some(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn labels(entries: &[MenuEntry]) -> Vec<String> {
            entries
                .iter()
                .map(|entry| match entry {
                    MenuEntry::Item { label, .. } => label.clone(),
                    MenuEntry::Separator => "-".into(),
                })
                .collect()
        }

        fn web_page() -> ContextParams {
            ContextParams {
                page_url: "https://example.com/article".into(),
                can_go_back: true,
                can_go_forward: false,
                ..Default::default()
            }
        }

        #[test]
        fn plain_page_menu_matches_chrome_and_is_cast_free() {
            let menu = build_menu(&web_page());
            assert_eq!(
                labels(&menu),
                [
                    "Back",
                    "Forward",
                    "Reload",
                    "-",
                    "Save as…",
                    "Print…",
                    "-",
                    "View page source",
                    "Inspect",
                ]
            );
            assert!(!labels(&menu).iter().any(|l| l.contains("Cast")));
            assert!(matches!(
                &menu[0],
                MenuEntry::Item {
                    command: MenuCommand::Back,
                    enabled: true,
                    ..
                }
            ));
            assert!(matches!(
                &menu[1],
                MenuEntry::Item {
                    command: MenuCommand::Forward,
                    enabled: false,
                    ..
                }
            ));
        }

        #[test]
        fn non_web_page_omits_save_and_view_source() {
            let params = ContextParams {
                page_url: "view-source:https://example.com/".into(),
                ..Default::default()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                ["Back", "Forward", "Reload", "-", "Print…", "-", "Inspect"]
            );
        }

        #[test]
        fn subframe_page_offers_reload_and_view_frame_source() {
            let params = ContextParams {
                is_subframe: true,
                frame_url: "https://embed.example.com/widget".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                [
                    "Back",
                    "Forward",
                    "Reload",
                    "-",
                    "Save as…",
                    "Print…",
                    "-",
                    "Reload frame",
                    "View frame source",
                    "-",
                    "View page source",
                    "Inspect",
                ]
            );
        }

        #[test]
        fn link_context_offers_tab_window_save_and_copy() {
            let params = ContextParams {
                link_url: "https://rust-lang.org/".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                [
                    "Open link in new tab",
                    "Open link in new window",
                    "Save link as…",
                    "Copy link address",
                    "-",
                    "Inspect",
                ]
            );
        }

        #[test]
        fn javascript_and_cross_scheme_file_links_cannot_open_or_save() {
            let js = ContextParams {
                link_url: "javascript:alert(1)".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&js)),
                ["Copy link address", "-", "Inspect"]
            );

            let file_from_web = ContextParams {
                link_url: "file:///C:/Windows/System32/calc.exe".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&file_from_web)),
                ["Copy link address", "-", "Inspect"]
            );

            assert!(is_openable_in_tab("file:///C:/a.html", "file:///C:/b.html"));
        }

        #[test]
        fn image_context_offers_open_save_copy_image_and_copy_address() {
            let params = ContextParams {
                media: ContextMediaKind::Image,
                source_url: "https://example.com/photo.png".into(),
                has_image_contents: true,
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                [
                    "Open image in new tab",
                    "Save image as…",
                    "Copy image",
                    "Copy image address",
                    "-",
                    "Inspect",
                ]
            );
        }

        #[test]
        fn linked_image_offers_both_link_and_image_groups() {
            let params = ContextParams {
                link_url: "https://example.com/gallery".into(),
                media: ContextMediaKind::Image,
                source_url: "https://example.com/thumb.jpg".into(),
                has_image_contents: true,
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                [
                    "Open link in new tab",
                    "Open link in new window",
                    "Save link as…",
                    "Copy link address",
                    "-",
                    "Open image in new tab",
                    "Save image as…",
                    "Copy image",
                    "Copy image address",
                    "-",
                    "Inspect",
                ]
            );
        }

        #[test]
        fn video_and_audio_contexts_offer_media_url_actions() {
            let video = ContextParams {
                media: ContextMediaKind::Video,
                source_url: "https://example.com/clip.mp4".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&video)),
                [
                    "Open video in new tab",
                    "Save video as…",
                    "Copy video address",
                    "-",
                    "Inspect",
                ]
            );

            let audio = ContextParams {
                media: ContextMediaKind::Audio,
                source_url: "https://example.com/track.mp3".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&audio)),
                [
                    "Open audio in new tab",
                    "Save audio as…",
                    "Copy audio address",
                    "-",
                    "Inspect",
                ]
            );
        }

        #[test]
        fn selection_context_offers_copy_search_and_escapes_ampersands() {
            let params = ContextParams {
                selection_text: "  R&D\n  team  ".into(),
                ..web_page()
            };
            assert_eq!(
                labels(&build_menu(&params)),
                [
                    "Copy",
                    "Search the web for 'R&&D team'",
                    "-",
                    "Print…",
                    "-",
                    "Inspect",
                ]
            );
            assert_eq!(search_query_from_selection("  R&D\n  team  "), "R&D team");
        }

        #[test]
        fn editable_context_offers_all_edit_commands_and_spelling() {
            let params = ContextParams {
                is_editable: true,
                misspelled_word: "teh".into(),
                dictionary_suggestions: vec!["the".into(), "ten".into()],
                selection_text: "teh".into(),
                edit_flags: EditFlags {
                    can_undo: true,
                    can_redo: false,
                    can_cut: true,
                    can_copy: true,
                    can_paste: true,
                    can_select_all: true,
                },
                ..web_page()
            };
            let menu = build_menu(&params);
            assert_eq!(
                labels(&menu),
                [
                    "the",
                    "ten",
                    "-",
                    "Add to dictionary",
                    "-",
                    "Undo",
                    "Redo",
                    "-",
                    "Cut",
                    "Copy",
                    "Paste",
                    "Paste as plain text",
                    "Select all",
                    "-",
                    "Search the web for 'teh'",
                    "-",
                    "Inspect",
                ]
            );
            let redo = menu
                .iter()
                .find(|e| {
                    matches!(
                        e,
                        MenuEntry::Item {
                            command: MenuCommand::Redo,
                            ..
                        }
                    )
                })
                .unwrap();
            assert!(matches!(redo, MenuEntry::Item { enabled: false, .. }));
        }

        #[test]
        fn command_ids_roundtrip_and_intercept_default_view_source() {
            let all = [
                MenuCommand::Back,
                MenuCommand::Forward,
                MenuCommand::Reload,
                MenuCommand::Undo,
                MenuCommand::Redo,
                MenuCommand::Cut,
                MenuCommand::Copy,
                MenuCommand::Paste,
                MenuCommand::PasteAsPlainText,
                MenuCommand::SelectAll,
                MenuCommand::Print,
                MenuCommand::OpenLinkInNewTab,
                MenuCommand::OpenLinkInNewWindow,
                MenuCommand::CopyLinkAddress,
                MenuCommand::SaveLinkAs,
                MenuCommand::OpenImageInNewTab,
                MenuCommand::SaveImageAs,
                MenuCommand::CopyImage,
                MenuCommand::CopyImageAddress,
                MenuCommand::OpenMediaInNewTab,
                MenuCommand::SaveMediaAs,
                MenuCommand::CopyMediaAddress,
                MenuCommand::SavePageAs,
                MenuCommand::SearchWeb,
                MenuCommand::ViewPageSource,
                MenuCommand::ReloadFrame,
                MenuCommand::ViewFrameSource,
                MenuCommand::Inspect,
                MenuCommand::AddToDictionary,
                MenuCommand::NoSpellingSuggestions,
                MenuCommand::SpellingSuggestion(0),
                MenuCommand::SpellingSuggestion(MAX_SPELLING_SUGGESTIONS - 1),
            ];
            let mut seen = std::collections::HashSet::new();
            for cmd in all {
                let id = cmd.to_cef_id();
                assert!(seen.insert(id), "duplicate menu id {id} for {cmd:?}");
                assert_eq!(MenuCommand::from_cef_id(id), Some(cmd));
            }
            // CEF's default MENU_ID_VIEW_SOURCE must route to ViewPageSource.
            assert_eq!(
                MenuCommand::from_cef_id(MENU_ID_VIEW_SOURCE),
                Some(MenuCommand::ViewPageSource)
            );
        }

        #[test]
        fn bgra_to_dib_writes_valid_bottom_up_header_and_flips_rows() {
            // 1x2 image: top row = [1, 2, 3, 255], bottom row = [10, 20, 30, 255]
            let src = [1u8, 2, 3, 255, 10, 20, 30, 255];
            let dib = bgra_to_dib_bytes(1, 2, &src).expect("valid DIB");
            assert_eq!(dib.len(), 40 + 8);
            assert_eq!(u32::from_le_bytes(dib[0..4].try_into().unwrap()), 40);
            assert_eq!(i32::from_le_bytes(dib[4..8].try_into().unwrap()), 1);
            assert_eq!(i32::from_le_bytes(dib[8..12].try_into().unwrap()), 2);
            assert_eq!(u16::from_le_bytes(dib[14..16].try_into().unwrap()), 32);
            // Bottom-up: row 1 comes first, then row 0.
            assert_eq!(&dib[40..44], &[10, 20, 30, 255]);
            assert_eq!(&dib[44..48], &[1, 2, 3, 255]);
            assert!(bgra_to_dib_bytes(0, 2, &src).is_none());
            assert!(bgra_to_dib_bytes(2, 2, &src).is_none());
        }
    }
}

fn cef_text(value: &CefStringUserfree) -> String {
    CefStringUtf16::from(value).to_string()
}

fn extract_params(browser: &Browser, params: &ContextMenuParams) -> logic::ContextParams {
    let mut page_url = cef_text(&params.page_url());
    if page_url.is_empty() {
        if let Some(main) = browser.main_frame() {
            page_url = cef_text(&main.url());
        }
    }

    let type_flags = params.type_flags().as_ref().0;
    let is_subframe =
        (type_flags & cef::sys::cef_context_menu_type_flags_t::CM_TYPEFLAG_FRAME.0) != 0;

    let edit_raw = params.edit_state_flags().as_ref().0;
    let edit_flags = logic::EditFlags {
        can_undo: (edit_raw
            & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_UNDO.0)
            != 0,
        can_redo: (edit_raw
            & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_REDO.0)
            != 0,
        can_cut: (edit_raw & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_CUT.0)
            != 0,
        can_copy: (edit_raw
            & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_COPY.0)
            != 0,
        can_paste: (edit_raw
            & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_PASTE.0)
            != 0,
        can_select_all: (edit_raw
            & cef::sys::cef_context_menu_edit_state_flags_t::CM_EDITFLAG_CAN_SELECT_ALL.0)
            != 0,
    };

    let mut suggestions = CefStringList::new();
    params.dictionary_suggestions(Some(&mut suggestions));

    logic::ContextParams {
        page_url,
        frame_url: cef_text(&params.frame_url()),
        is_subframe,
        link_url: cef_text(&params.link_url()),
        source_url: cef_text(&params.source_url()),
        has_image_contents: params.has_image_contents() != 0,
        media: match params.media_type() {
            ContextMenuMediaType::IMAGE => logic::ContextMediaKind::Image,
            ContextMenuMediaType::VIDEO => logic::ContextMediaKind::Video,
            ContextMenuMediaType::AUDIO => logic::ContextMediaKind::Audio,
            _ => logic::ContextMediaKind::None,
        },
        selection_text: cef_text(&params.selection_text()),
        is_editable: params.is_editable() != 0,
        misspelled_word: cef_text(&params.misspelled_word()),
        dictionary_suggestions: super::handlers::strings(&suggestions),
        can_go_back: browser.can_go_back() != 0,
        can_go_forward: browser.can_go_forward() != 0,
        edit_flags,
        x: params.xcoord(),
        y: params.ycoord(),
    }
}

/// Writes `bytes` to the Windows clipboard under `format`.
fn copy_bytes_to_clipboard(format: u32, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // SAFETY: Standard Win32 global memory + clipboard ownership protocol.
    // `SetClipboardData` takes ownership of `hmem` on success; on any failure
    // before ownership transfers, `GlobalFree` releases `hmem`.
    unsafe {
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, bytes.len()) else {
            return false;
        };
        let dst = GlobalLock(hmem);
        if dst.is_null() {
            let _ = GlobalFree(Some(hmem));
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        let _ = GlobalUnlock(hmem);

        if OpenClipboard(None).is_err() {
            let _ = GlobalFree(Some(hmem));
            return false;
        }
        if EmptyClipboard().is_err() {
            let _ = CloseClipboard();
            let _ = GlobalFree(Some(hmem));
            return false;
        }
        let placed = SetClipboardData(format, Some(HANDLE(hmem.0))).is_ok();
        let _ = CloseClipboard();
        if !placed {
            let _ = GlobalFree(Some(hmem));
        }
        placed
    }
}

fn copy_text_to_clipboard(text: &str) {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a contiguous `Vec<u16>`; reinterpreting as a byte slice
    // of `wide.len() * 2` bytes is valid on little-endian Windows.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            wide.as_ptr().cast::<u8>(),
            wide.len() * std::mem::size_of::<u16>(),
        )
    };
    let _ = copy_bytes_to_clipboard(CF_UNICODETEXT, bytes);
}

wrap_download_image_callback! {
    struct CopyImageCallback;

    impl DownloadImageCallback {
        fn on_download_image_finished(
            &self,
            _image_url: Option<&CefString>,
            _http_status_code: ::std::os::raw::c_int,
            image: Option<&mut Image>,
        ) {
            let Some(image) = image else {
                return;
            };
            if image.is_empty() != 0 {
                return;
            }
            let mut width: i32 = 0;
            let mut height: i32 = 0;
            let Some(binary) = image.as_bitmap(
                1.0,
                ColorType::BGRA_8888,
                AlphaType::POSTMULTIPLIED,
                Some(&mut width),
                Some(&mut height),
            ) else {
                return;
            };
            let size = binary.size();
            if width <= 0 || height <= 0 || size == 0 {
                return;
            }
            let mut bgra = vec![0u8; size];
            let copied = binary.data(Some(&mut bgra), 0);
            if copied == 0 {
                return;
            }
            if let Some(dib) = logic::bgra_to_dib_bytes(width, height, &bgra[..copied]) {
                let _ = copy_bytes_to_clipboard(CF_DIB, &dib);
            }
        }
    }
}

fn start_save_as_download(shared: &Shared, host: &BrowserHost, url: &str) {
    if !logic::is_saveable_url(url) {
        return;
    }
    shared.request_save_as_download(PendingSaveAs::PromptDialog(url.to_string()));
    let cef_url = CefString::from(url);
    host.start_download(Some(&cef_url));
}

wrap_context_menu_handler! {
    pub(crate) struct GpuiCefWinContextMenuHandler {
        shared: Rc<Shared>,
        last_params: Rc<RefCell<Option<logic::ContextParams>>>,
    }

    impl ContextMenuHandler {
        fn on_before_context_menu(
            &self,
            browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            params: Option<&mut ContextMenuParams>,
            model: Option<&mut MenuModel>,
        ) {
            let (Some(browser), Some(params), Some(model)) = (browser, params, model) else {
                return;
            };
            if self.shared.is_pointer_locked() {
                model.clear();
                return;
            }
            let ctx = extract_params(browser, params);
            let entries = logic::build_menu(&ctx);
            *self.last_params.borrow_mut() = Some(ctx);

            model.clear();
            for entry in entries {
                match entry {
                    logic::MenuEntry::Separator => {
                        model.add_separator();
                    }
                    logic::MenuEntry::Item {
                        command,
                        label,
                        enabled,
                    } => {
                        let id = command.to_cef_id();
                        model.add_item(id, Some(&label.as_str().into()));
                        if !enabled {
                            model.set_enabled(id, 0);
                        }
                    }
                }
            }
        }

        fn run_context_menu(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _params: Option<&mut ContextMenuParams>,
            _model: Option<&mut MenuModel>,
            _callback: Option<&mut RunContextMenuCallback>,
        ) -> ::std::os::raw::c_int {
            // Return 0 so CEF shows the native Windows popup menu populated in
            // `on_before_context_menu`.
            0
        }

        fn on_context_menu_command(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            params: Option<&mut ContextMenuParams>,
            command_id: ::std::os::raw::c_int,
            _event_flags: EventFlags,
        ) -> ::std::os::raw::c_int {
            let Some(command) = logic::MenuCommand::from_cef_id(command_id) else {
                return 0;
            };
            let target = self
                .last_params
                .borrow_mut()
                .take()
                .or_else(|| match (browser.as_deref(), params.as_deref()) {
                    (Some(b), Some(p)) => Some(extract_params(b, p)),
                    _ => None,
                })
                .unwrap_or_default();

            match command {
                // Delegate standard navigation & basic editing commands to CEF.
                logic::MenuCommand::Back
                | logic::MenuCommand::Forward
                | logic::MenuCommand::Reload
                | logic::MenuCommand::Undo
                | logic::MenuCommand::Redo
                | logic::MenuCommand::Cut
                | logic::MenuCommand::Copy
                | logic::MenuCommand::Paste
                | logic::MenuCommand::SelectAll => 0,

                logic::MenuCommand::PasteAsPlainText => {
                    if let Some(frame) = frame {
                        frame.paste_and_match_style();
                    } else if let Some(focused) = browser.and_then(|b| b.focused_frame()) {
                        focused.paste_and_match_style();
                    }
                    1
                }

                logic::MenuCommand::Print => {
                    if let Some(host) = browser.and_then(|b| b.host()) {
                        host.print();
                    }
                    1
                }

                logic::MenuCommand::OpenLinkInNewTab => {
                    if logic::is_openable_in_tab(&target.link_url, &target.page_url) {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::OpenTab {
                                url: target.link_url,
                                background: true,
                            },
                        ));
                    }
                    1
                }

                logic::MenuCommand::OpenLinkInNewWindow => {
                    if logic::is_openable_in_tab(&target.link_url, &target.page_url) {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::OpenWindow {
                                url: target.link_url,
                            },
                        ));
                    }
                    1
                }

                logic::MenuCommand::CopyLinkAddress => {
                    if !target.link_url.is_empty() {
                        copy_text_to_clipboard(&target.link_url);
                    }
                    1
                }

                logic::MenuCommand::SaveLinkAs => {
                    if let Some(host) = browser.and_then(|b| b.host()) {
                        start_save_as_download(&self.shared, &host, &target.link_url);
                    }
                    1
                }

                logic::MenuCommand::OpenImageInNewTab | logic::MenuCommand::OpenMediaInNewTab => {
                    if logic::is_openable_in_tab(&target.source_url, &target.page_url) {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::OpenTab {
                                url: target.source_url,
                                background: true,
                            },
                        ));
                    }
                    1
                }

                logic::MenuCommand::SaveImageAs | logic::MenuCommand::SaveMediaAs => {
                    if let Some(host) = browser.and_then(|b| b.host()) {
                        start_save_as_download(&self.shared, &host, &target.source_url);
                    }
                    1
                }

                logic::MenuCommand::CopyImage => {
                    if !target.source_url.is_empty() {
                        if let Some(host) = browser.and_then(|b| b.host()) {
                            let url = CefString::from(target.source_url.as_str());
                            let mut cb = CopyImageCallback::new();
                            host.download_image(Some(&url), 0, 0, 0, Some(&mut cb));
                        }
                    }
                    1
                }

                logic::MenuCommand::CopyImageAddress | logic::MenuCommand::CopyMediaAddress => {
                    if !target.source_url.is_empty() {
                        copy_text_to_clipboard(&target.source_url);
                    }
                    1
                }

                logic::MenuCommand::SavePageAs => {
                    if let Some(host) = browser.and_then(|b| b.host()) {
                        start_save_as_download(&self.shared, &host, &target.page_url);
                    }
                    1
                }

                logic::MenuCommand::SearchWeb => {
                    let query = logic::search_query_from_selection(&target.selection_text);
                    if !query.is_empty() {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::SearchWeb { query },
                        ));
                    }
                    1
                }

                logic::MenuCommand::ViewPageSource => {
                    let url = if !target.page_url.is_empty() {
                        target.page_url
                    } else {
                        self.shared.url()
                    };
                    if logic::view_source_url(&url).is_some() {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::ViewSource { url },
                        ));
                    }
                    1
                }

                logic::MenuCommand::ReloadFrame => {
                    if let Some(frame) = frame {
                        if frame.is_main() != 0 {
                            if let Some(browser) = browser {
                                browser.reload();
                            }
                        } else {
                            let script = CefString::from("window.location.reload()");
                            frame.execute_java_script(Some(&script), None, 0);
                        }
                    }
                    1
                }

                logic::MenuCommand::ViewFrameSource => {
                    if logic::view_source_url(&target.frame_url).is_some() {
                        self.shared.push_event(crate::WebviewEvent::WindowsContextAction(
                            WindowsContextAction::ViewSource {
                                url: target.frame_url,
                            },
                        ));
                    }
                    1
                }

                logic::MenuCommand::Inspect => {
                    self.shared.request_inspect_at(target.x, target.y);
                    1
                }

                logic::MenuCommand::AddToDictionary => {
                    if !target.misspelled_word.is_empty() {
                        if let Some(host) = browser.and_then(|b| b.host()) {
                            let word = CefString::from(target.misspelled_word.as_str());
                            host.add_word_to_dictionary(Some(&word));
                        }
                    }
                    1
                }

                logic::MenuCommand::SpellingSuggestion(index) => {
                    if let Some(word) = target.dictionary_suggestions.get(index) {
                        if let Some(host) = browser.and_then(|b| b.host()) {
                            let word = CefString::from(word.as_str());
                            host.replace_misspelling(Some(&word));
                        }
                    }
                    1
                }

                logic::MenuCommand::NoSpellingSuggestions => 1,
            }
        }

        fn on_context_menu_dismissed(&self, _browser: Option<&mut Browser>, _frame: Option<&mut Frame>) {
            *self.last_params.borrow_mut() = None;
        }
    }
}

impl GpuiCefWinContextMenuHandler {
    pub(crate) fn build(shared: Rc<Shared>) -> ContextMenuHandler {
        Self::new(shared, Rc::new(RefCell::new(None)))
    }
}

fn windows_downloads_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|home| PathBuf::from(home).join("Downloads"))
        .unwrap_or_else(std::env::temp_dir)
}

wrap_download_handler! {
    pub(crate) struct GpuiCefWinDownloadHandler {
        shared: Rc<Shared>,
    }

    impl DownloadHandler {
        fn can_download(
            &self,
            _browser: Option<&mut Browser>,
            _url: Option<&CefString>,
            _request_method: Option<&CefString>,
        ) -> ::std::os::raw::c_int {
            1
        }

        fn on_before_download(
            &self,
            _browser: Option<&mut Browser>,
            download_item: Option<&mut DownloadItem>,
            suggested_name: Option<&CefString>,
            callback: Option<&mut BeforeDownloadCallback>,
        ) -> ::std::os::raw::c_int {
            let (Some(item), Some(callback)) = (download_item, callback) else {
                return 0;
            };
            let original_url = cef_text(&item.original_url());
            let final_url = cef_text(&item.url());
            let suggested = suggested_name.map(ToString::to_string).unwrap_or_default();

            let (path, show_dialog) = match self.shared.take_save_as_download(&original_url, &final_url) {
                Some(PendingSaveAs::ToPath { path, .. }) => (path, 0),
                Some(PendingSaveAs::PromptDialog(_)) => {
                    let dir = windows_downloads_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    (crate::unique_download_path(&dir, &suggested, &[]), 1)
                }
                None => {
                    let dir = windows_downloads_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    (crate::unique_download_path(&dir, &suggested, &[]), 0)
                }
            };

            let path_str = path.to_string_lossy();
            let cef_path = CefString::from(path_str.as_ref());
            callback.cont(Some(&cef_path), show_dialog);
            1
        }
    }
}
