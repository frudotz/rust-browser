//! What a page shows in the browser's own chrome: its right-click menu, what
//! the menus do to it, and the match count in the find bar. The strips above
//! the page are in `page_requests`.

use std::path::PathBuf;

use gpui::{div, prelude::*, rgba, AnyElement, ClipboardItem, Context, Div, Window, WindowHandle};
use gpui_cef::{
    ContextTarget, Disposition, FindResult, MediaKind, MenuEntry, NativeCommand, Webview,
};

use super::{audio::AudioState, page_requests::PageRequests, site_info::SiteInfo, BrowserWindow};
use crate::{actions::*, style::*};

/// How many spelling suggestions the menu offers.
const MAX_SUGGESTIONS: usize = 5;
/// The first command id of the suggestions, which take one id each.
const FIRST_SUGGESTION: u32 = 100;
/// How much of a selection is put in a search, and in the menu's label for it.
const MAX_SEARCH: usize = 1000;
const MAX_SEARCH_LABEL: usize = 28;
/// How long a suggested file name or a window's title can get.
const MAX_FILE_NAME: usize = 120;
const MAX_WINDOW_TITLE: usize = 60;

/// One window's share of what pages show.
#[derive(Default)]
pub(super) struct PageUi {
    pub(super) requests: PageRequests,
    pub(super) audio: AudioState,
    /// The site info popover, while it is open.
    pub(super) site_info: Option<(WindowHandle<SiteInfo>, gpui::Subscription)>,
    /// What the window is called, for the Window menu and Windows caption bar.
    pub(super) title: String,
}

/// What a row of the right-click menu does, other than what Chromium does by
/// itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    OpenLink,
    CopyLink,
    SaveLink,
    OpenMedia,
    CopyMediaAddress,
    SaveMedia,
    SearchSelection,
    ViewSource,
    Inspect,
    AddToDictionary,
    /// Copy a link that opens the page scrolled to the selection.
    CopyLinkToHighlight,
    /// Replace the misspelled word with this one of its suggestions.
    Suggestion(usize),
}

impl Command {
    const PLAIN: [Self; 11] = [
        Self::OpenLink,
        Self::CopyLink,
        Self::SaveLink,
        Self::OpenMedia,
        Self::CopyMediaAddress,
        Self::SaveMedia,
        Self::SearchSelection,
        Self::ViewSource,
        Self::Inspect,
        Self::AddToDictionary,
        Self::CopyLinkToHighlight,
    ];

    fn id(self) -> u32 {
        match self {
            Self::OpenLink => 1,
            Self::CopyLink => 2,
            Self::SaveLink => 3,
            Self::OpenMedia => 4,
            Self::CopyMediaAddress => 5,
            Self::SaveMedia => 6,
            Self::SearchSelection => 7,
            Self::ViewSource => 8,
            Self::Inspect => 9,
            Self::AddToDictionary => 10,
            Self::CopyLinkToHighlight => 11,
            Self::Suggestion(index) => FIRST_SUGGESTION + index as u32,
        }
    }

    fn from_id(id: u32) -> Option<Self> {
        if id >= FIRST_SUGGESTION {
            let index = (id - FIRST_SUGGESTION) as usize;
            return (index < MAX_SUGGESTIONS).then_some(Self::Suggestion(index));
        }
        Self::PLAIN.into_iter().find(|command| command.id() == id)
    }

    fn entry(self, label: impl Into<String>) -> MenuEntry {
        MenuEntry::Item {
            command: self.id(),
            label: label.into(),
            enabled: true,
        }
    }
}

pub(super) fn is_web_address(url: &str) -> bool {
    let url = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    url.starts_with("http://") || url.starts_with("https://")
}

/// Whether a click on `url` on a page at `page_url` may open it in a tab. A
/// `javascript:` link has nothing to show on its own, and a web page has no
/// business reaching for local files.
fn opens_in_a_tab(url: &str, page_url: &str) -> bool {
    is_web_address(url) || (url.starts_with("file:") && page_url.starts_with("file:"))
}

/// The address that shows the source of the page at `url`, if it has any.
fn view_source_url(url: &str) -> Option<String> {
    (is_web_address(url) || url.starts_with("file:")).then(|| format!("view-source:{url}"))
}

/// Text from the page, made safe for a menu's label: CEF reads `&` as marking
/// the key for a row.
fn menu_text(text: &str) -> String {
    text.replace('&', "&&")
}

/// The first `limit` characters of `text`, on one line, with an ellipsis if
/// that was not all of it.
pub(super) fn one_line(text: &str, limit: usize) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match words.char_indices().nth(limit) {
        Some((end, _)) => format!("{}…", &words[..end]),
        None => words,
    }
}

/// What to search for, given what is selected.
fn search_terms(selection: &str) -> String {
    one_line(selection, MAX_SEARCH).trim_end_matches('…').into()
}

fn spelling_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    if target.misspelled_word.is_empty() {
        return Vec::new();
    }
    let mut entries: Vec<_> = target
        .suggestions
        .iter()
        .take(MAX_SUGGESTIONS)
        .enumerate()
        .map(|(index, word)| Command::Suggestion(index).entry(menu_text(word)))
        .collect();
    if entries.is_empty() {
        entries.push(MenuEntry::Item {
            command: Command::AddToDictionary.id(),
            label: "No Suggestions".into(),
            enabled: false,
        });
    }
    entries.push(MenuEntry::Separator);
    entries.push(Command::AddToDictionary.entry("Add to Dictionary"));
    entries
}

fn link_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    if target.link_url.is_empty() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    if opens_in_a_tab(&target.link_url, &target.page_url) {
        entries.push(Command::OpenLink.entry("Open Link in New Tab"));
    }
    entries.push(Command::CopyLink.entry("Copy Link"));
    if is_web_address(&target.link_url) {
        entries.push(Command::SaveLink.entry("Save Link As…"));
    }
    entries
}

fn media_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    let noun = match target.media {
        MediaKind::Image => "Image",
        MediaKind::Video => "Video",
        MediaKind::Audio => "Audio",
        MediaKind::None => return Vec::new(),
    };
    if target.media_url.is_empty() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    if opens_in_a_tab(&target.media_url, &target.page_url) {
        entries.push(Command::OpenMedia.entry(format!("Open {noun} in New Tab")));
    }
    entries.push(Command::CopyMediaAddress.entry(format!("Copy {noun} Address")));
    if is_web_address(&target.media_url) {
        entries.push(Command::SaveMedia.entry(format!("Save {noun}…")));
    }
    entries
}

fn selection_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    let selection = one_line(&target.selection, MAX_SEARCH_LABEL);
    if selection.is_empty() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    // In a field, Copy is among the editing commands.
    if !target.is_editable {
        entries.push(MenuEntry::Native(NativeCommand::Copy));
    }
    entries.push(Command::SearchSelection.entry(format!("Search for “{}”", menu_text(&selection))));
    // Text in a field is not on the page for a link to find.
    if !target.is_editable && is_web_address(&target.page_url) {
        entries.push(Command::CopyLinkToHighlight.entry("Copy Link to Highlight"));
    }
    entries
}

fn editing_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    if !target.is_editable {
        return Vec::new();
    }
    vec![
        MenuEntry::Native(NativeCommand::Undo),
        MenuEntry::Native(NativeCommand::Redo),
        MenuEntry::Separator,
        MenuEntry::Native(NativeCommand::Cut),
        MenuEntry::Native(NativeCommand::Copy),
        MenuEntry::Native(NativeCommand::Paste),
        MenuEntry::Native(NativeCommand::SelectAll),
    ]
}

fn page_entries(target: &ContextTarget) -> Vec<MenuEntry> {
    let mut entries = vec![
        MenuEntry::Native(NativeCommand::Back),
        MenuEntry::Native(NativeCommand::Forward),
        MenuEntry::Native(NativeCommand::Reload),
        MenuEntry::Separator,
    ];
    if view_source_url(&target.page_url).is_some() {
        entries.push(Command::ViewSource.entry("View Page Source"));
    }
    entries.push(Command::Inspect.entry("Inspect"));
    entries
}

/// The right-click menu for what was clicked: whatever that was, then what any
/// page offers.
pub(super) fn context_menu(target: &ContextTarget) -> Vec<MenuEntry> {
    let mut menu = private_context_menu(target);
    let extensions = super::extensions::context_menu_items(target);
    if !extensions.is_empty() {
        menu.push(MenuEntry::Separator);
        menu.extend(extensions);
    }
    menu
}

/// The same without extensions' rows. Choosing one tells the extension the page
/// and the selection, which a private window keeps to itself.
pub(super) fn private_context_menu(target: &ContextTarget) -> Vec<MenuEntry> {
    let groups = [
        spelling_entries(target),
        link_entries(target),
        media_entries(target),
        selection_entries(target),
        editing_entries(target),
        page_entries(target),
    ];
    let mut menu = Vec::new();
    for group in groups.into_iter().filter(|group| !group.is_empty()) {
        if !menu.is_empty() {
            menu.push(MenuEntry::Separator);
        }
        menu.extend(group);
    }
    menu
}

/// Takes `%2F` and the like out of a piece of a URL.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = (bytes[index] == b'%')
            .then(|| text.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        decoded.push(escaped.unwrap_or(bytes[index]));
        index += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// `name`, or `fallback`, fit to offer in a save panel. It comes from the page,
/// so it could say anything: a path, or text that reads backwards to hide what
/// kind of file it is.
fn clean_file_name(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .map(|c| {
            if matches!(c, '/' | '\\' | ':') {
                '-'
            } else {
                c
            }
        })
        .take(MAX_FILE_NAME)
        .collect();
    let cleaned = cleaned.trim_matches(['.', ' ']);
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_string()
    }
}

/// What to call the file behind `url`: the last part of its path.
fn file_name_for(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let name = path
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .and_then(|(_, path)| path.rsplit('/').next())
        .unwrap_or_default();
    clean_file_name(&percent_decoded(name), "download")
}

/// What to call a PDF of a page with this title.
pub(super) fn pdf_file_name(title: &str) -> String {
    format!("{}.pdf", clean_file_name(title, "Page"))
}

pub(super) fn downloads_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join("Downloads"))
        .unwrap_or_else(std::env::temp_dir)
}

/// What the find bar says about `result`.
fn find_count_text(result: FindResult) -> Option<String> {
    if result.count > 0 {
        Some(format!("{} of {}", result.active, result.count))
    } else {
        result.finished.then(|| "No matches".to_string())
    }
}

/// What the window goes by, in the Window menu and Mission Control.
fn window_title(page_title: Option<&str>, private: bool) -> String {
    let title = page_title
        .map(|title| one_line(title, MAX_WINDOW_TITLE))
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| crate::brand::NAME.into());
    if private {
        format!("{title} (Private)")
    } else {
        title
    }
}

impl BrowserWindow {
    pub(super) fn page_of(&self, tab_id: u64) -> Option<gpui::Entity<Webview>> {
        let tab = self.all_tabs().find(|tab| tab.id == tab_id)?;
        tab.webview.clone()
    }

    fn copy_address(&mut self, url: &str, message: &'static str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(url.to_string()));
        self.show_toast(message, cx);
    }

    #[cfg(target_os = "windows")]
    pub(super) fn on_windows_context_action(
        &mut self,
        tab_id: u64,
        action: &gpui_cef::WindowsContextAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match action {
            gpui_cef::WindowsContextAction::OpenTab { url, background } => {
                let disposition = if *background {
                    Disposition::BackgroundTab
                } else {
                    Disposition::ForegroundTab
                };
                self.open_from_page(tab_id, url, disposition, window, cx);
            }
            gpui_cef::WindowsContextAction::OpenWindow { url } => {
                self.open_url_in_new_window(tab_id, url, cx);
            }
            gpui_cef::WindowsContextAction::SearchWeb { query } => {
                let engine = crate::settings::current().engine();
                let url = engine.url(query);
                self.open_tab(url, window, cx);
            }
            gpui_cef::WindowsContextAction::ViewSource { url } => {
                if let Some(source_url) = view_source_url(url) {
                    self.open_tab(source_url, window, cx);
                }
            }
        }
    }

    pub(super) fn on_context_command(
        &mut self,
        tab_id: u64,
        page: Option<gpui::Entity<Webview>>,
        command: u32,
        target: &ContextTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(command) = Command::from_id(command) else {
            self.on_extension_menu_command(command, target, cx);
            return;
        };
        match command {
            Command::OpenLink => self.open_from_page(
                tab_id,
                &target.link_url,
                Disposition::BackgroundTab,
                window,
                cx,
            ),
            Command::OpenMedia => self.open_from_page(
                tab_id,
                &target.media_url,
                Disposition::BackgroundTab,
                window,
                cx,
            ),
            Command::CopyLink => self.copy_address(
                &crate::url::strip_tracking(&target.link_url),
                "Copied link",
                cx,
            ),
            Command::CopyLinkToHighlight => {
                if let Some(link) =
                    crate::url::link_to_highlight(&target.page_url, &target.selection)
                {
                    self.copy_address(&link, "Copied link to highlight", cx);
                }
            }
            Command::CopyMediaAddress => self.copy_address(&target.media_url, "Copied address", cx),
            Command::SaveLink => self.save_url_as(page, target.link_url.clone(), cx),
            Command::SaveMedia => self.save_url_as(page, target.media_url.clone(), cx),
            Command::SearchSelection => {
                let engine = crate::settings::current().engine();
                let url = engine.url(&search_terms(&target.selection));
                self.open_tab(url, window, cx);
            }
            Command::ViewSource => {
                if let Some(url) = view_source_url(&target.page_url) {
                    self.open_tab(url, window, cx);
                }
            }
            Command::Inspect => {
                if let Some(page) = page {
                    page.read(cx).inspect_at(target.x, target.y);
                }
            }
            Command::AddToDictionary => {
                if let Some(page) = page {
                    page.read(cx).add_to_dictionary(&target.misspelled_word);
                }
            }
            Command::Suggestion(index) => {
                if let (Some(page), Some(word)) = (page, target.suggestions.get(index)) {
                    page.read(cx).replace_misspelling(word);
                }
            }
        }
    }

    /// Asks where to put what is at `url`, then downloads it there.
    fn save_url_as(
        &mut self,
        page: Option<gpui::Entity<Webview>>,
        url: String,
        cx: &mut Context<Self>,
    ) {
        let Some(page) = page else {
            return;
        };
        let page = page.downgrade();
        let chosen = cx.prompt_for_new_path(&downloads_dir(), Some(&file_name_for(&url)));
        cx.spawn(async move |_, cx| {
            if let Ok(Ok(Some(path))) = chosen.await {
                page.update(cx, |page, _| page.download_to(&url, &path))
                    .ok();
            }
        })
        .detach();
    }

    /// Asks where to put a PDF of the page showing, then writes it there.
    fn save_as_pdf(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let name = pdf_file_name(&tab.title(cx));
        let Some(page) = tab.webview.as_ref().map(|page| page.downgrade()) else {
            return;
        };
        let chosen = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        cx.spawn(async move |_, cx| {
            if let Ok(Ok(Some(path))) = chosen.await {
                page.update(cx, |page, _| {
                    page.print_to_pdf(&path, gpui_cef::PdfOptions::default())
                })
                .ok();
            }
        })
        .detach();
    }

    pub(super) fn on_pdf_saved(&mut self, ok: bool, cx: &mut Context<Self>) {
        self.show_toast(
            if ok {
                "Saved as PDF"
            } else {
                "Could not save the PDF"
            },
            cx,
        );
    }

    fn view_page_source(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.active_tab().map(|tab| tab.url(cx));
        if let Some(url) = url.and_then(|url| view_source_url(&url)) {
            self.open_tab(url, window, cx);
        }
    }

    pub(super) fn on_status_text(&mut self, _tab_id: u64, _text: &str, _cx: &mut Context<Self>) {}

    /// What the menus do to the page, and to the window it is in.
    pub(super) fn on_chrome_actions(root: Div, cx: &mut Context<Self>) -> Div {
        root.on_action(
            cx.listener(|this, _: &Print, window, cx| this.start_print(None, window, cx)),
        )
        .on_action(cx.listener(|this, _: &SaveAsPdf, _, cx| this.save_as_pdf(cx)))
        .on_action(
            cx.listener(|this, _: &PictureInPicture, _, cx| this.toggle_picture_in_picture(cx)),
        )
        .on_action(
            cx.listener(|this, _: &ViewSource, window, cx| this.view_page_source(window, cx)),
        )
        .on_action(
            cx.listener(|this, _: &StopLoading, _, cx| this.with_page(cx, |page| page.stop())),
        )
        // TODO(windows-fullscreen): make Windows fullscreen chrome/sidebar
        // behavior a user preference; for now F11 / ToggleFullscreen cleanly
        // toggles borderless fullscreen via `Window::toggle_fullscreen`.
        .on_action(cx.listener(|_, _: &ToggleFullscreen, window, _| window.toggle_fullscreen()))
        .on_action(cx.listener(|_, _: &ZoomWindow, window, _| window.zoom_window()))
    }

    /// The match count in the find bar, once there is something to count.
    pub(super) fn render_find_count(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        self.find.as_ref().filter(|find| !find.text.is_empty())?;
        let result = self.active_webview()?.read(cx).find_result();
        let text = find_count_text(result)?;
        Some(
            div()
                .flex_shrink_0()
                .text_xs()
                .text_color(rgba(colors().text_dim))
                .child(gpui::SharedString::from(text))
                .into_any_element(),
        )
    }

    /// Names the window after the tab showing. macOS lists windows in the
    /// Window menu by themselves, by this.
    pub(super) fn sync_window_title(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab_title = self.active_tab().map(|tab| tab.title(cx));
        let title = window_title(tab_title.as_deref(), self.is_private());
        if title != self.page_ui.title {
            window.set_window_title(&title);
            self.page_ui.title = title;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(menu: &[MenuEntry]) -> Vec<String> {
        menu.iter()
            .map(|entry| match entry {
                MenuEntry::Item { label, .. } => label.clone(),
                MenuEntry::Native(command) => format!("{command:?}"),
                MenuEntry::Submenu { label, .. } => label.clone(),
                MenuEntry::Separator => "-".into(),
            })
            .collect()
    }

    fn page() -> ContextTarget {
        ContextTarget {
            page_url: "https://a.com/".into(),
            ..Default::default()
        }
    }

    #[test]
    fn every_page_offers_the_same_basics() {
        assert_eq!(
            labels(&context_menu(&page())),
            [
                "Back",
                "Forward",
                "Reload",
                "-",
                "View Page Source",
                "Inspect"
            ]
        );
    }

    #[test]
    fn a_link_comes_first_with_what_can_be_done_with_it() {
        let target = ContextTarget {
            link_url: "https://b.com/x".into(),
            ..page()
        };
        assert_eq!(
            labels(&context_menu(&target))[..4],
            ["Open Link in New Tab", "Copy Link", "Save Link As…", "-"]
        );
    }

    #[test]
    fn a_script_link_cannot_be_opened_or_saved_only_copied() {
        let target = ContextTarget {
            link_url: "javascript:alert(1)".into(),
            ..page()
        };
        let menu = labels(&context_menu(&target));
        assert_eq!(menu[0], "Copy Link");
        assert!(!menu.contains(&"Open Link in New Tab".to_string()));
        assert!(!menu.contains(&"Save Link As…".to_string()));
    }

    #[test]
    fn a_web_page_cannot_open_a_local_file_from_the_menu() {
        assert!(!opens_in_a_tab("file:///etc/passwd", "https://a.com/"));
        assert!(opens_in_a_tab("file:///a.html", "file:///b.html"));
        assert!(opens_in_a_tab("HTTPS://a.com/", "https://a.com/"));
    }

    #[test]
    fn an_image_offers_its_own_commands() {
        let target = ContextTarget {
            media_url: "https://a.com/cat.png".into(),
            media: MediaKind::Image,
            ..page()
        };
        assert_eq!(
            labels(&context_menu(&target))[..3],
            ["Open Image in New Tab", "Copy Image Address", "Save Image…"]
        );
    }

    #[test]
    fn a_linked_image_offers_both() {
        let target = ContextTarget {
            link_url: "https://b.com/".into(),
            media_url: "https://a.com/cat.png".into(),
            media: MediaKind::Image,
            ..page()
        };
        let menu = labels(&context_menu(&target));
        assert_eq!(menu[3], "-");
        assert_eq!(menu[4], "Open Image in New Tab");
    }

    #[test]
    fn a_selection_can_be_copied_and_searched_for() {
        let target = ContextTarget {
            selection: "  red\n panda ".into(),
            ..page()
        };
        assert_eq!(
            labels(&context_menu(&target))[..2],
            ["Copy", "Search for “red panda”"]
        );
    }

    #[test]
    fn a_selection_on_a_web_page_can_be_linked_to() {
        let target = ContextTarget {
            selection: "red panda".into(),
            ..page()
        };
        assert_eq!(
            labels(&selection_entries(&target))[2],
            "Copy Link to Highlight"
        );
        let local = ContextTarget {
            page_url: "file:///a.html".into(),
            ..target.clone()
        };
        assert_eq!(selection_entries(&local).len(), 2);
        let field = ContextTarget {
            is_editable: true,
            ..target
        };
        assert_eq!(selection_entries(&field).len(), 1);
    }

    #[test]
    fn a_long_selection_is_cut_short_in_the_label_but_less_so_in_the_search() {
        let selection = "word ".repeat(1000);
        let label = labels(&selection_entries(&ContextTarget {
            selection: selection.clone(),
            ..page()
        }))
        .remove(1);
        assert!(label.chars().count() < 45, "{label}");
        assert!(label.ends_with("…”"));
        let terms = search_terms(&selection);
        assert_eq!(terms.chars().count(), MAX_SEARCH);
        assert!(!terms.ends_with('…'));
    }

    #[test]
    fn a_field_offers_the_editing_commands_and_only_one_copy() {
        let target = ContextTarget {
            is_editable: true,
            selection: "hi".into(),
            ..page()
        };
        let menu = labels(&context_menu(&target));
        assert_eq!(menu.iter().filter(|label| *label == "Copy").count(), 1);
        for command in ["Undo", "Redo", "Cut", "Paste", "SelectAll"] {
            assert!(menu.contains(&command.to_string()), "{command}");
        }
    }

    #[test]
    fn a_misspelled_word_offers_its_fixes_first() {
        let target = ContextTarget {
            is_editable: true,
            misspelled_word: "teh".into(),
            suggestions: vec!["the".into(), "ten".into()],
            ..page()
        };
        assert_eq!(
            labels(&context_menu(&target))[..5],
            ["the", "ten", "-", "Add to Dictionary", "-"]
        );
    }

    #[test]
    fn only_so_many_suggestions_are_offered() {
        let target = ContextTarget {
            misspelled_word: "x".into(),
            suggestions: (0..20).map(|n| format!("word{n}")).collect(),
            ..page()
        };
        assert_eq!(spelling_entries(&target).len(), MAX_SUGGESTIONS + 2);
    }

    #[test]
    fn a_word_with_no_fixes_says_so_and_can_still_be_learned() {
        let target = ContextTarget {
            misspelled_word: "zxqj".into(),
            ..page()
        };
        let menu = spelling_entries(&target);
        assert!(matches!(
            &menu[0],
            MenuEntry::Item { label, enabled: false, .. } if label == "No Suggestions"
        ));
        assert_eq!(labels(&menu)[2], "Add to Dictionary");
    }

    #[test]
    fn an_ampersand_from_the_page_stays_an_ampersand() {
        let target = ContextTarget {
            selection: "R&D".into(),
            ..page()
        };
        assert_eq!(labels(&selection_entries(&target))[1], "Search for “R&&D”");
    }

    #[test]
    fn every_command_comes_back_from_its_id() {
        let suggestions = (0..MAX_SUGGESTIONS).map(Command::Suggestion);
        for command in Command::PLAIN.into_iter().chain(suggestions) {
            assert_eq!(Command::from_id(command.id()), Some(command));
            assert!(command.id() < gpui_cef::MAX_MENU_COMMAND);
        }
    }

    #[test]
    fn a_command_nobody_offered_means_nothing() {
        assert_eq!(Command::from_id(0), None);
        assert_eq!(Command::from_id(99), None);
        assert_eq!(
            Command::from_id(FIRST_SUGGESTION + MAX_SUGGESTIONS as u32),
            None
        );
    }

    #[test]
    fn source_is_only_offered_for_pages_that_have_it() {
        assert_eq!(
            view_source_url("https://a.com/").as_deref(),
            Some("view-source:https://a.com/")
        );
        assert_eq!(view_source_url("chrome-extension://abc/manage.html"), None);
        assert_eq!(view_source_url("view-source:https://a.com/"), None);
    }

    #[test]
    fn a_saved_file_is_named_after_its_address() {
        assert_eq!(
            file_name_for("https://a.com/x/cat%20pic.png?w=1"),
            "cat pic.png"
        );
        assert_eq!(file_name_for("https://a.com/"), "download");
        assert_eq!(file_name_for("https://a.com"), "download");
    }

    #[test]
    fn a_name_from_a_page_cannot_be_a_path() {
        assert_eq!(
            file_name_for("https://a.com/..%2F..%2Fetc%2Fpasswd"),
            "-..-etc-passwd"
        );
        assert_eq!(clean_file_name("..", "download"), "download");
    }

    #[test]
    fn a_name_cannot_hide_what_kind_of_file_it_is() {
        assert_eq!(clean_file_name("cat\u{202e}gnp.exe", "x"), "catgnp.exe");
        assert_eq!(clean_file_name("a\nb", "x"), "ab");
    }

    #[test]
    fn a_broken_escape_is_left_as_it_is() {
        assert_eq!(percent_decoded("100%"), "100%");
        assert_eq!(percent_decoded("a%zzb"), "a%zzb");
        assert_eq!(percent_decoded("%é"), "%é");
    }

    #[test]
    fn a_pdf_is_named_after_its_page() {
        assert_eq!(pdf_file_name("Budget: 2027/Q1"), "Budget- 2027-Q1.pdf");
        assert_eq!(pdf_file_name(""), "Page.pdf");
        assert!(pdf_file_name(&"x".repeat(1000)).chars().count() <= MAX_FILE_NAME + 4);
    }

    #[test]
    fn the_find_bar_counts_from_one() {
        let result = FindResult {
            count: 12,
            active: 3,
            finished: false,
        };
        assert_eq!(find_count_text(result).as_deref(), Some("3 of 12"));
    }

    #[test]
    fn nothing_found_is_only_said_once_the_search_is_over() {
        let mut result = FindResult::default();
        assert_eq!(find_count_text(result), None);
        result.finished = true;
        assert_eq!(find_count_text(result).as_deref(), Some("No matches"));
    }

    #[test]
    fn a_window_goes_by_its_page() {
        assert_eq!(window_title(Some("News"), false), "News");
        assert_eq!(window_title(Some("  "), false), crate::brand::NAME);
        assert_eq!(
            window_title(None, true),
            concat!(crate::brand::name!(), " (Private)")
        );
        assert!(
            window_title(Some(&"x".repeat(500)), false).chars().count() <= MAX_WINDOW_TITLE + 1
        );
    }
}
