//! GPUI companion to native CEF Chrome Style Views. CEF can initialize only once
//! per process, so recovery and profile changes use a clean process restart.
use crate::{
    Result,
    cef_host::{Command, native::CefRuntimeAdapter},
    controller::Controller,
    driver::{NativeSmokeCompletion, native_smoke_after_tab_close},
    tab_strip::{cycle_tab_id, nth_tab_id, scroll_offset, strip_ids, strip_rows},
    theme,
    ui_state::{
        AddressEdit, AddressSecurity, ApprovalIntent, DROPDOWN_TITLE_WIDTH, DROPDOWN_URL_WIDTH,
        DropdownRow, DropdownRowKind, EditKey, EditSpan, MAX_DROPDOWN_ROWS, PageKey, RowHighlight,
        SETTINGS_PRIVATE_NOTICE, SettingsRow, SuggestionNav, TabCommand, address_security,
        cycle_search_engine, display_parts, dropdown_rows, edit_key, elide_to_width, page_key,
        row_highlight, settings_row_note, settings_row_value, tab_command, toggle_setting,
        toolbar_state, zoom_percent, zoom_step,
    },
};
use gpui::{
    App, Bounds, Context, FocusHandle, KeyDownEvent, MouseButton, MouseDownEvent, QuitMode,
    ScrollHandle, Window, WindowBounds, WindowOptions, deferred, div, point, prelude::*, px, rgb,
    size,
};
use rb_core::profile::ProfileKind;
use std::{cell::RefCell, os::unix::process::CommandExt, path::PathBuf, rc::Rc, time::Duration};

type Shell = Controller<CefRuntimeAdapter>;
struct Companion {
    shell: Rc<RefCell<Option<Shell>>>,
    focus: FocusHandle,
    zoom_label: Option<(u64, std::time::Instant)>,
    edit: Option<AddressEdit>,
    message: String,
    approval: ApprovalIntent,
    restart: Rc<RefCell<Option<ProfileKind>>>,
    nav: SuggestionNav,
    suggestions_open: bool,
    settings_open: bool,
    settings_homepage: Option<AddressEdit>,
    settings_error: Option<String>,
    scroll: ScrollHandle,
}

#[derive(Clone)]
enum Action {
    New,
    ReopenClosed,
    Select(u64),
    CloseTab(u64),
    Pin,
    Control(Command<'static>),
    Edit,
    ClearEdit,
    Go,
    Open(String),
    ToggleBookmark,
    Restart(ProfileKind),
    Stage,
    Review(String, String),
    CancelReview,
    Approve(String, String),
    Reject(String),
    Revoke(String),
    Preview(usize),
    Reveal(usize),
    Clear,
    ToggleSettings,
    SettingsEdit,
    SettingsCommitHomepage,
    SettingsCycle(bool),
    SettingsToggle(SettingsRow),
    Quit,
}

impl Companion {
    fn click(&mut self, action: &Action, count: usize, cx: &mut Context<Self>) {
        if matches!(action, Action::Approve(..)) && count != 1 {
            self.act(&Action::CancelReview, cx);
            return;
        }
        self.act(action, cx);
    }

    fn act(&mut self, action: &Action, cx: &mut Context<Self>) {
        // Keep the list stationary when a multi-line notice is visible.
        if !matches!(action, Action::Review(..)) {
            self.message.clear();
        }
        if !matches!(action, Action::Approve(..)) {
            self.approval.clear();
        }
        if let Action::ClearEdit = action {
            self.with_edit(AddressEdit::clear);
            self.typed();
            cx.notify();
            return;
        }
        let result = (|| -> Result<()> {
            let mut guard = self.shell.borrow_mut();
            let app = guard.as_mut().ok_or("Session closed")?;
            match action {
                Action::New => {
                    app.open_new_tab()?;
                    self.edit = Some(AddressEdit::caret_at_end(String::new()));
                }
                Action::ReopenClosed => {
                    app.reopen_last_closed()?;
                    self.edit = None;
                }
                Action::Select(id) => {
                    app.activate(*id)?;
                    self.edit = None;
                }
                Action::CloseTab(id) => {
                    app.close(*id)?;
                    self.edit = None;
                }
                Action::Pin => app.pin()?,
                Action::Control(cmd) => {
                    app.control(*cmd)?;
                    self.edit = None;
                }
                Action::Edit => {
                    if self.edit.is_none() {
                        // A single click focuses the field and selects the whole
                        // address, so the first keystroke replaces it.
                        self.edit = Some(AddressEdit::select_all(app.active().url.clone()));
                    }
                    // Clicking into the omnibox also exposes suggestions.
                    self.suggestions_open = true;
                }
                Action::Go => {
                    if let Some(edit) = &self.edit {
                        // Return follows the highlighted row — including a
                        // "search with the engine" row; with no selection (or
                        // a stale one) the typed text navigates as before.
                        let rows = dropdown_rows(
                            edit.text(),
                            &app.suggestions(edit.text()),
                            &app.settings().search_engine,
                        );
                        let address = match self.nav.selected_row_url(&rows) {
                            Some(url) => url.to_owned(),
                            None => match edit.submission() {
                                Ok(address) => address.to_owned(),
                                Err(_) => return Ok(()),
                            },
                        };
                        app.navigate(&address)?;
                        self.edit = None;
                        self.nav.reset();
                        self.suggestions_open = false;
                    }
                }
                Action::Open(url) => {
                    app.navigate(url)?;
                    self.edit = None;
                    self.nav.reset();
                    self.suggestions_open = false;
                }
                Action::ToggleBookmark => {
                    app.toggle_bookmark()?;
                }
                Action::Restart(kind) => {
                    self.restart.replace(Some(*kind));
                    cx.quit();
                }
                Action::Stage => {
                    let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
                        files: false,
                        directories: true,
                        multiple: false,
                        prompt: Some("Review MV3 folder".into()),
                    });
                    cx.spawn(async move |this, cx| {
                        let Ok(Ok(Some(paths))) = paths.await else {
                            return;
                        };
                        let Some(path) = paths.first() else { return };
                        let _ = this.update(cx, |this, cx| {
                            let mut guard = this.shell.borrow_mut();
                            let Some(app) = guard.as_mut() else { return };
                            let id = path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .unwrap_or_default();
                            this.approval.clear();
                            this.message = match app.stage_extension(id, path) {
                                Ok(()) => {
                                    "Quarantined for review. Running extensions change on restart."
                                        .into()
                                }
                                Err(e) => format!("Could not stage folder: {e}"),
                            };
                            cx.notify();
                        });
                    })
                    .detach();
                }
                Action::Review(id, digest) => self.approval.begin(id, digest),
                Action::CancelReview => {}
                Action::Approve(id, digest) => {
                    if !self.approval.consume(id, digest) {
                        return Err("Review this version again before approving.".into());
                    }
                    app.approve_extension(id, digest)?;
                    self.message = "Approved for next launch".into();
                }
                Action::Reject(id) => {
                    app.reject_extension(id)?;
                    if !app.launch().plan.verified_extension_dirs.is_empty() {
                        self.restart.replace(Some(ProfileKind::Human));
                        cx.quit();
                    }
                }
                Action::Revoke(id) => {
                    app.revoke_extension(id)?;
                    self.restart.replace(Some(ProfileKind::Human));
                    cx.quit();
                }
                Action::Preview(i) => self.message = app.downloads.open(*i)?,
                Action::Reveal(i) => cx.reveal_path(&app.downloads.reveal(*i)?),
                Action::Clear => app.downloads.clear(),
                Action::ToggleSettings => {
                    self.settings_open = !self.settings_open;
                    self.settings_homepage = None;
                    self.settings_error = None;
                }
                Action::SettingsEdit => {
                    let homepage = app.settings().homepage;
                    self.settings_homepage = Some(AddressEdit::select_all(homepage));
                    self.settings_error = None;
                }
                Action::SettingsCommitHomepage => {
                    if let Some(edit) = &self.settings_homepage {
                        let draft = edit.text().to_string();
                        match app.update_settings(|settings| settings.homepage = draft) {
                            Ok(()) => {
                                self.settings_homepage = None;
                                self.settings_error = None;
                            }
                            Err(error) => self.settings_error = Some(error),
                        }
                    }
                }
                Action::SettingsCycle(forward) => {
                    if let Some(next) = cycle_search_engine(&app.settings().search_engine, *forward)
                    {
                        if let Err(error) =
                            app.update_settings(|settings| settings.search_engine = next)
                        {
                            self.settings_error = Some(error);
                        } else {
                            self.settings_error = None;
                        }
                    }
                }
                Action::SettingsToggle(row) => {
                    match app.update_settings(|settings| {
                        toggle_setting(settings, *row);
                    }) {
                        Ok(()) => self.settings_error = None,
                        Err(error) => self.settings_error = Some(error),
                    }
                }
                Action::ClearEdit => unreachable!("clearing is handled before the shell borrow"),
                Action::Quit => cx.quit(),
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.message = e.to_string();
        }
        cx.notify();
    }
    fn page_input(&mut self, event: &KeyDownEvent, _: &mut Context<Self>) -> Result<bool> {
        let key = &event.keystroke;
        let command = key.modifiers.platform || key.modifiers.control;
        let mut guard = self.shell.borrow_mut();
        let Some(app) = guard.as_mut() else {
            return Ok(false);
        };
        let id = app.active().id;
        match page_key(&key.key, command) {
            Some(PageKey::Zoom(delta)) => {
                let level = zoom_step(app.active_zoom().round() as i8, delta);
                app.control(Command::Zoom(level))?;
                self.zoom_label = Some((id, std::time::Instant::now()));
            }
            None => return Ok(false),
        }
        Ok(true)
    }

    fn key(&mut self, event: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.approval.clear();
        let key = &event.keystroke;
        let platform = key.modifiers.platform;
        // Cmd-, toggles the settings panel from anywhere.
        if platform && key.key == "," {
            self.act(&Action::ToggleSettings, cx);
            return;
        }
        if self.settings_open {
            // Escape closes the panel before it reaches address editing.
            if !platform && key.key == "escape" {
                self.settings_open = false;
                self.settings_homepage = None;
                self.settings_error = None;
                cx.notify();
                return;
            }
            if self.settings_homepage.is_some() {
                if !platform && key.key == "enter" {
                    self.act(&Action::SettingsCommitHomepage, cx);
                    return;
                }
                match edit_key(
                    platform,
                    key.modifiers.control,
                    key.modifiers.shift,
                    key.key.as_str(),
                ) {
                    EditKey::Backspace => self.settings_with_edit(|edit| edit.backspace()),
                    EditKey::Delete => self.settings_with_edit(|edit| edit.delete_forward()),
                    EditKey::Left => self.settings_with_edit(|edit| edit.move_left()),
                    EditKey::Right => self.settings_with_edit(|edit| edit.move_right()),
                    EditKey::Home => self.settings_with_edit(|edit| edit.move_home()),
                    EditKey::End => self.settings_with_edit(|edit| edit.move_end()),
                    EditKey::SelectLeft => self.settings_with_edit(|edit| edit.extend_left()),
                    EditKey::SelectRight => self.settings_with_edit(|edit| edit.extend_right()),
                    EditKey::SelectHome => self.settings_with_edit(|edit| edit.extend_home()),
                    EditKey::SelectEnd => self.settings_with_edit(|edit| edit.extend_end()),
                    EditKey::SelectAll => self.settings_with_edit(|edit| edit.select_all_now()),
                    EditKey::Paste => {
                        let item = cx.read_from_clipboard();
                        self.settings_with_edit(|edit| edit.paste(item.as_ref()));
                    }
                    EditKey::Copy => {
                        let text = self
                            .settings_homepage
                            .as_ref()
                            .and_then(|edit| edit.copy_text())
                            .map(str::to_owned);
                        if let Some(text) = text {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                        }
                    }
                    EditKey::Cut => {
                        let text = self
                            .settings_homepage
                            .as_mut()
                            .and_then(|edit| edit.cut_text());
                        if let Some(text) = text {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                        }
                    }
                    EditKey::None => {
                        if !platform
                            && let Some(text) = &key.key_char
                            && !text.is_empty()
                        {
                            self.settings_with_edit(|edit| edit.insert(text));
                        }
                    }
                }
                cx.notify();
                return;
            }
            if !platform && key.key == "left" {
                self.act(&Action::SettingsCycle(false), cx);
                return;
            }
            if !platform && key.key == "right" {
                self.act(&Action::SettingsCycle(true), cx);
                return;
            }
        }
        if !self.settings_open {
            match self.page_input(event, cx) {
                Ok(false) => {}
                result => {
                    if let Err(error) = result {
                        self.message = error.to_string();
                    }
                    cx.notify();
                    return;
                }
            }
        }
        // Tab-strip shortcuts (Cmd/Ctrl-T/W/Tab/1..9, Shift-T, Option arrows)
        // resolve against the live tab list so they never act on a stale id.
        let command = tab_command(
            platform,
            key.modifiers.control,
            key.modifiers.alt,
            key.modifiers.shift,
            &key.key,
        );
        match (platform, key.key.as_str()) {
            // Cmd-L focuses the omnibox and selects the current address so the
            // first keystroke replaces it; a single click does the same.
            (true, "l") => self.begin_edit(true, cx),
            (true, "d") => self.act(&Action::ToggleBookmark, cx),
            (true, "q") => self.act(&Action::Quit, cx),
            (false, "enter") => self.act(&Action::Go, cx),
            (false, "escape") => {
                // Escape closes the suggestion dropdown first; a second press
                // leaves address editing.
                if self.dropdown_visible() {
                    self.suggestions_open = false;
                    self.nav.reset();
                } else {
                    self.edit = None;
                    self.nav.reset();
                    self.suggestions_open = false;
                }
            }
            (false, "down") => self.move_suggestion(true),
            (false, "up") => self.move_suggestion(false),
            _ if command.is_some() => {
                if let Some(command) = command
                    && let Some(action) = self.tab_action(command)
                {
                    self.act(&action, cx);
                }
            }
            _ => match edit_key(
                platform,
                key.modifiers.control,
                key.modifiers.shift,
                key.key.as_str(),
            ) {
                EditKey::Backspace => {
                    self.with_edit(|edit| edit.backspace());
                    self.typed();
                }
                EditKey::Delete => {
                    self.with_edit(|edit| edit.delete_forward());
                    self.typed();
                }
                EditKey::Left => self.with_edit(|edit| edit.move_left()),
                EditKey::Right => self.with_edit(|edit| edit.move_right()),
                EditKey::Home => self.with_edit(|edit| edit.move_home()),
                EditKey::End => self.with_edit(|edit| edit.move_end()),
                EditKey::SelectLeft => self.with_edit(|edit| edit.extend_left()),
                EditKey::SelectRight => self.with_edit(|edit| edit.extend_right()),
                EditKey::SelectHome => self.with_edit(|edit| edit.extend_home()),
                EditKey::SelectEnd => self.with_edit(|edit| edit.extend_end()),
                EditKey::SelectAll => self.begin_edit(true, cx),
                EditKey::Paste => {
                    let item = cx.read_from_clipboard();
                    if self.edit.is_none() {
                        self.begin_edit(true, cx);
                    }
                    self.with_edit(|edit| edit.paste(item.as_ref()));
                    self.typed();
                }
                EditKey::Copy => {
                    let text = self
                        .edit
                        .as_ref()
                        .and_then(|edit| edit.copy_text())
                        .map(str::to_owned);
                    if let Some(text) = text {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                    }
                }
                EditKey::Cut => {
                    let text = self.edit.as_mut().and_then(|edit| edit.cut_text());
                    if let Some(text) = text {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                    }
                    self.typed();
                }
                EditKey::None => {
                    if !platform
                        && let Some(text) = &key.key_char
                        && !text.is_empty()
                    {
                        if self.edit.is_none() {
                            // Typing without focusing first replaces the
                            // displayed address, as the previous input did.
                            self.begin_edit(true, cx);
                        }
                        self.with_edit(|edit| edit.insert(text));
                        self.typed();
                    }
                }
            },
        }
        cx.notify();
    }

    /// Resolve a tab command to an action against the current shell state.
    fn tab_action(&self, command: TabCommand) -> Option<Action> {
        let guard = self.shell.borrow();
        let app = guard.as_ref()?;
        let ids = strip_ids(app.shell().tabs());
        let active = app.active().id;
        match command {
            TabCommand::NewTab => Some(Action::New),
            TabCommand::ReopenClosed => Some(Action::ReopenClosed),
            TabCommand::CloseTab => Some(Action::CloseTab(active)),
            TabCommand::NextTab => cycle_tab_id(&ids, active, true).map(Action::Select),
            TabCommand::PreviousTab => cycle_tab_id(&ids, active, false).map(Action::Select),
            TabCommand::SelectIndex(n) => nth_tab_id(&ids, n).map(Action::Select),
        }
    }

    fn begin_edit(&mut self, select_all: bool, _: &mut Context<Self>) {
        self.suggestions_open = true;
        match &mut self.edit {
            Some(edit) if select_all => edit.select_all_now(),
            Some(_) => {}
            None => {
                let url = self
                    .shell
                    .borrow()
                    .as_ref()
                    .map(|app| app.active().url.clone())
                    .unwrap_or_default();
                self.edit = Some(if select_all {
                    AddressEdit::select_all(url)
                } else {
                    AddressEdit::caret_at_end(url)
                });
            }
        }
    }

    fn with_edit(&mut self, apply: impl FnOnce(&mut AddressEdit)) {
        if let Some(edit) = self.edit.as_mut() {
            apply(edit);
        }
    }

    fn settings_with_edit(&mut self, apply: impl FnOnce(&mut AddressEdit)) {
        if let Some(edit) = self.settings_homepage.as_mut() {
            apply(edit);
        }
    }

    /// Any edit to the query invalidates the highlighted row: the list behind
    /// it is about to change, so Return must fall back to the typed text.
    fn typed(&mut self) {
        self.nav.reset();
        self.suggestions_open = true;
    }

    /// The dropdown only exists while the omnibox is being edited and the
    /// controller actually returned rows.
    fn dropdown_visible(&self) -> bool {
        self.edit.is_some() && self.suggestions_open && !self.nav.is_empty()
    }

    /// Move the keyboard selection. The row count is refreshed from the
    /// controller first so a row that disappeared never becomes the Return
    /// target — the search row included.
    fn move_suggestion(&mut self, down: bool) {
        if self.edit.is_none() {
            return;
        }
        let len = {
            let guard = self.shell.borrow();
            match (guard.as_ref(), self.edit.as_ref()) {
                (Some(app), Some(edit)) => dropdown_rows(
                    edit.text(),
                    &app.suggestions(edit.text()),
                    &app.settings().search_engine,
                )
                .len(),
                _ => 0,
            }
        };
        self.nav.set_len(len);
        if len == 0 {
            self.nav.reset();
            return;
        }
        self.suggestions_open = true;
        if down {
            self.nav.down();
        } else {
            self.nav.up();
        }
    }
}

/// Worst-case dropdown height: every [`MAX_DROPDOWN_ROWS`] row at the
/// two-line height a row renders at (13 px text, 4 px vertical padding,
/// 32 px hit floor). Beyond it the overlay scrolls (T5: bounded list).
const MAX_DROPDOWN_HEIGHT_PX: f32 = MAX_DROPDOWN_ROWS as f32 * 48.0 + 2.0 * theme::SPACE_1;

fn address_field(
    edit: Option<&AddressEdit>,
    url: String,
    suggestions: &[DropdownRow],
    nav: SuggestionNav,
    dropdown_open: bool,
    bookmarked: bool,
    cx: &mut Context<Companion>,
) -> gpui::AnyElement {
    let field = div()
        .id("address-field")
        .cursor_pointer()
        .rounded_md()
        .px(px(theme::SPACE_2))
        .py(px(theme::SPACE_1))
        .min_h(px(theme::HIT_TARGET))
        .bg(rgb(theme::FIELD))
        .focusable()
        .focus(theme::focus_ring)
        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _, cx| this.act(&Action::Edit, cx)));
    let field = match edit {
        Some(edit) => {
            let mut field = field.flex().flex_wrap().items_center();
            for span in edit.spans() {
                field = match span {
                    EditSpan::Caret => {
                        // Block caret; the next keystroke replaces the selection.
                        field.child(div().text_color(rgb(theme::TEXT)).child("▏"))
                    }
                    EditSpan::Text {
                        text,
                        selected: true,
                    } => field.child(div().bg(rgb(theme::SELECTION)).child(text)),
                    EditSpan::Text {
                        text,
                        selected: false,
                    } => field.child(text),
                };
            }
            field
        }
        None => {
            // Not editing: the field shows the page's real address with a
            // transport chip, and the parsed host is the only emphasised part
            // so a `user@host` trap reads as `host`.
            let security = address_security(&url, false);
            let (prefix, host, rest) = display_parts(&url);
            let mut row = field
                .flex()
                .items_center()
                .gap(px(theme::SPACE_1))
                .overflow_hidden();
            let chip = match security {
                AddressSecurity::Secure => Some((theme::SECURE, "🔒", "")),
                AddressSecurity::Insecure => Some((theme::INSECURE, "⚠", "Not secure")),
                AddressSecurity::Internal => Some((theme::CHIP_NEUTRAL, "•", "")),
                AddressSecurity::Other | AddressSecurity::Editing => None,
            };
            if let Some((color, glyph, label)) = chip {
                let mut chip = div()
                    .flex()
                    .items_center()
                    .gap(px(theme::SPACE_1))
                    .text_color(rgb(color))
                    .child(glyph);
                if !label.is_empty() {
                    chip = chip.child(label);
                }
                row = row.child(chip);
            }
            if host.is_empty() {
                row.child(div().text_color(rgb(theme::MUTED)).child(
                    // Keep truncation out of the render path: the string is
                    // already capped by `display_parts`.
                    format!("{prefix}{rest}"),
                ))
            } else {
                row.child(div().text_color(rgb(theme::MUTED)).child(prefix))
                    .child(div().text_color(rgb(theme::TEXT)).child(host))
                    .child(div().text_color(rgb(theme::MUTED)).child(rest))
            }
        }
    };

    // The star mirrors `is_bookmarked`; Cmd-D and the button share one action.
    let star = div()
        .id("bookmark-toggle")
        .cursor_pointer()
        .rounded_md()
        .px(px(theme::SPACE_2))
        .py(px(theme::SPACE_1))
        .min_w(px(theme::HIT_TARGET))
        .min_h(px(theme::HIT_TARGET))
        .text_color(if bookmarked {
            rgb(theme::ACCENT)
        } else {
            rgb(theme::MUTED)
        })
        .hover(|s| s.bg(rgb(theme::HOVER)))
        .focusable()
        .focus(theme::focus_ring)
        .child(if bookmarked { "★" } else { "☆" })
        .on_click(
            cx.listener(|this, _: &gpui::ClickEvent, _, cx| this.act(&Action::ToggleBookmark, cx)),
        );

    // The clear button only exists while editing a non-empty address; it
    // empties the text but leaves the field focused and editable.
    let clear = edit.is_some_and(|edit| !edit.text().is_empty()).then(|| {
        div()
            .id("clear-address")
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .min_w(px(theme::HIT_TARGET))
            .min_h(px(theme::HIT_TARGET))
            .rounded_md()
            .px(px(theme::SPACE_2))
            .py(px(theme::SPACE_1))
            .text_color(rgb(theme::TEXT))
            .hover(|s| s.bg(rgb(theme::HOVER)))
            .focusable()
            .focus(theme::focus_ring)
            .child("×")
            .on_click(cx.listener(|this, _, _, cx| this.act(&Action::ClearEdit, cx)))
    });

    let mut row = div()
        .flex()
        .items_center()
        .gap(px(theme::SPACE_1))
        .child(field.flex_1());
    if let Some(clear) = clear {
        row = row.child(clear);
    }
    // The dropdown is an overlay (T5): the section is the positioning context
    // and the list is `absolute` + `deferred`, so opening it never reflows or
    // shifts the content below the omnibox, yet it paints above that content.
    let mut section = div()
        .relative()
        .flex()
        .flex_col()
        .gap(px(theme::SPACE_1))
        .child(row.child(star));

    if dropdown_open {
        let mut list = div()
            .id("suggestions")
            .absolute()
            .top_full()
            .left_0()
            .right_0()
            // Bounded: at most MAX_DROPDOWN_ROWS tall, scrollable past that,
            // with a drop shadow so the overlay reads as raised.
            .max_h(px(MAX_DROPDOWN_HEIGHT_PX))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .rounded_md()
            .bg(rgb(theme::FIELD))
            .border_1()
            .border_color(rgb(theme::CONTROL))
            .shadow_lg()
            .py(px(theme::SPACE_1));
        for (index, suggestion) in suggestions.iter().enumerate() {
            let selected = nav.selected() == Some(index);
            let marker = match suggestion.kind {
                DropdownRowKind::Bookmark => "★",
                DropdownRowKind::History => "◷",
                DropdownRowKind::Search => "⌕",
            };
            // Width-based eliding (T8): plain text, char-boundary-safe, and
            // sized so a row cannot push the column wider.
            let title = if suggestion.title.is_empty() {
                elide_to_width(&suggestion.url, DROPDOWN_TITLE_WIDTH)
            } else {
                elide_to_width(&suggestion.title, DROPDOWN_TITLE_WIDTH)
            };
            let url = elide_to_width(&suggestion.url, DROPDOWN_URL_WIDTH);
            let target = suggestion.url.clone();
            let index_id = index as u64;
            let mut row = div()
                .id(("suggestion", index_id))
                .cursor_pointer()
                .px(px(theme::SPACE_2))
                .py(px(theme::SPACE_1))
                .min_h(px(theme::HIT_TARGET))
                .focusable()
                .focus(theme::focus_ring)
                .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _, cx| {
                    this.act(&Action::Open(target.clone()), cx)
                }))
                .child(
                    div()
                        .flex()
                        .gap(px(theme::SPACE_2))
                        .child(div().text_color(rgb(theme::ACCENT)).child(marker))
                        .child(title),
                )
                .child(div().text_color(rgb(theme::MUTED)).child(url));
            // T6: the keyboard-selected row paints the accent selection token
            // and gives up its hover wash, so the two states can never render
            // identically.
            row = match row_highlight(selected, false) {
                RowHighlight::Selected => row.bg(rgb(theme::SELECTION)),
                _ => row.hover(|s| s.bg(rgb(theme::HOVER))),
            };
            list = list.child(row);
        }
        section = section.child(deferred(list).with_priority(1));
    }
    section.into_any_element()
}

struct CloseTabTooltip;

impl Render for CloseTabTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(theme::SPACE_2))
            .py(px(theme::SPACE_1))
            .rounded_md()
            .bg(rgb(theme::CONTROL))
            .text_color(rgb(theme::TEXT))
            .child("Close tab")
    }
}

/// The tab strip: one cell per tab (favicon, single status marker, title area,
/// close button) with the active tab highlighted, followed by the new-tab
/// button. Selection and close are sibling hit targets, so closing a tab never
/// also selects it. Ordering, labels, markers and scroll math all come from
/// `tab_strip`; this function only draws.
fn tab_strip(
    app: &Shell,
    window: &mut Window,
    scroll: &ScrollHandle,
    cx: &mut Context<Companion>,
) -> gpui::AnyElement {
    let rows = strip_rows(app.shell().tabs(), app.active().id, |id| {
        app.is_discarded(id)
    });
    let active_index = rows
        .iter()
        .position(|row| row.is_active)
        .unwrap_or_default();
    let viewport_width = window.viewport_size().width.to_f64() as f32;
    let offset = scroll_offset(active_index, theme::TAB_MAX_WIDTH, viewport_width);
    scroll.set_offset(point(px(-offset), px(0.0)));
    let mut strip = div()
        .id("tab-strip")
        .flex()
        .items_center()
        .gap(px(theme::SPACE_1))
        .overflow_x_scroll()
        .track_scroll(scroll);
    for row in rows {
        let close = div()
            .id(("tab-close", row.id))
            .cursor_pointer()
            .rounded_md()
            .px(px(theme::SPACE_1))
            .min_w(px(theme::HIT_TARGET))
            .min_h(px(theme::HIT_TARGET))
            .flex()
            .items_center()
            .justify_center()
            .text_color(rgb(theme::MUTED))
            .hover(|s| s.bg(rgb(theme::HOVER)).text_color(rgb(theme::TEXT)))
            .focusable()
            .focus(theme::focus_ring)
            .aria_label("Close tab")
            .tooltip(|_, cx| cx.new(|_| CloseTabTooltip).into())
            .child("×")
            .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _, cx| {
                this.act(&Action::CloseTab(row.id), cx);
            }));
        let favicon = div()
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .w(px(theme::SPACE_4))
            .h(px(theme::SPACE_4))
            .rounded_md()
            .bg(rgb(theme::BADGE_SURFACE))
            .text_color(rgb(theme::TEXT))
            .text_size(px(theme::FONT_SIZE_SM))
            .child(row.favicon);
        let select = div()
            .id(("tab", row.id))
            .cursor_pointer()
            .rounded_md()
            .px(px(theme::SPACE_2))
            .py(px(theme::SPACE_1))
            .min_h(px(theme::HIT_TARGET))
            .max_w(px(theme::TAB_MAX_WIDTH))
            .flex()
            .items_center()
            .gap(px(theme::SPACE_1))
            .bg(if row.is_active {
                rgb(theme::SELECTION)
            } else {
                rgb(theme::CONTROL)
            })
            .hover(|s| s.bg(rgb(theme::HOVER)))
            .text_color(if row.is_active {
                rgb(theme::TEXT)
            } else {
                rgb(theme::MUTED)
            })
            .focusable()
            .focus(theme::focus_ring)
            .child(favicon);
        let select = if row.collapsed {
            select.min_w(px(theme::HIT_TARGET)).justify_center()
        } else {
            select.truncate()
        };
        let glyph = row.marker.glyph();
        let select = if glyph.is_empty() {
            select
        } else {
            select.child(div().text_color(rgb(theme::MUTED)).child(glyph))
        };
        let select = if row.collapsed {
            select
        } else {
            select.child(row.label)
        };
        let select = select.on_click(cx.listener(move |this, _: &gpui::ClickEvent, _, cx| {
            this.act(&Action::Select(row.id), cx);
        }));
        let select = select.on_mouse_down(
            MouseButton::Middle,
            cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                this.act(&Action::CloseTab(row.id), cx);
            }),
        );
        strip = strip.child(
            div()
                .id(("tab-cell", row.id))
                .flex()
                .items_center()
                .child(select)
                .child(close),
        );
    }
    strip
        .child(
            div()
                .id("new-tab")
                .cursor_pointer()
                .rounded_md()
                .px(px(theme::SPACE_2))
                .py(px(theme::SPACE_1))
                .min_w(px(theme::HIT_TARGET))
                .min_h(px(theme::HIT_TARGET))
                .flex()
                .items_center()
                .justify_center()
                .bg(rgb(theme::CONTROL))
                .hover(|s| s.bg(rgb(theme::HOVER)))
                .focusable()
                .focus(theme::focus_ring)
                .child("+")
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _, cx| {
                    this.act(&Action::New, cx);
                })),
        )
        .into_any_element()
}

impl Render for Companion {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let guard = self.shell.borrow();
        let mut page = div()
            .id("shell")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key))
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_2))
            .p(px(theme::SPACE_4))
            .bg(rgb(theme::BG))
            .text_color(rgb(theme::TEXT))
            .text_size(px(theme::FONT_SIZE_BODY));
        let Some(app) = guard.as_ref() else {
            return page;
        };
        if let Some((blocked, allowed)) = crate::blocking::counts() {
            page = page.child(format!(
                "Content filter · {blocked} blocked · {allowed} allowed"
            ));
        }
        let mut seq = 0usize;
        // One row list drives everything: rendering, the arrow-key length and
        // the Return target. A non-URL omnibox text adds the trailing
        // "search with the engine" row (T7).
        let suggestions: Vec<DropdownRow> = self
            .edit
            .as_ref()
            .map(|edit| {
                dropdown_rows(
                    edit.text(),
                    &app.suggestions(edit.text()),
                    &app.settings().search_engine,
                )
            })
            .unwrap_or_default();
        self.nav.set_len(suggestions.len());
        let nav = self.nav;
        let dropdown_open = self.edit.is_some() && self.suggestions_open && !suggestions.is_empty();
        let bookmarked = app.is_bookmarked();
        let address = address_field(
            self.edit.as_ref(),
            app.active().url.clone(),
            &suggestions,
            nav,
            dropdown_open,
            bookmarked,
            cx,
        );
        // Built before `button` (which borrows `cx`) so the strip can use
        // click listeners too.
        let strip = tab_strip(app, window, &self.scroll, cx);
        let mut button = |label: String, action: Action| {
            seq += 1;
            theme::button(
                seq,
                label,
                cx.listener(move |this, event: &gpui::ClickEvent, _, cx| {
                    this.click(&action, event.click_count(), cx)
                }),
            )
        };
        let row = || {
            div()
                .flex()
                .flex_wrap()
                .gap(px(theme::SPACE_1))
                .items_center()
        };
        let kind = app.launch().plan.profile_kind;
        let other = if kind == ProfileKind::Human {
            ProfileKind::Ephemeral
        } else {
            ProfileKind::Human
        };
        page = page.child(
            row()
                .child(
                    div()
                        .text_color(rgb(theme::ACCENT))
                        .child(format!("Rust Browser   /   {kind:?}")),
                )
                .child(button(
                    format!("Switch to {other:?}"),
                    Action::Restart(other),
                ))
                .child(button("Quit".into(), Action::Quit)),
        );
        if app.safe_mode() {
            page = page.child(
                div()
                    .text_color(rgb(theme::WARNING))
                    .child("Safe Mode • Extensions disabled")
                    .child(
                        app.shell()
                            .safe_mode_notice()
                            .map(|n| n.body.clone())
                            .unwrap_or_default(),
                    )
                    .child(button(
                        "Resume Normal Session".into(),
                        Action::Restart(kind),
                    )),
            );
        }
        let active = app.active();
        let toolbar = toolbar_state(
            active.can_go_back,
            active.can_go_forward,
            active.is_loading,
            active.is_pinned,
        );
        let mut control = |enabled: bool, id: &'static str, label: &'static str, action: Action| {
            if enabled {
                button(label.to_string(), action).into_any_element()
            } else {
                theme::disabled_button(id, label).into_any_element()
            }
        };
        let back = control(toolbar.back, "back", "Back", Action::Control(Command::Back));
        let forward = control(
            toolbar.forward,
            "forward",
            "Forward",
            Action::Control(Command::Forward),
        );
        let stop = control(toolbar.stop, "stop", "Stop", Action::Control(Command::Stop));
        let pin = control(toolbar.pin, "pin", toolbar.pin_label, Action::Pin);
        // Static glyph, no animation: text plus shape, not colour alone.
        let loading = if active.is_loading {
            div()
                .flex()
                .items_center()
                .gap(px(theme::SPACE_1))
                .text_color(rgb(theme::MUTED))
                .child("◷ Loading…")
                .into_any_element()
        } else {
            div().into_any_element()
        };
        page = page
            .child(strip)
            .child(
                row()
                    .child(back)
                    .child(forward)
                    .child(button("Reload".into(), Action::Control(Command::Reload)))
                    .child(stop)
                    .child(pin)
                    .child(loading)
                    .child(button("Close".into(), Action::CloseTab(active.id))),
            )
            .child(address)
            .child(row().child(button("Go".into(), Action::Go)).child(
                "⌘L to enter an address • Return to go • ⌘T new tab • ⌘W close • ⌘Tab cycle",
            ));
        if let Some((id, _)) = self.zoom_label
            && id == active.id
        {
            page = page.child(
                div()
                    .text_size(px(theme::FONT_SIZE_SM))
                    .child(format!("Host zoom {}", zoom_percent(app.active_zoom()))),
            );
        }
        if let Some(Err(reason)) = self.edit.as_ref().map(AddressEdit::submission) {
            page = page.child(div().text_color(rgb(theme::WARNING)).child(reason));
        }
        if !self.message.is_empty() || app.notice.is_some() {
            page = page.child(div().text_color(rgb(theme::WARNING)).child(
                if self.message.is_empty() {
                    app.notice.clone().unwrap_or_default()
                } else {
                    self.message.clone()
                },
            ));
        }
        page = page.child(
            div()
                .mt(px(theme::SPACE_3))
                .text_color(rgb(theme::ACCENT))
                .child("Extension review"),
        );
        if kind == ProfileKind::Human && !app.safe_mode() {
            page = page.child(button("Review unpacked MV3 folder…".into(), Action::Stage));
        }
        if app.extensions().is_empty() {
            page = page.child("No extensions in this profile");
        }
        for e in app.extensions() {
            let id = e.id.to_string();
            page = page
                .child(format!(
                    "{}   ·   {:?}   ·   {:?}   ·   {}",
                    id, e.requested.name, e.requested.version, e.status
                ))
                .child(format!(
                    "API {:?}  Optional {:?}",
                    e.requested.permissions, e.requested.optional_permissions
                ))
                .child(format!(
                    "Hosts {:?}  Optional {:?}",
                    e.requested.host_permissions, e.requested.optional_host_permissions
                ))
                .child(format!(
                    "Scripts {}  External {:?}",
                    serde_json::to_string(&e.requested.content_scripts)
                        .expect("content-script serialization is infallible"),
                    e.requested.externally_connectable
                ));
            if e.status == "quarantined" {
                page = page
                    .child(format!("Added capabilities {:?}", e.additions))
                    .child(format!("SHA-256 {}", e.digest));
                let mut decisions = row().child(button(
                    if app.launch().plan.verified_extension_dirs.is_empty() {
                        "Reject"
                    } else {
                        "Reject and restart"
                    }
                    .into(),
                    Action::Reject(id.clone()),
                ));
                if kind == ProfileKind::Human && !app.safe_mode() {
                    if self.approval.matches(&id, e.digest) {
                        // Keep Cancel in the position of the first click.
                        decisions = decisions.child(button("Cancel".into(), Action::CancelReview));
                        page = page
                            .child(decisions)
                            .child(
                                div()
                                    .mt(px(theme::SPACE_3))
                                    .text_color(rgb(theme::WARNING))
                                    .child(format!(
                                        "Allow {id} to use the permissions above on next launch?"
                                    )),
                            )
                            .child(row().child(button(
                                "Confirm approval".into(),
                                Action::Approve(id, e.digest.into()),
                            )));
                        continue;
                    }
                    decisions = decisions.child(button(
                        "Review approval…".into(),
                        Action::Review(id, e.digest.into()),
                    ));
                }
                page = page.child(decisions);
            } else if e.status == "approved" {
                page = page.child(button("Revoke and restart".into(), Action::Revoke(id)));
            }
        }
        page = page.child(
            div()
                .mt(px(theme::SPACE_3))
                .text_color(rgb(theme::ACCENT))
                .child("Settings"),
        );
        page = page.child(button(
            if self.settings_open {
                "Hide settings"
            } else {
                "Open settings"
            }
            .into(),
            Action::ToggleSettings,
        ));
        if self.settings_open {
            let settings = app.settings();
            if app.settings_ephemeral() {
                page = page.child(
                    div()
                        .text_color(rgb(theme::WARNING))
                        .child(SETTINGS_PRIVATE_NOTICE),
                );
            }
            for setting in SettingsRow::ALL {
                page = page.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(theme::SPACE_1))
                        .items_center()
                        .child(format!(
                            "{}   ·   {}",
                            setting.label(),
                            settings_row_value(&settings, setting)
                        )),
                );
                if setting == SettingsRow::Homepage {
                    if self.settings_homepage.is_none() {
                        page = page.child(button("Edit homepage".into(), Action::SettingsEdit));
                    } else {
                        let mut field = div()
                            .id("settings-homepage")
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .rounded_md()
                            .px(px(theme::SPACE_2))
                            .py(px(theme::SPACE_1))
                            .bg(rgb(theme::FIELD));
                        if let Some(edit) = &self.settings_homepage {
                            for span in edit.spans() {
                                field = match span {
                                    EditSpan::Caret => {
                                        field.child(div().text_color(rgb(theme::TEXT)).child("▏"))
                                    }
                                    EditSpan::Text {
                                        text,
                                        selected: true,
                                    } => field.child(div().bg(rgb(theme::SELECTION)).child(text)),
                                    EditSpan::Text {
                                        text,
                                        selected: false,
                                    } => field.child(text),
                                };
                            }
                        }
                        page = page.child(field).child(button(
                            "Save homepage".into(),
                            Action::SettingsCommitHomepage,
                        ));
                    }
                } else if setting == SettingsRow::SearchEngine {
                    page = page
                        .child(button("◀".into(), Action::SettingsCycle(false)))
                        .child(button("▶".into(), Action::SettingsCycle(true)));
                } else if setting.is_toggle() {
                    page = page.child(button("Toggle".into(), Action::SettingsToggle(setting)));
                }
                if let Some(note) = settings_row_note(&settings, setting) {
                    page = page.child(div().text_color(rgb(theme::MUTED_SUBTLE)).child(note));
                }
            }
            if let Some(error) = &self.settings_error {
                page = page.child(div().text_color(rgb(theme::ERROR)).child(error.clone()));
            }
            page = page.child("⌘, toggles settings • Esc closes • ←/→ cycles the search engine");
        }
        page = page.child(
            div()
                .mt(px(theme::SPACE_3))
                .text_color(rgb(theme::ACCENT))
                .child("Downloads"),
        );
        for (i, d) in app.downloads.notices().enumerate() {
            page = page.child(d.localized_status).child(
                row()
                    .child(button("Open as text".into(), Action::Preview(i)))
                    .child(button("Show in Finder".into(), Action::Reveal(i))),
            );
        }
        page.child(button("Clear download list".into(), Action::Clear))
    }
}

pub fn run(root: PathBuf, kind: ProfileKind, safe: bool, smoke: bool) -> Result<()> {
    let fixture = smoke.then(tempfile::tempdir).transpose()?;
    let root = fixture
        .as_ref()
        .map(|d| d.path().to_path_buf())
        .unwrap_or(root);
    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let startup = CefRuntimeAdapter::new(smoke)
                .map_err(Into::into)
                .and_then(|engine| Shell::boot(&root, kind, safe, engine));
            let app = startup.unwrap_or_else(|e| {
                eprintln!("Browser startup failed: {e}");
                std::process::exit(1)
            });
            let shell = Rc::new(RefCell::new(Some(app)));
            let restart = Rc::new(RefCell::new(None));
            let session = shell.clone();
            let requested = restart.clone();
            let mut fixture = fixture;
            cx.on_app_quit(move |_| {
                if let Some(app) = session.borrow_mut().take() {
                    if let Err(e) = app.shutdown() {
                        eprintln!("Shutdown failed: {e}");
                        std::process::exit(1);
                    }
                    if let Some(next) = requested.take() {
                        if smoke {
                            std::process::exit(1);
                        }
                        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                        cmd.arg("--profile-root").arg(&root);
                        if next == ProfileKind::Ephemeral {
                            cmd.arg("--ephemeral");
                        }
                        eprintln!("Restart failed: {}", cmd.exec());
                        std::process::exit(1);
                    }
                    if let Some(profile) = fixture.take()
                        && let Err(e) = crate::driver::close_smoke_profile(profile)
                    {
                        eprintln!("Smoke profile cleanup failed: {e}");
                        std::process::exit(1);
                    }
                    println!("RB_CLEAN_SHUTDOWN");
                }
                async {}
            })
            .detach();
            let bounds = Bounds::centered(
                None,
                size(px(theme::WINDOW_WIDTH), px(theme::WINDOW_HEIGHT)),
                cx,
            );
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(
                        px(theme::WINDOW_MIN_WIDTH),
                        px(theme::WINDOW_MIN_HEIGHT),
                    )),
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some("Rust Browser".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                move |window, cx| {
                    cx.new(|cx| {
                        let focus = cx.focus_handle();
                        window.focus(&focus, cx);
                        if smoke {
                            native_smoke(cx);
                        }
                        cx.spawn(async move |this, cx| {
                            loop {
                                cx.background_executor()
                                    .timer(Duration::from_millis(50))
                                    .await;
                                if this
                                    .update(cx, |this: &mut Companion, cx| {
                                        let mut guard = this.shell.borrow_mut();
                                        let Some(app) = guard.as_mut() else { return };
                                        if this.zoom_label.is_some_and(|(_, start)| {
                                            start.elapsed() >= Duration::from_secs(2)
                                        }) {
                                            this.zoom_label = None;
                                            cx.notify();
                                        }
                                        match app.poll() {
                                            Ok(false) => {}
                                            Ok(true) => cx.notify(),
                                            Err(e) => {
                                                this.message = e.to_string();
                                                cx.notify();
                                            }
                                        }
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        })
                        .detach();
                        Companion {
                            shell,
                            focus,
                            edit: None,
                            message: String::new(),
                            approval: ApprovalIntent::default(),
                            restart,
                            nav: SuggestionNav::default(),
                            suggestions_open: false,
                            settings_open: false,
                            settings_homepage: None,
                            settings_error: None,
                            scroll: ScrollHandle::new(),
                            zoom_label: None,
                        }
                    })
                },
            )
            .detach();
            cx.activate(true);
        });
    Ok(())
}

/// Runs only against an isolated profile and the runner's loopback fixture.
fn native_smoke(cx: &mut Context<Companion>) {
    let port = std::env::var("RB_FIXTURE_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok());
    #[cfg(feature = "download-survival")]
    if let Ok(mode) = std::env::var("RB_SURVIVAL") {
        return survival(cx, port.unwrap(), mode);
    }
    cx.spawn(async move |this, cx| {
        let mut step = 0;
        let mut first_tab = 0u64;
        for _ in 0..200 {
            cx.background_executor()
                .timer(Duration::from_millis(100))
                .await;
            let done = this
                .update(cx, |this, cx| {
                    let mut guard = this.shell.borrow_mut();
                    let app = guard.as_mut().unwrap();
                    app.poll().unwrap();
                    if app.active().is_loading {
                        return false;
                    }
                    match step {
                        // Tab-strip actions, exercised through the same
                        // Action path the strip buttons use: two new tabs,
                        // select the first tab, close the last (background)
                        // tab, then close the active tab.
                        0 => {
                            first_tab = app.active().id;
                            drop(guard);
                            this.click(&Action::New, 1, cx);
                        }
                        1 => {
                            drop(guard);
                            this.click(&Action::New, 1, cx);
                        }
                        2 => {
                            drop(guard);
                            this.click(&Action::Select(first_tab), 1, cx);
                        }
                        3 => {
                            let last = app.shell().tabs().last().unwrap().id;
                            drop(guard);
                            this.click(&Action::CloseTab(last), 1, cx);
                        }
                        4 if app.shell().tabs().len() != 2 || app.active().id != first_tab => {
                            return false
                        }
                        4 => {
                            drop(guard);
                            this.click(&Action::CloseTab(first_tab), 1, cx);
                        }
                        5 if app.shell().tabs().len() != 1 => return false,
                        5 if native_smoke_after_tab_close(app.launch().plan.profile_kind)
                            == NativeSmokeCompletion::CleanShutdown =>
                        {
                            println!("RB_NATIVE_TABS_OK");
                            cx.quit();
                            return true;
                        }
                        5 if port.is_some()
                            && app.launch().plan.profile_kind == ProfileKind::Human =>
                        {
                            app.navigate(&format!("http://127.0.0.1:{}/", port.unwrap()))
                                .unwrap();
                        }
                        6 => {
                            if app.active().title != "L1 fixture"
                                || !app.active().url.starts_with("http://127.0.0.1:")
                            {
                                return false;
                            }
                            if let Some((blocked, allowed)) = crate::blocking::counts() {
                                println!("RB_FILTER blocked={blocked} allowed={allowed}");
                            }
                            app.navigate(&format!("{}download", app.active().url))
                                .unwrap();
                        }
                        7 => {
                            if app.downloads.notices().next().is_none() {
                                return false;
                            }
                            assert_eq!(app.downloads.open(0).unwrap(), "fixture");
                            println!("RB_NATIVE_NAV_DOWNLOAD_OK");
                        }
                        8 if app.launch().plan.profile_kind == ProfileKind::Human && !app.safe_mode() => {
                            // run() always gives native smoke a fresh throwaway profile.
                            let src = tempfile::tempdir().unwrap();
                            std::fs::write(src.path().join("manifest.json"),
                                r#"{"manifest_version":3,"version":"1","name":"Review fixture","permissions":["storage"]}"#).unwrap();
                            app.stage_extension("fixture", src.path()).unwrap();
                            let digest = app.extensions()[0].digest.to_owned();
                            drop(guard);
                            let review = Action::Review("fixture".into(), digest.clone());
                            let confirm = Action::Approve("fixture".into(), digest);
                            let notice = "First line\nSecond line\nThird line";
                            this.message = notice.into();
                            this.click(&review, 1, cx);
                            assert_eq!(this.message, notice);
                            this.click(&confirm, 2, cx);
                            this.click(&confirm, 1, cx);
                            assert_eq!(this.shell.borrow().as_ref().unwrap().extensions()[0].status, "quarantined");
                            this.click(&review, 1, cx);
                            this.click(&confirm, 1, cx);
                            assert_eq!(this.shell.borrow().as_ref().unwrap().extensions()[0].status, "approved");
                            println!("RB_NATIVE_REVIEW_OK");
                        }
                        _ => {
                            println!("RB_NATIVE_TABS_OK");
                            cx.quit();
                            return true;
                        }
                    }
                    step += 1;
                    false
                })
                .unwrap();
            if done {
                return;
            }
        }
        panic!("Native CEF smoke timed out at step {step}");
    })
    .detach();
}

#[cfg(feature = "download-survival")]
fn survival(cx: &mut Context<Companion>, port: u16, mode: String) {
    unsafe extern "C" {
        fn rb_probe_start(owner: u64, target: u64, port: i32, immediate: i32);
        fn rb_probe_finish();
    }
    cx.spawn(async move |this, cx| {
        let mut sibling = 0;
        let mut owner = 0;
        let mut started = false;
        let ack = PathBuf::from(std::env::var_os("RB_INSPECTED").unwrap());
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(100))
                .await;
            let done = this
                .update(cx, |this, cx| {
                    let mut guard = this.shell.borrow_mut();
                    let app = guard.as_mut().unwrap();
                    app.poll().unwrap();
                    if started {
                        if ack.exists() {
                            println!("RB_NOTICES {}", app.downloads.notices().count());
                            unsafe { rb_probe_finish() };
                            cx.quit();
                            return true;
                        }
                    } else if !app.active().is_loading {
                        if sibling == 0 {
                            sibling = app.active().id;
                            drop(guard);
                            this.click(&Action::New, 1, cx);
                        } else if owner == 0 {
                            owner = app.active().id;
                            assert_ne!(owner, sibling);
                            drop(guard);
                            this.click(&Action::Select(sibling), 1, cx);
                        } else {
                            assert_eq!(app.active().id, sibling);
                            let target = if mode == "sibling" { sibling } else { owner };
                            println!(
                                "RB_DEST {}",
                                app.launch().plan.user_data_dir.join("Downloads").display()
                            );
                            unsafe {
                                rb_probe_start(owner, target, port.into(), (mode == "start").into())
                            };
                            started = true;
                        }
                    }
                    false
                })
                .unwrap();
            if done {
                return;
            }
        }
    })
    .detach();
}
