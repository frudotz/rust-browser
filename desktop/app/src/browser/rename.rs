//! Renaming a tab, as Arc has it: a double click on its row, or Rename in its
//! menu, and the row shows that name in place of the page's title. An empty
//! name gives the title back.
//!
//! The name belongs to the tab, not the page, so it stays as the tab goes
//! from site to site. A pin's is kept with the pin, a Today tab's with the
//! session.

use gpui::{div, prelude::*, AnyElement, Context, KeyDownEvent, Role, SharedString, Window};

use super::{BrowserWindow, EditOutcome, LineEdit, Tab};

/// How long a name can be. A row shows far less.
const MAX_NAME: usize = 120;

/// What a tab is called after its name was edited to `typed`: nothing of its
/// own if that is empty, or just the title the page has anyway.
fn name_from(typed: &str, page_title: &str) -> Option<String> {
    let name: String = typed.trim().chars().take(MAX_NAME).collect();
    (!name.is_empty() && name != page_title).then_some(name)
}

impl BrowserWindow {
    /// The name in a tab's row, as text or as the field it is edited in.
    pub(super) fn render_tab_label(&self, tab: &Tab, cx: &mut Context<Self>) -> AnyElement {
        let edit = self
            .tab_edit
            .as_ref()
            .filter(|(editing, _)| *editing == tab.id)
            .map(|(_, edit)| edit);
        match edit {
            Some(edit) => div()
                .id("tab-name")
                .role(Role::TextInput)
                .aria_label("Tab name")
                .aria_value(SharedString::from(edit.text.clone()))
                .track_focus(&self.tab_edit_focus)
                .on_key_down(cx.listener(Self::on_tab_edit_key))
                .on_mouse_down_out(
                    cx.listener(|this, _, window, cx| this.finish_tab_rename(true, window, cx)),
                )
                .flex_1()
                .min_w_0()
                .child(Self::render_field_text(edit, "Tab name"))
                .into_any_element(),
            None => div()
                .flex_1()
                .min_w_0()
                .truncate()
                .child(SharedString::from(self.row_title(tab, cx)))
                .into_any_element(),
        }
    }

    pub(super) fn is_renaming_tab(&self, id: u64) -> bool {
        self.tab_edit
            .as_ref()
            .is_some_and(|(editing, _)| *editing == id)
    }

    /// Typing a name ends when the keyboard goes somewhere else, however it
    /// got there: a click in the page, another tab, another space.
    pub(super) fn watch_tab_rename(&self, window: &mut Window, cx: &mut Context<Self>) {
        cx.on_focus_out(&self.tab_edit_focus, window, |this, _, _, cx| {
            this.settle_tab_rename(true, cx)
        })
        .detach();
    }

    /// Opens a tab's name for typing, with what it is called now selected.
    pub(super) fn start_tab_rename(
        &mut self,
        id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Another name half typed is kept, not thrown away.
        self.settle_tab_rename(true, cx);
        let Some(tab) = self.all_tabs().find(|tab| tab.id == id) else {
            return;
        };
        self.tab_edit = Some((id, LineEdit::new(tab.label(cx), true)));
        window.focus(&self.tab_edit_focus, cx);
        cx.notify();
    }

    /// Ends the typing. With `keep` what was typed becomes the tab's name.
    fn settle_tab_rename(&mut self, keep: bool, cx: &mut Context<Self>) {
        let Some((id, edit)) = self.tab_edit.take() else {
            return;
        };
        let title = self.all_tabs().find(|tab| tab.id == id);
        let title = title.map(|tab| tab.title(cx)).unwrap_or_default();
        let name = name_from(&edit.text, &title);
        let mut pinned = false;
        if let Some(tab) = self.tab_mut(id).filter(|tab| keep && tab.name != name) {
            tab.name = name;
            pinned = tab.pinned;
        }
        // A Today tab's name goes with the session, which follows every
        // change to the window by itself.
        if pinned {
            self.save_spaces(cx);
        }
        cx.notify();
    }

    /// Ends the typing and gives the keyboard back to the page.
    fn finish_tab_rename(&mut self, keep: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.settle_tab_rename(keep, cx);
        if self.tab_edit_focus.is_focused(window) {
            self.focus_page(window, cx);
        }
    }

    fn on_tab_edit_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((_, edit)) = self.tab_edit.as_mut() else {
            return;
        };
        match edit.handle_key(&event.keystroke) {
            EditOutcome::Submit { .. } => self.finish_tab_rename(true, window, cx),
            EditOutcome::Cancel => self.finish_tab_rename(false, window, cx),
            EditOutcome::Edited => cx.notify(),
            EditOutcome::Ignored => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_name_gives_the_title_back() {
        assert_eq!(name_from("  ", "Inbox (3)"), None);
        assert_eq!(name_from("", "Inbox (3)"), None);
    }

    #[test]
    fn the_title_itself_is_not_a_name() {
        // Or the row would stop following the page from then on.
        assert_eq!(name_from("Inbox (3)", "Inbox (3)"), None);
        assert_eq!(name_from(" Mail ", "Inbox (3)"), Some("Mail".into()));
    }

    #[test]
    fn a_name_has_a_limit() {
        let name = name_from(&"é".repeat(MAX_NAME + 40), "").unwrap();
        assert_eq!(name.chars().count(), MAX_NAME);
    }
}
