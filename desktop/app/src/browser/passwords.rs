//! Saved passwords. Chromium's password manager does the work: it notices a
//! sign-in, keeps what the user agrees to, fills it in again, and has its own
//! page for looking after the list. What is here is the one piece it cannot
//! show without a Chrome window, the question whether to save.

use gpui::{
    div, prelude::*, px, rgba, AnyElement, App, Context, ElementId, MouseButton, Role, Window,
};
use gpui_cef::{PasswordAnswer, PasswordPrompt};

use super::BrowserWindow;
use crate::{style::*, url::display_host};

/// Chromium's page of saved passwords, as it ends up after its redirect.
const PASSWORDS_URL: &str = "chrome://password-manager/passwords";

/// What the strip asks, for a sign-in at `host`.
fn question(prompt: &PasswordPrompt, host: &str) -> String {
    let verb = if prompt.is_update { "Update" } else { "Save" };
    match prompt.username.as_str() {
        "" => format!("{verb} the password for {host}?"),
        username => format!("{verb} the password for {username} on {host}?"),
    }
}

impl BrowserWindow {
    /// Chromium's own page for the saved passwords of this window's profile.
    pub(super) fn open_passwords(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !gpui_cef::saves_passwords() {
            self.show_toast("This build does not save passwords", cx);
            return;
        }
        // A private window keeps none, and has nothing of its own to list.
        if self.is_private() {
            self.show_toast("Private windows do not save passwords", cx);
            return;
        }
        self.show_page(PASSWORDS_URL.into(), window, cx);
    }

    fn answer_password_prompt(
        &mut self,
        tab_id: u64,
        prompt: i32,
        answer: PasswordAnswer,
        cx: &mut Context<Self>,
    ) {
        let page = self.tab_mut(tab_id).and_then(|tab| tab.webview.clone());
        if let Some(page) = page {
            page.read(cx).answer_password_prompt(prompt, answer);
        }
        cx.notify();
    }

    /// Answers the active page's prompt as its buttons would, by name. See
    /// `ORBIT_DEV_PASSWORD_ANSWER` in `pages.rs`.
    pub(super) fn dev_answer_password_prompt(&mut self, answer: &str, cx: &mut Context<Self>) {
        let answer = match answer {
            "save" => PasswordAnswer::Save,
            "never" => PasswordAnswer::Never,
            "not-now" => PasswordAnswer::NotNow,
            "closed" => PasswordAnswer::Closed,
            _ => return log::warn!("no such answer to a password prompt: {answer}"),
        };
        let prompt = self
            .active_webview()
            .and_then(|page| page.read(cx).password_prompt());
        match (self.active, prompt) {
            (Some(tab), Some(prompt)) => {
                log::info!("answering password prompt {} with {answer:?}", prompt.id);
                self.answer_password_prompt(tab, prompt.id, answer, cx);
            }
            _ => log::info!("no password prompt to answer"),
        }
    }

    /// The offer to save the sign-in just made in the active page, as a strip
    /// above it. None while nothing is offered.
    pub(super) fn render_password_prompt(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let tab = self.active?;
        let prompt = self.active_webview()?.read(cx).password_prompt()?;
        let id = prompt.id;
        let browser = cx.entity().downgrade();
        let answer = move |answer, cx: &mut App| {
            browser
                .update(cx, |this, cx| {
                    this.answer_password_prompt(tab, id, answer, cx)
                })
                .ok();
        };
        let button = |name: &'static str, label: &'static str, choice: PasswordAnswer| {
            let answer = answer.clone();
            super::notice::button(
                ElementId::NamedInteger(name.into(), id as u64),
                label,
                choice == PasswordAnswer::Save,
            )
            .on_click(move |_, _, cx| answer(choice, cx))
            .into_any_element()
        };
        let close = {
            let answer = answer.clone();
            div()
                .id(ElementId::NamedInteger("password-close".into(), id as u64))
                .role(Role::Button)
                .aria_label("Close")
                .flex()
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .size(px(28.))
                .rounded(px(8.))
                .cursor_pointer()
                .hover(|style| style.bg(rgba(colors().glass_hover)))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(move |_, _, cx| answer(PasswordAnswer::Closed, cx))
                .child(icon("x", rgba(colors().text_dim)))
        };
        let host = display_host(&prompt.origin);
        // Never is for a site with nothing saved yet.
        let never =
            (!prompt.is_update).then(|| button("password-never", "Never", PasswordAnswer::Never));
        let buttons = never
            .into_iter()
            .chain([
                button("password-later", "Not Now", PasswordAnswer::NotNow),
                button(
                    "password-save",
                    if prompt.is_update { "Update" } else { "Save" },
                    PasswordAnswer::Save,
                ),
            ])
            .collect();
        let body = div()
            .flex()
            .items_start()
            .gap_2()
            .child(
                super::notice::text(question(&prompt, &host), None)
                    .flex_1()
                    .pt(px(1.)),
            )
            // Up in the corner, out of the answers' row.
            .child(div().mt(px(-5.)).mr(px(-5.)).child(close));
        Some(
            super::notice::card(
                ElementId::NamedInteger("password-prompt".into(), id as u64),
                "key",
                body,
                buttons,
            )
            .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt(username: &str, is_update: bool) -> PasswordPrompt {
        PasswordPrompt {
            id: 1,
            origin: "https://example.com".into(),
            username: username.into(),
            is_update,
        }
    }

    #[test]
    fn the_strip_names_who_signs_in_where() {
        assert_eq!(
            question(&prompt("ada", false), "example.com"),
            "Save the password for ada on example.com?"
        );
        assert_eq!(
            question(&prompt("ada", true), "example.com"),
            "Update the password for ada on example.com?"
        );
        assert_eq!(
            question(&prompt("", false), "example.com"),
            "Save the password for example.com?"
        );
    }
}
