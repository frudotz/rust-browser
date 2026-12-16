//! The sidebar's rows for downloads under way, and the notice when one ends.

use std::time::Instant;

use gpui::{div, prelude::*, px, relative, rgba, AnyElement, Context, Role, SharedString, Window};
use gpui_cef::{DownloadAction, DownloadState};

use super::BrowserWindow;
use crate::{
    downloads::{Downloads, Item, Notice},
    style::*,
};

impl BrowserWindow {
    /// Keeps this window's sidebar up to date. Only the window in front says
    /// when a download ends.
    pub(super) fn watch_downloads(window: &mut Window, cx: &mut Context<Self>) {
        let downloads = Downloads::global(cx);
        cx.observe(&downloads, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(
            &downloads,
            window,
            |this, _, (notice, private), window, cx| {
                if window.is_window_active() && *private == this.is_private() {
                    this.show_toast(notice_text(notice), cx);
                }
            },
        )
        .detach();
    }

    fn control_download(&self, key: u64, action: DownloadAction, cx: &mut Context<Self>) {
        Downloads::global(cx).update(cx, |downloads, cx| downloads.control(key, action, cx));
    }

    fn render_download(&self, item: &Item, cx: &mut Context<Self>) -> AnyElement {
        let key = item.key;
        let paused = item.state == DownloadState::Paused;
        let id = |name: &'static str| SharedString::from(format!("download-{name}-{key}"));
        let controls = if item.is_active() {
            let (name, action) = if paused {
                ("player-play", DownloadAction::Resume)
            } else {
                ("player-pause", DownloadAction::Pause)
            };
            vec![
                self.icon_button(id("pause"), name, true, cx, move |this, _, cx| {
                    this.control_download(key, action, cx)
                })
                .aria_label(if paused {
                    "Resume Download"
                } else {
                    "Pause Download"
                }),
                self.icon_button(id("cancel"), "x", true, cx, move |this, _, cx| {
                    this.control_download(key, DownloadAction::Cancel, cx)
                })
                .aria_label("Cancel Download"),
            ]
        } else {
            vec![self
                .icon_button(id("reveal"), "folder", true, cx, move |_, _, cx| {
                    Downloads::global(cx).read(cx).reveal(key, cx)
                })
                .aria_label("Show in Finder")]
        };
        div()
            .id(id("row"))
            .role(Role::Group)
            .aria_label(SharedString::from(format!(
                "{}, {}",
                item.name(),
                item.status()
            )))
            .flex()
            .flex_col()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .rounded(px(10.))
            .cursor_pointer()
            .hover(|style| style.bg(rgba(colors().glass)))
            .on_click(
                cx.listener(|this, _, window, cx| this.open_own_page("downloads", window, cx)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon("download", rgba(colors().text_dim)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .truncate()
                                    .text_sm()
                                    .text_color(rgba(colors().text_dim))
                                    .child(SharedString::from(item.name())),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(rgba(colors().text_faint))
                                    .child(SharedString::from(item.status())),
                            ),
                    )
                    .children(controls),
            )
            .children(item.is_active().then(|| {
                let done = item.progress().unwrap_or(0.);
                div()
                    .mt_1()
                    .h(px(3.))
                    .w_full()
                    .rounded(px(2.))
                    .bg(rgba(colors().stroke))
                    .child(
                        div()
                            .h_full()
                            .w(relative(done))
                            .rounded(px(2.))
                            .bg(rgba(colors().accent)),
                    )
            }))
            .into_any_element()
    }

    /// What is downloading, and what just finished. Nothing at all otherwise.
    pub(super) fn render_downloads(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let items: Vec<Item> = Downloads::global(cx)
            .read(cx)
            .list()
            .in_sidebar(Instant::now(), self.is_private())
            .cloned()
            .collect();
        (!items.is_empty()).then(|| {
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .gap(px(2.))
                .children(items.iter().map(|item| self.render_download(item, cx)))
                .into_any_element()
        })
    }
}

fn notice_text(notice: &Notice) -> String {
    match notice {
        Notice::Finished(name) => format!("{name} downloaded"),
        Notice::Failed(name) => format!("{name} failed to download"),
    }
}
