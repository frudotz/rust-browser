//! The question before an extension from the store goes in, as Chrome asks
//! it: what it is, and what it will be able to do.
//!
//! It is a panel window laid over the browser window, like site info, because
//! gpui cannot draw over a windowed page. Being out of the page is also what
//! makes it a question: nothing in the store's page can see it or press it.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use gpui::{
    div, img, prelude::*, px, rgb, rgba, Animation, AnimationExt, App, Context, EventEmitter,
    FocusHandle, FontWeight, KeyDownEvent, MouseButton, Role, SharedString, Subscription, Window,
    WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions,
};

use super::{store_page::ButtonState, Offer};
use crate::{
    browser::{
        close_overlay, ease_peek_in, meeting::allow_is_ready, BrowserWindow,
        FLOATING_SIDEBAR_RADIUS, PEEK_SLIDE_IN,
    },
    extensions,
    style::*,
};

const WIDTH: f32 = 400.;
/// How far below the window's top edge the panel hangs.
const TOP: f32 = TITLEBAR_HEIGHT + 20.;
const ICON: f32 = 52.;
/// Roughly how tall the panel is, with a few abilities to list.
const HEIGHT: f32 = 420.;
/// How dark the page goes behind the panel, out of 255.
const SCRIM: u32 = 0x29;

/// The icon for an ability, and whether it is one to stop and think about:
/// reach into every site, or into what the user has been doing.
fn ability_look(words: &str) -> (&'static str, bool) {
    let has = |part: &str| words.contains(part);
    if has("every site") {
        ("alert-triangle", true)
    } else if has("site") || has("traffic") {
        ("world", false)
    } else if has("history") || has("where your tabs go") {
        ("history", false)
    } else if has("bookmark") {
        ("bookmark", false)
    } else if has("download") || has("save whole pages") {
        ("download", false)
    } else if has("clipboard") {
        ("clipboard", false)
    } else if has("cookies") {
        ("key", false)
    } else if has("record") {
        ("video", false)
    } else if has("tabs") {
        ("layout-columns", false)
    } else if has("debug") {
        ("code", false)
    } else if has("apps on this Mac") || has("other extensions") {
        ("settings", false)
    } else if has("clear") {
        ("trash", false)
    } else {
        ("puzzle", false)
    }
}

/// What the user said.
pub(super) enum Answer {
    Add,
    /// `deactivated`: because something else was clicked, which keeps the
    /// keyboard.
    Cancel {
        deactivated: bool,
    },
}

pub(in crate::browser) struct InstallPrompt {
    name: SharedString,
    icon: Option<PathBuf>,
    version: SharedString,
    description: SharedString,
    abilities: Vec<&'static str>,
    /// The space's color, as a light, for the line over the name.
    glow: u32,
    /// The space's theme: the panel is a card of the space, as the hover
    /// sidebar is, with its backdrop.
    theme: SpaceTheme,
    focus: FocusHandle,
    done: bool,
    /// When it appeared. Until it has been up a moment, Enter and the add
    /// button do nothing: the store page can bring it up at any time, under
    /// a key or a click that was meant for something else.
    shown: Instant,
    _activation: Option<Subscription>,
}

impl EventEmitter<Answer> for InstallPrompt {}

/// What the prompt asks about.
struct Asked {
    name: SharedString,
    version: SharedString,
    description: SharedString,
    icon: Option<PathBuf>,
    abilities: Vec<&'static str>,
    glow: u32,
    theme: SpaceTheme,
}

/// The prompt while it is open, and which store page it is for.
pub(super) struct OpenPrompt {
    tab: u64,
    id: String,
    window: gpui::WindowHandle<InstallPrompt>,
    _answered: Subscription,
}

impl InstallPrompt {
    /// Takes the keyboard in the window it shows in, and is a no once that
    /// stops being the active one.
    fn attach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        self._activation = Some(cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.answer(Answer::Cancel { deactivated: true }, cx);
            }
        }));
    }

    fn answer(&mut self, answer: Answer, cx: &mut Context<Self>) {
        if !std::mem::replace(&mut self.done, true) {
            cx.emit(answer);
        }
    }

    /// Adds, if the prompt has been up long enough to be a real yes.
    fn add(&mut self, cx: &mut Context<Self>) {
        if takes_yes(self.shown, Instant::now()) {
            self.answer(Answer::Add, cx);
        }
    }
}

/// Whether a prompt that appeared at `shown` takes a yes at `now`: after the
/// same wait as the media permission strip's Allow.
fn takes_yes(shown: Instant, now: Instant) -> bool {
    allow_is_ready(Some(shown), now)
}

impl Render for InstallPrompt {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = colors();
        let glow = self.glow;
        let lit = move |alpha: u32| rgba(glow << 8 | alpha);

        // An icon from the app's set, at `size`.
        let sign = |name: &str, color: gpui::Rgba, size: f32| {
            gpui::svg()
                .path(SharedString::from(format!("icons/{name}.svg")))
                .size(px(size))
                .flex_shrink_0()
                .text_color(color)
        };
        let picture = match &self.icon {
            Some(path) => img(path.clone())
                .size(px(ICON))
                .rounded(px(10.))
                .into_any_element(),
            None => div()
                .size(px(ICON))
                .rounded(px(10.))
                .flex()
                .items_center()
                .justify_center()
                .bg(rgba(palette.glass_active))
                .child(sign("puzzle", rgba(palette.text_dim), 24.))
                .into_any_element(),
        };
        let source = if self.version.is_empty() {
            "Chrome Web Store".to_string()
        } else {
            format!("Version {} · Chrome Web Store", self.version)
        };
        let heading = div()
            .flex()
            .items_center()
            .gap_4()
            .child(div().size(px(ICON)).flex_shrink_0().child(picture))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .min_w_0()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(lit(0xff))
                            .child("Add extension"),
                    )
                    .child(
                        div()
                            .id("install-name")
                            .role(Role::Heading)
                            .aria_label(SharedString::from(format!("Add {}?", self.name)))
                            .truncate()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.name.clone()),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .text_color(rgba(palette.text_dim))
                            .child(source),
                    ),
            );
        let description = (!self.description.is_empty()).then(|| {
            div()
                .text_sm()
                .line_clamp(2)
                .text_color(rgba(palette.text_dim))
                .child(self.description.clone())
        });

        // What it will be able to do, each with its sign. Reach into every
        // site stands out from the rest.
        let row = |name: &'static str, wary: bool, words: String| {
            let (chip, mark) = if wary {
                (rgba(0xf5a52433), rgba(0xf5a524ff))
            } else {
                (rgba(palette.glass_active), rgba(palette.text_dim))
            };
            div()
                .flex()
                .items_center()
                .gap_3()
                .text_sm()
                .child(
                    div()
                        .size(px(26.))
                        .flex_shrink_0()
                        .rounded(px(8.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .bg(chip)
                        .child(sign(name, mark, 15.)),
                )
                .child(words)
        };
        // Only when there is something to say: an extension that asks for
        // nothing gets the plain question, with no box to say so.
        let abilities = (!self.abilities.is_empty()).then(|| {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(10.))
                .bg(rgba(palette.glass))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgba(palette.text_dim))
                        .child("It will be able to"),
                )
                .children(self.abilities.iter().map(|ability| {
                    let (name, wary) = ability_look(ability);
                    let mut words = ability.to_string();
                    if let Some(first) = words.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    row(name, wary, words)
                }))
        });

        // The buttons are the browser's own: quiet until pointed at, and the
        // one that adds filled in the color of the text.
        let (tone, on_tone) = if is_dark() {
            (rgb(0xffffff), rgb(0x111111))
        } else {
            (rgb(0x111111), rgb(0xffffff))
        };
        let button = |id: &'static str, label: &'static str| {
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(label)
                .flex()
                .items_center()
                .gap_2()
                .h(px(32.))
                .px_3()
                .rounded(px(9.))
                .text_sm()
                .cursor_pointer()
        };
        let buttons = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                button("install-cancel", "Cancel")
                    .text_color(rgba(palette.text_dim))
                    .hover(|style| style.bg(rgba(colors().glass_hover)))
                    .active(|style| style.bg(rgba(colors().glass_active)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.answer(Answer::Cancel { deactivated: false }, cx)
                    }))
                    .child("Cancel"),
            )
            .child(
                button("install-add", "Add extension")
                    .font_weight(FontWeight::MEDIUM)
                    .bg(tone)
                    .text_color(on_tone)
                    .hover(|style| style.opacity(0.9))
                    .active(|style| style.opacity(0.8))
                    .on_click(cx.listener(|this, _, _, cx| this.add(cx)))
                    .child(sign("puzzle", on_tone, 15.))
                    .child("Add extension"),
            );
        // A card of the space, like the hover sidebar: its backdrop, its
        // edge, its corners and its shadow. This window lies over the whole
        // browser window, so the panel's place in it is its place there.
        let size = window.viewport_size();
        // About as tall as it comes out: only the gradient's far end and the
        // grain's reach go by this.
        let place = gpui::Bounds::new(
            gpui::point((size.width - px(WIDTH)) / 2., px(TOP)),
            gpui::size(px(WIDTH), px(HEIGHT)),
        );
        let panel = div()
            .relative()
            .child(space_card_backdrop(
                &self.theme,
                size,
                place,
                FLOATING_SIDEBAR_RADIUS,
            ))
            .border_1()
            .border_color(rgba(palette.stroke))
            .shadow(floating_card_shadow())
            .w(px(WIDTH))
            .mt(px(TOP))
            .p_4()
            .rounded(px(FLOATING_SIDEBAR_RADIUS))
            .flex()
            .flex_col()
            .gap_4()
            .text_color(rgba(palette.text))
            // Clicks inside the panel must not count as clicks outside it.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(heading)
            .children(description)
            .children(abilities)
            .child(buttons)
            // It comes in as the hover sidebar does, with its curve and in
            // its time, only from above.
            .with_animation(
                "install-prompt",
                Animation::new(PEEK_SLIDE_IN).with_easing(ease_peek_in),
                |panel, delta| {
                    panel
                        .opacity((delta * 3.).min(1.))
                        .mt(px(TOP - 24. * (1. - delta)))
                },
            );

        // The window lies over the whole browser window and dims it, so the
        // question is the one thing lit. A click anywhere but the panel is a
        // no.
        div()
            .size_full()
            .flex()
            .justify_center()
            .items_start()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                match event.keystroke.key.as_str() {
                    "escape" => this.answer(Answer::Cancel { deactivated: false }, cx),
                    // A held key repeats: one pressed before the prompt
                    // came up must not count once the wait is over.
                    "enter" if !event.is_held => this.add(cx),
                    _ => {}
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.answer(Answer::Cancel { deactivated: false }, cx)
                }),
            )
            .child(panel)
            .with_animation(
                "install-scrim",
                Animation::new(Duration::from_millis(220)),
                |scrim, delta| scrim.bg(rgba((SCRIM as f32 * delta) as u32)),
            )
    }
}

impl BrowserWindow {
    /// Opens the prompt while the store page in front waits on the user, and
    /// closes it once that page no longer does.
    pub(in crate::browser) fn sync_install_prompt(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let wanted = self.active.and_then(|tab| {
            let (id, told) = self.store_pages.pages.get(&tab)?;
            let waiting = told.is_some_and(|(state, ..)| state == ButtonState::Confirm);
            waiting.then(|| (tab, id.clone()))
        });
        let open = self
            .store_pages
            .prompt
            .as_ref()
            .map(|open| (open.tab, open.id.clone()));
        if wanted == open {
            return;
        }
        self.close_install_prompt(cx);
        if let Some((tab, id)) = wanted {
            // Not while this window is being drawn.
            cx.defer_in(window, move |this, window, cx| {
                this.open_install_prompt(tab, id, window, cx)
            });
        }
    }

    fn open_install_prompt(
        &mut self,
        tab: u64,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.store_pages.prompt.is_some() || self.active != Some(tab) {
            return;
        }
        let Some(hub) = self.space_hub(cx) else {
            return;
        };
        let is_it = |item: &&extensions::Staged| extensions::folder_key(&item.target) == id;
        let Some(Offer::Ready { items, .. }) = &hub.read(cx).offer else {
            return;
        };
        let Some(info) = items.iter().find(is_it).map(|item| item.info.clone()) else {
            return;
        };
        let glow = self.space_of(tab).theme.glow();
        let opened = Self::open_prompt_window(
            Asked {
                name: info.name.into(),
                version: info.version.into(),
                description: info.description.into(),
                icon: info.icon,
                abilities: info.abilities,
                glow,
                theme: self.space().theme.clone(),
            },
            true,
            window,
            cx,
        );
        let handle = match opened {
            Ok(handle) => handle,
            Err(error) => {
                log::error!("could not open the install prompt: {error}");
                return;
            }
        };
        let Ok(entity) = handle.entity(cx) else {
            return;
        };
        let answered = cx.subscribe_in(&entity, window, move |this, _, answer, window, cx| {
            let deactivated = matches!(answer, Answer::Cancel { deactivated: true });
            if let Some(hub) = this.space_hub(cx) {
                hub.update(cx, |hub, cx| match answer {
                    Answer::Add => hub.accept_offer(cx),
                    Answer::Cancel { .. } => hub.dismiss_offer(cx),
                });
            }
            // The button hears of it before the prompt could be wanted again.
            this.sync_store_buttons(cx);
            this.close_install_prompt(cx);
            if !deactivated {
                window.activate_window();
                this.focus_page(window, cx);
            }
        });
        self.store_pages.prompt = Some(OpenPrompt {
            tab,
            id,
            window: handle,
            _answered: answered,
        });
    }

    /// Lays the prompt's window over `window`. Without the keyboard it is
    /// only to be looked at: it neither takes the focus nor minds losing it.
    fn open_prompt_window(
        asked: Asked,
        takes_keyboard: bool,
        window: &mut Window,
        cx: &mut App,
    ) -> gpui::Result<gpui::WindowHandle<InstallPrompt>> {
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(window.bounds())),
            titlebar: None,
            focus: takes_keyboard,
            show: true,
            kind: WindowKind::PopUp,
            is_movable: false,
            is_resizable: false,
            is_minimizable: false,
            display_id: window.display(cx).map(|display| display.id()),
            window_background: WindowBackgroundAppearance::Transparent,
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            cx.new(|cx| {
                let mut prompt = InstallPrompt {
                    name: asked.name,
                    icon: asked.icon,
                    version: asked.version,
                    description: asked.description,
                    abilities: asked.abilities,
                    glow: asked.glow,
                    theme: asked.theme,
                    focus: cx.focus_handle(),
                    done: false,
                    shown: Instant::now(),
                    _activation: None,
                };
                if takes_keyboard {
                    prompt.attach(window, cx);
                }
                prompt
            })
        })
    }

    /// Dev tool: ORBIT_DEV_INSTALL_PROMPT=1 shows the prompt for a made-up
    /// extension that asks for a lot, to look at. Its answer goes nowhere.
    pub(in crate::browser) fn dev_install_prompt(&mut self, window: &mut Window, cx: &mut App) {
        let asked = Asked {
            name: "Tab Tidy".into(),
            version: "2.4.1".into(),
            description: "Groups, sorts and puts away the tabs you are not using, so the ones \
                you are stay easy to find."
                .into(),
            icon: None,
            abilities: vec![
                "read and change everything on every site",
                "see your open tabs",
                "read your history",
                "manage your downloads",
            ],
            glow: self.space().theme.glow(),
            theme: self.space().theme.clone(),
        };
        if let Err(error) = Self::open_prompt_window(asked, false, window, cx) {
            log::error!("could not open the install prompt: {error}");
        }
    }

    fn close_install_prompt(&mut self, cx: &mut App) {
        if let Some(open) = self.store_pages.prompt.take() {
            // Not while this window may be being drawn.
            let window = open.window;
            cx.defer(move |cx| close_overlay(window.into(), cx));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_yes_counts_only_once_the_prompt_has_been_up_a_moment() {
        let shown = Instant::now();
        assert!(!takes_yes(shown, shown));
        assert!(!takes_yes(shown, shown + Duration::from_millis(400)));
        assert!(takes_yes(shown, shown + Duration::from_millis(500)));
    }
}
