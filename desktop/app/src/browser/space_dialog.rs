//! The dialog a space is made in and changed in: its name, its icon, its
//! color, and whose sign-ins and extensions it has.
//!
//! A new space is not made until the dialog is answered. Before this, New
//! Space made a "Space 3" there and then and opened an editor in the sidebar:
//! a space to undo if it was not meant, and choices made in a corner. Editing
//! a space is the same dialog over the space itself: what is changed shows in
//! the window behind as it is changed, and closing the dialog, however that
//! is done, keeps it.
//!
//! It is a panel window laid over the browser window, like the install
//! prompt, because gpui cannot draw over a windowed page. The panel is a card
//! of the space it is about: it wears the color being chosen, and the grain
//! when the space has grain, so that turning it on shows there and then.

use std::{
    cell::Cell,
    ops::Range,
    rc::Rc,
    sync::OnceLock,
    time::{Duration, Instant},
};

use gpui::{
    div, linear_color_stop, linear_gradient, prelude::*, px, relative, rgb, rgba, Animation,
    AnimationExt, AnyElement, App, Bounds, BoxShadow, Context, ElementId, Entity, EventEmitter,
    FocusHandle, Focusable, FontWeight, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent,
    Pixels, SharedString, Subscription, Window, WindowBackgroundAppearance, WindowBounds,
    WindowHandle, WindowKind, WindowOptions,
};

use super::{
    close_overlay, custom_icon, ease_peek_in, is_symbol, save_space_icon, BrowserWindow, Space,
    CUSTOM_ICON, CUSTOM_ICON_IN_COLOR, FLOATING_SIDEBAR_RADIUS, PEEK_SLIDE_IN, SPACE_ICONS,
    SPACE_SYMBOLS,
};
use crate::{
    style::*,
    text_input::{self, TextInput},
};

const WIDTH: f32 = 380.;
/// Roughly how tall the panel is with everything out, which is how far its
/// backdrop's gradient runs; and as it opens, which is where it sits.
const HEIGHT: f32 = 620.;
const CLOSED_HEIGHT: f32 = 340.;
/// How dark the page goes behind the panel, out of 255.
const SCRIM: u32 = 0x29;
/// How long the panel takes to go once answered, and a color to give way
/// to the next one chosen.
const LEAVE: f32 = 0.16;
const BLEND: f32 = 0.24;
/// How long the dialog takes to turn to its other side, and how far a
/// side slides as it goes.
const TURN: f32 = 0.38;
const SLIDE: f32 = 56.;
/// How many frames a turn stands still for at its start, while the side
/// coming in is drawn for the first time.
const TURN_WARM_UP: u8 = 3;
/// How big an icon's tile is, the gap between two, and how many there are
/// to a row: the icons and the emoji both come out in whole rows of that.
/// How round the corners of the pad a color is mixed on are.
const PAD_RADIUS: f32 = 14.;
/// How far in from the pad's edge its dots stay.
const PAD_INSET: f32 = 12.;
/// How many emoji there are to a row of the list of them all, how tall a
/// row is, and the list.
const EMOJI_ACROSS: usize = 10;
const EMOJI_ROW: f32 = 34.;
const EMOJI_LIST: f32 = 306.;
const TILE: f32 = 30.;
const TILE_GAP: f32 = 3.;
const ICONS_ACROSS: u16 = 8;

/// Whose sign-ins and extensions a space has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Profile {
    /// The main ones.
    Main,
    /// Those of a profile there already is.
    Existing(String),
    /// Its own, new, named after it.
    New,
}

/// A space as the dialog has it.
#[derive(Clone, PartialEq)]
pub(super) struct Draft {
    pub(super) name: String,
    pub(super) icon: String,
    pub(super) theme: SpaceTheme,
    pub(super) profile: Profile,
}

/// What the dialog says.
pub(super) enum Answer {
    /// A space being edited is to look like this now. Not `settled` while a
    /// color is being dragged: nothing to save yet.
    Changed { draft: Draft, settled: bool },
    /// Make the space, or the edit is over: this is how it is.
    Done(Draft),
    /// A new space is not wanted. `deactivated`: because something else was
    /// clicked, which keeps the keyboard.
    Cancel { deactivated: bool },
    /// Delete the space being edited.
    Delete,
}

/// What the dialog is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    New,
    Edit {
        /// Not the last space there is.
        can_delete: bool,
    },
}

/// A profile to choose, and the spaces that have it now.
pub(super) struct Choice {
    profile: Profile,
    spaces: Vec<String>,
    /// Whether extensions reach it, where that has been looked into.
    extensions: Option<bool>,
}

impl Choice {
    fn label(&self) -> SharedString {
        match &self.profile {
            Profile::Main => "Main".into(),
            Profile::Existing(name) => name.clone().into(),
            Profile::New => "New".into(),
        }
    }

    /// What choosing it means, in a line.
    fn about(&self) -> String {
        let shared = self.shared();
        match super::profiles::note(self.extensions) {
            Some(note) => format!("{shared} {note}"),
            None => shared,
        }
    }

    fn shared(&self) -> String {
        match (&self.profile, self.spaces.as_slice()) {
            (Profile::New, _) => {
                "Its own sign-ins and extensions, apart from every other space.".into()
            }
            (Profile::Main, []) => "The main sign-ins and extensions.".into(),
            (_, []) => "The sign-ins and extensions of that profile.".into(),
            (_, spaces) => format!("Shares sign-ins and extensions with {}.", listed(spaces)),
        }
    }
}

/// Names as a phrase: "A", "A and B", "A, B and C".
fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// What can be out over the dialog, hung from the button that asked for it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Popover {
    Icons,
}

/// What the dialog's other side is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Back {
    /// A color is mixed on it.
    Colors,
    /// Every emoji there is, to look through and to search.
    Emoji,
}

/// An emoji, the group Unicode puts it in, and what it is called.
struct Emoji {
    group: &'static str,
    glyph: &'static str,
    name: &'static str,
}

/// Every emoji, in Unicode's order: its list of them, without the skin
/// tones, a line each of group, emoji and name.
fn all_emoji() -> &'static [Emoji] {
    static ALL: OnceLock<Vec<Emoji>> = OnceLock::new();
    ALL.get_or_init(|| {
        include_str!("../../assets/emoji.tsv")
            .lines()
            .filter_map(|line| {
                let mut parts = line.splitn(3, '\t');
                Some(Emoji {
                    group: parts.next()?,
                    glyph: parts.next()?,
                    name: parts.next()?,
                })
            })
            .collect()
    })
}

/// A row of the list of emoji: the name of a group, or some of them.
#[derive(Debug, PartialEq)]
enum EmojiRow {
    Heading(&'static str),
    Glyphs(Vec<&'static str>),
}

/// The emoji as rows of [`EMOJI_ACROSS`]. All of them, group by group
/// under its name; or, searched for, those whose name has every word of
/// the search in it, with no headings.
fn emoji_rows(search: &str) -> Vec<EmojiRow> {
    let search = search.to_lowercase();
    let words: Vec<&str> = search.split_whitespace().collect();
    let mut rows = Vec::new();
    let in_rows = |glyphs: &[&'static str], rows: &mut Vec<EmojiRow>| {
        for row in glyphs.chunks(EMOJI_ACROSS) {
            rows.push(EmojiRow::Glyphs(row.to_vec()));
        }
    };
    if !words.is_empty() {
        let found: Vec<&'static str> = all_emoji()
            .iter()
            .filter(|emoji| words.iter().all(|word| emoji.name.contains(word)))
            .map(|emoji| emoji.glyph)
            .collect();
        in_rows(&found, &mut rows);
        return rows;
    }
    let mut group = "";
    let mut glyphs = Vec::new();
    for emoji in all_emoji() {
        if emoji.group != group {
            in_rows(&glyphs, &mut rows);
            glyphs.clear();
            group = emoji.group;
            rows.push(EmojiRow::Heading(group));
        }
        glyphs.push(emoji.glyph);
    }
    in_rows(&glyphs, &mut rows);
    rows
}

/// A part of the color picker being dragged.
#[derive(Clone, Copy)]
enum ThemeDrag {
    /// One of the dots on the pad.
    Color(usize),
    Intensity,
}

/// What the dialog starts out with.
pub(super) struct Opening {
    mode: Mode,
    draft: Draft,
    /// What the space is called if no name is typed.
    unnamed: String,
    profiles: Vec<Choice>,
}

pub(super) struct SpaceDialog {
    mode: Mode,
    name: Entity<TextInput>,
    /// What the emoji are searched with, on their side of the dialog, and
    /// the rows that come of it.
    emoji: Entity<TextInput>,
    emoji_rows: Rc<Vec<EmojiRow>>,
    unnamed: String,
    icon: String,
    /// Emoji are offered, not the icons.
    picking_emoji: bool,
    theme: SpaceTheme,
    /// The color before the one chosen, and when it was left: the card
    /// blends from it.
    theme_before: Option<(SpaceTheme, Instant)>,
    drag: Option<ThemeDrag>,
    pad_bounds: Rc<Cell<Bounds<Pixels>>>,
    slider_bounds: Rc<Cell<Bounds<Pixels>>>,
    profiles: Vec<Choice>,
    profile: usize,
    /// Something to say under the icons: an upload that did not work.
    note: Option<SharedString>,
    /// A file is being picked: the window is not the active one for that
    /// long, and that is no answer.
    picking_file: bool,
    /// What is out over the dialog: the icons to choose from, or the pad
    /// to mix a color on. Neither to begin with.
    popover: Option<Popover>,
    /// The dialog is turned to its other side: the one a color is mixed on,
    /// which wants more room than a popover has.
    mixing: bool,
    /// How many frames of the turn have been drawn. The first ones make
    /// the side coming in, which takes a while for a side full of emoji:
    /// the turn is timed from after them, or it would start with a jump.
    turn_frames: u8,
    /// What that other side is for, now or when it last showed.
    back: Back,
    /// The keyboard is to go to the field of the side just turned to.
    refocus: bool,
    /// When it was last turned: one side slides out and the other in, and
    /// the dialog goes from the height of the one to that of the other.
    turned: Option<Instant>,
    /// How tall each side was when last drawn, the front and the mixing.
    heights: Rc<Cell<(f32, f32)>>,
    focus: FocusHandle,
    done: bool,
    /// When it was answered: it fades from then, and its window goes with
    /// it.
    leaving: Option<Instant>,
    gone: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Answer> for SpaceDialog {}

/// A space that is only its icon and color, to draw the icon with.
fn icon_only(icon: &str, theme: &SpaceTheme) -> Space {
    Space {
        id: 0,
        name: String::new(),
        icon: icon.to_string(),
        theme: theme.clone(),
        tabs: Vec::new(),
        favorites: Vec::new(),
        last_active: None,
        pins_collapsed: false,
        folders: Vec::new(),
        profile: None,
    }
}

impl SpaceDialog {
    fn new(opening: Opening, cx: &mut Context<Self>) -> Self {
        let Opening {
            mode,
            draft,
            unnamed,
            profiles,
        } = opening;
        let glow = draft.theme.glow();
        let name = cx.new(|cx| {
            let mut input = TextInput::new(unnamed.clone(), cx);
            input.set_tint(glow);
            input.set_accessible_label("Space name");
            // A space's own name is there, as it is: not selected, which
            // in a field nobody is typing in would only look lit.
            if mode != Mode::New {
                input.set_text(draft.name.clone(), false, cx);
            }
            input
        });
        let renamed = cx.subscribe(&name, |this, _, _: &text_input::Changed, cx| {
            this.changed(true, cx)
        });
        let emoji = cx.new(|cx| TextInput::new("Search emoji", cx));
        let typed_emoji = cx.subscribe(&emoji, |this, field, _: &text_input::Changed, cx| {
            this.emoji_rows = Rc::new(emoji_rows(field.read(cx).text()));
            cx.notify();
        });
        let profile = profiles
            .iter()
            .position(|choice| choice.profile == draft.profile)
            .unwrap_or(0);
        Self {
            mode,
            name,
            emoji,
            emoji_rows: Rc::new(emoji_rows("")),
            unnamed,
            picking_emoji: !draft.icon.is_empty()
                && !is_symbol(&draft.icon)
                && custom_icon(&draft.icon).is_none(),
            icon: draft.icon,
            theme: draft.theme,
            theme_before: None,
            drag: None,
            pad_bounds: Rc::default(),
            slider_bounds: Rc::default(),
            profiles,
            profile,
            note: None,
            picking_file: false,
            popover: None,
            mixing: false,
            back: Back::Colors,
            turn_frames: 0,
            refocus: false,
            turned: None,
            heights: Rc::new(Cell::new((CLOSED_HEIGHT, 452.))),
            focus: cx.focus_handle(),
            done: false,
            leaving: None,
            gone: false,
            _subscriptions: vec![renamed, typed_emoji],
        }
    }

    /// Takes the keyboard, into the name, in the window it shows in, and is
    /// answered once that stops being the active one: a new space is not
    /// wanted then, and an edit is over.
    fn attach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The dialog has the keyboard, for Enter and Escape, and not the
        // name: that is for whoever presses it, to type in.
        window.focus(&self.focus, cx);
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() && !this.picking_file {
                this.close(true, cx);
            }
        });
        self._subscriptions.push(activation);
    }

    /// The space as it stands in the dialog.
    fn draft(&self, cx: &App) -> Draft {
        let typed = self.name.read(cx).text().trim().to_string();
        Draft {
            name: if typed.is_empty() {
                self.unnamed.clone()
            } else {
                typed
            },
            icon: self.icon.clone(),
            theme: self.theme.clone(),
            profile: self
                .profiles
                .get(self.profile)
                .map_or(Profile::Main, |choice| choice.profile.clone()),
        }
    }

    /// Starts to go at once, and says what was chosen when it has gone.
    /// What the browser does with the answer, making a space and its
    /// first page, holds everything up for a moment: done first, it left
    /// the dialog standing there as if the press had not taken, and then
    /// gone with no fade at all.
    fn answer(&mut self, answer: Answer, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.done, true) {
            return;
        }
        self.leaving = Some(Instant::now());
        cx.notify();
        // Held on to, since its window closes at about the same time and
        // would take it along before it had spoken.
        let this = cx.entity();
        cx.spawn(async move |_, cx| {
            cx.background_executor()
                .timer(Duration::from_secs_f32(LEAVE))
                .await;
            this.update(cx, |_, cx| cx.emit(answer));
        })
        .detach();
    }

    /// The button that says yes: Create Space, or Done.
    fn confirm(&mut self, cx: &mut Context<Self>) {
        let draft = self.draft(cx);
        self.answer(Answer::Done(draft), cx);
    }

    /// Escape, a click outside, or another window coming forward. An edit
    /// is kept, since it already shows; a new space is not made.
    fn close(&mut self, deactivated: bool, cx: &mut Context<Self>) {
        match self.mode {
            Mode::New => self.answer(Answer::Cancel { deactivated }, cx),
            Mode::Edit { .. } => self.confirm(cx),
        }
    }

    /// Something was changed: a space being edited follows.
    fn changed(&mut self, settled: bool, cx: &mut Context<Self>) {
        if self.mode != Mode::New && !self.done {
            let draft = self.draft(cx);
            cx.emit(Answer::Changed { draft, settled });
        }
        cx.notify();
    }

    /// Brings a popover out, or puts it away if it is the one out.
    fn toggle_popover(&mut self, popover: Popover, cx: &mut Context<Self>) {
        self.popover = (self.popover != Some(popover)).then_some(popover);
        cx.notify();
    }

    /// Puts away whatever popover is out. Whether one was.
    fn close_popover(&mut self, cx: &mut Context<Self>) -> bool {
        cx.notify();
        self.popover.take().is_some()
    }

    /// A popover: a small card of the space's color, hung under the button
    /// that brings it out, over the dialog and past its edge if need be.
    /// `from_right` hangs it by its right corner.
    fn popover_card(
        &self,
        name: &'static str,
        heading: &'static str,
        from_right: bool,
        content: AnyElement,
    ) -> AnyElement {
        let card = div()
            .id(name)
            .occlude()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(12.))
            .rounded(px(14.))
            // Lighter than the dialog under it, with a deeper shadow: it is
            // a thing lying on the dialog, not a part of it.
            .bg(rgb(self.theme.shade(0, -0.6)))
            .border_1()
            .border_color(rgba(colors().stroke))
            .shadow(vec![
                edge_highlight(),
                BoxShadow::new(px(0.), px(18.), rgba(0x00000066).into()).blur_radius(px(44.)),
                BoxShadow::new(px(0.), px(2.), rgba(0x00000040).into()).blur_radius(px(6.)),
            ])
            .text_color(rgba(colors().text))
            // A click on it is not one outside it.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgba(colors().text_faint))
                    .child(heading),
            )
            .child(content)
            .with_animation(
                name,
                Animation::new(Duration::from_millis(180)).with_easing(ease_peek_in),
                |card, delta| {
                    card.opacity((delta * 2.).min(1.))
                        .mt(px(-8. * (1. - delta)))
                },
            );
        // Nothing of its own size where it hangs: the card is drawn after
        // everything else, from that spot, kept inside the window.
        div()
            .absolute()
            .top_full()
            .mt(px(8.))
            .when(from_right, |spot| spot.right_0())
            .when(!from_right, |spot| spot.left_0())
            .child(gpui::deferred(
                gpui::anchored()
                    .anchor(if from_right {
                        gpui::Anchor::TopRight
                    } else {
                        gpui::Anchor::TopLeft
                    })
                    .snap_to_window_with_margin(px(8.))
                    .child(card),
            ))
            .into_any_element()
    }

    /// Turns the dialog to its other side, or back to the front.
    pub(super) fn turn(&mut self, mixing: bool, cx: &mut Context<Self>) {
        if self.mixing != mixing {
            self.mixing = mixing;
            self.turned = Some(Instant::now());
            self.turn_frames = 0;
            // Back from the emoji is back to where they were asked for:
            // the icons, out over the front.
            self.popover = (!mixing && self.back == Back::Emoji).then_some(Popover::Icons);
            self.refocus = true;
        }
        cx.notify();
    }

    /// Turns the dialog to its other side, for this.
    pub(super) fn turn_to(&mut self, back: Back, cx: &mut Context<Self>) {
        if self.back != back {
            self.back = back;
            // How tall that comes out, until it has been drawn.
            let (front, _) = self.heights.get();
            self.heights.set((
                front,
                match back {
                    Back::Colors => 452.,
                    Back::Emoji => 436.,
                },
            ));
        }
        if back == Back::Emoji {
            self.emoji
                .update(cx, |field, cx| field.set_text("", false, cx));
        }
        self.turn(true, cx);
    }

    /// Makes an emoji the icon, and turns back to the front.
    fn pick_emoji(&mut self, glyph: &'static str, cx: &mut Context<Self>) {
        self.picking_emoji = true;
        self.set_icon(glyph.to_string(), cx);
        self.turn(false, cx);
        // One was chosen: the icons need not come out again.
        self.popover = None;
    }

    /// Every emoji there is, a row of the list at a time: only the rows
    /// showing are made.
    fn render_emoji_rows(
        &mut self,
        range: Range<usize>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let rows = self.emoji_rows.clone();
        range
            .filter_map(|index| {
                Some(match rows.get(index)? {
                    EmojiRow::Heading(group) => div()
                        .h(px(EMOJI_ROW))
                        .flex()
                        .items_end()
                        .pb(px(6.))
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgba(colors().text_faint))
                        .child(*group)
                        .into_any_element(),
                    EmojiRow::Glyphs(glyphs) => div()
                        .h(px(EMOJI_ROW))
                        .w_full()
                        .flex()
                        .children(glyphs.iter().enumerate().map(|(place, glyph)| {
                            let glyph = *glyph;
                            let selected = self.icon == glyph;
                            div()
                                .id(ElementId::NamedInteger(
                                    "space-emoji".into(),
                                    (index * EMOJI_ACROSS + place) as u64,
                                ))
                                .w(relative(1. / EMOJI_ACROSS as f32))
                                .h_full()
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(px(8.))
                                .cursor_pointer()
                                .text_size(px(19.))
                                .when(selected, |tile| tile.bg(rgba(colors().glass_active)))
                                .hover(|style| style.bg(rgba(colors().glass_hover)))
                                .on_click(
                                    cx.listener(move |this, _, _, cx| this.pick_emoji(glyph, cx)),
                                )
                                .child(glyph)
                        }))
                        .into_any_element(),
                })
            })
            .collect()
    }

    /// Escape, or a click outside: a popover goes first, then the mixing
    /// side back to the front, and only then the dialog.
    fn step_back(&mut self, cx: &mut Context<Self>) {
        if self.close_popover(cx) {
        } else if self.mixing {
            self.turn(false, cx);
        } else {
            self.close(false, cx);
        }
    }

    fn set_icon(&mut self, icon: String, cx: &mut Context<Self>) {
        self.icon = icon;
        self.note = None;
        self.changed(true, cx);
    }

    /// Picks a whole new color, blending into it.
    fn set_theme(&mut self, theme: SpaceTheme, cx: &mut Context<Self>) {
        if theme == self.theme {
            return;
        }
        let before = std::mem::replace(&mut self.theme, theme);
        self.theme_before = Some((before, Instant::now()));
        let glow = self.theme.glow();
        self.name.update(cx, |name, _| name.set_tint(glow));
        self.changed(true, cx);
    }

    /// Moves a dot on the pad, or the intensity slider, to where the pointer
    /// is. The color changes live, and is settled when let go.
    fn drag_theme(
        &mut self,
        drag: ThemeDrag,
        position: gpui::Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        let fraction = |bounds: Bounds<Pixels>| {
            let x = (position.x - bounds.origin.x) / bounds.size.width;
            let y = (position.y - bounds.origin.y) / bounds.size.height;
            (x.clamp(0., 1.), y.clamp(0., 1.))
        };
        match drag {
            ThemeDrag::Color(index) => {
                let (x, y) = fraction(self.pad_bounds.get());
                if let Some(color) = self.theme.colors.get_mut(index) {
                    color.hue = x * 360.;
                    color.saturation = 1. - y;
                }
            }
            ThemeDrag::Intensity => {
                self.theme.intensity = fraction(self.slider_bounds.get()).0;
            }
        }
        // A drag is not a choice of another color: nothing to blend from.
        self.theme_before = None;
        let glow = self.theme.glow();
        self.name.update(cx, |name, _| name.set_tint(glow));
        self.changed(false, cx);
    }

    /// A press on the pad picks up the nearest dot and moves it there.
    fn start_theme_drag(&mut self, position: gpui::Point<Pixels>, cx: &mut Context<Self>) {
        let bounds = self.pad_bounds.get();
        let away = |color: &ThemeColor| {
            let x = bounds.origin.x + bounds.size.width * (color.hue / 360.);
            let y = bounds.origin.y + bounds.size.height * (1. - color.saturation);
            f32::from(x - position.x).powi(2) + f32::from(y - position.y).powi(2)
        };
        let nearest = (0..self.theme.colors.len())
            .min_by(|a, b| away(&self.theme.colors[*a]).total_cmp(&away(&self.theme.colors[*b])))
            .unwrap_or(0);
        self.drag = Some(ThemeDrag::Color(nearest));
        self.drag_theme(ThemeDrag::Color(nearest), position, cx);
    }

    /// Adds a color to the run, a little round the hue circle from the
    /// last one, where its dot is easy to see and to take hold of.
    fn add_color(&mut self, cx: &mut Context<Self>) {
        let colors = &mut self.theme.colors;
        if colors.len() >= MAX_THEME_COLORS {
            return;
        }
        let last = colors.last().copied().unwrap_or(ThemeColor {
            hue: 0.,
            saturation: 0.,
        });
        colors.push(ThemeColor {
            hue: (last.hue + 48.) % 360.,
            saturation: last.saturation.max(0.4),
        });
        self.changed(true, cx);
    }

    /// Takes one color out of the run, never the last there is.
    fn remove_color(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.theme.colors.len() > 1 && index < self.theme.colors.len() {
            self.theme.colors.remove(index);
            self.changed(true, cx);
        }
    }

    /// Follows a drag wherever the pointer goes in the window. Registered
    /// each frame the pad is drawn.
    fn track_theme_drag(this: gpui::WeakEntity<Self>, window: &mut Window) {
        let moved = this.clone();
        window.on_mouse_event(move |event: &MouseMoveEvent, phase, _, cx| {
            if phase == gpui::DispatchPhase::Bubble {
                moved
                    .update(cx, |this, cx| {
                        if let Some(drag) = this.drag {
                            this.drag_theme(drag, event.position, cx);
                        }
                    })
                    .ok();
            }
        });
        window.on_mouse_event(move |_: &gpui::MouseUpEvent, phase, _, cx| {
            if phase == gpui::DispatchPhase::Bubble {
                this.update(cx, |this, cx| {
                    if this.drag.take().is_some() {
                        this.changed(true, cx);
                    }
                })
                .ok();
            }
        });
    }

    /// Lets an SVG be picked for the icon. It is copied into the profile,
    /// named by its content. A new one keeps the choice of colors the old
    /// one had.
    fn upload_icon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.picking_file = true;
        // The picker opens among ordinary windows, and this one is above
        // them all: it comes down for as long as the picker is up.
        crate::window_chrome::float_over_everything(window, false);
        let picked = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Use as Icon".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let path = match picked.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let saved = match path {
                Some(path) => Some(
                    cx.background_executor()
                        .spawn(async move { save_space_icon(&path) })
                        .await,
                ),
                None => None,
            };
            this.update_in(cx, |this, window, cx| {
                this.picking_file = false;
                crate::window_chrome::float_over_everything(window, true);
                window.focus(&this.focus, cx);
                match saved {
                    Some(Ok(name)) => {
                        let in_color = custom_icon(&this.icon).is_some_and(|(_, color)| color);
                        let prefix = if in_color {
                            CUSTOM_ICON_IN_COLOR
                        } else {
                            CUSTOM_ICON
                        };
                        this.set_icon(format!("{prefix}{name}"), cx);
                    }
                    Some(Err(error)) => {
                        this.note = Some(format!("Couldn't use that icon: {error}").into());
                        cx.notify();
                    }
                    None => cx.notify(),
                }
            })
            .ok();
        })
        .detach();
    }

    /// A small square button with an icon on it.
    fn tool(
        id: &'static str,
        icon_name: &'static str,
        enabled: bool,
        cx: &mut Context<Self>,
        on_click: impl Fn(&mut Self, &mut Context<Self>) + 'static,
    ) -> AnyElement {
        let tile = div()
            .id(id)
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .size(px(26.))
            .rounded(px(7.))
            .child(icon(
                icon_name,
                rgba(if enabled {
                    colors().text_dim
                } else {
                    colors().text_faint
                }),
            ));
        if !enabled {
            return tile.into_any_element();
        }
        tile.cursor_pointer()
            .hover(|style| style.bg(rgba(colors().glass_hover)))
            .active(|style| style.bg(rgba(colors().glass_active)))
            .on_click(cx.listener(move |this, _, _, cx| on_click(this, cx)))
            .into_any_element()
    }

    /// Icons or emoji, as a small segmented control.
    fn render_icon_kinds(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let picking_emoji = self.picking_emoji;
        let segment =
            |id: &'static str, label: &'static str, emoji: bool, cx: &mut Context<Self>| {
                let selected = picking_emoji == emoji;
                div()
                    .id(id)
                    .px_2()
                    .h(px(20.))
                    .flex()
                    .items_center()
                    .rounded(px(5.))
                    .text_xs()
                    .cursor_pointer()
                    .text_color(rgba(if selected {
                        colors().text
                    } else {
                        colors().text_faint
                    }))
                    .when(selected, |this| this.bg(rgba(colors().glass_active)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.picking_emoji = emoji;
                        cx.notify();
                    }))
                    .child(label)
            };
        div()
            .flex()
            .p(px(2.))
            .gap(px(2.))
            .rounded(px(7.))
            .bg(rgba(colors().glass))
            .child(segment("space-pick-icons", "Icons", false, cx))
            .child(segment("space-pick-emoji", "Emoji", true, cx))
    }

    /// No icon (a dot), the icons or the emoji, the SVG it has if one was
    /// uploaded, and a button to upload one.
    fn render_icons(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let kinds = self.render_icon_kinds(cx);
        let tile = |id: ElementId, selected: bool| {
            div()
                .id(id)
                .flex()
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .size(px(TILE))
                .rounded(px(8.))
                .cursor_pointer()
                .border_1()
                .border_color(if selected {
                    rgba(colors().stroke)
                } else {
                    rgba(0x00000000)
                })
                .when(selected, |tile| tile.bg(rgba(colors().glass_active)))
                .hover(|style| style.bg(rgba(colors().glass_hover)))
        };
        let choices = if self.picking_emoji {
            SPACE_ICONS
        } else {
            SPACE_SYMBOLS
        };
        let built_in = choices.iter().copied().enumerate().map(|(index, choice)| {
            let selected = self.icon == choice;
            // A cell of the grid each, as wide as the grid makes it, with
            // the tile in its middle: so the rows end where they begin.
            div().flex().justify_center().child(
                tile(
                    ElementId::NamedInteger("space-icon".into(), index as u64),
                    selected,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_icon(choice.to_string(), cx);
                    this.close_popover(cx);
                }))
                .child(BrowserWindow::render_space_icon(
                    &icon_only(choice, &self.theme),
                    selected,
                )),
            )
        });
        // Beside the choice of icons or emoji, what is neither: none at
        // all, which is a dot; an SVG of one's own, with the palette that
        // says whether it keeps its colors; and the way to pick one.
        let none = tile("space-icon-none".into(), self.icon.is_empty())
            .on_click(cx.listener(|this, _, _, cx| {
                this.set_icon(String::new(), cx);
                this.close_popover(cx);
            }))
            .child(BrowserWindow::render_space_icon(
                &icon_only("", &self.theme),
                self.icon.is_empty(),
            ));
        let custom = custom_icon(&self.icon).map(|(name, in_color)| {
            let name = name.to_string();
            let shown = tile("space-icon-custom".into(), true).child(
                BrowserWindow::render_space_icon(&icon_only(&self.icon, &self.theme), true),
            );
            let toggle = tile("space-icon-color".into(), in_color)
                .on_click(cx.listener(move |this, _, _, cx| {
                    let prefix = if in_color {
                        CUSTOM_ICON
                    } else {
                        CUSTOM_ICON_IN_COLOR
                    };
                    this.set_icon(format!("{prefix}{name}"), cx);
                }))
                .child(icon(
                    "palette",
                    rgba(if in_color {
                        colors().text
                    } else {
                        colors().text_faint
                    }),
                ));
            [shown.into_any_element(), toggle.into_any_element()]
        });
        let upload = tile("space-icon-upload".into(), false)
            .on_click(cx.listener(|this, _, window, cx| this.upload_icon(window, cx)))
            .child(icon("plus", rgba(colors().text_dim)));
        // An emoji that is none of the ready-made ones shows here too.
        let own_emoji = (!self.icon.is_empty()
            && !is_symbol(&self.icon)
            && custom_icon(&self.icon).is_none()
            && !SPACE_ICONS.contains(&self.icon.as_str()))
        .then(|| {
            tile("space-icon-own-emoji".into(), true).child(BrowserWindow::render_space_icon(
                &icon_only(&self.icon, &self.theme),
                true,
            ))
        });
        // After the emoji, the way to all the others: the side of the
        // dialog they are looked through and searched on.
        let more = self.picking_emoji.then(|| {
            div().flex().justify_center().child(
                tile("space-emoji-more".into(), false)
                    .on_click(cx.listener(|this, _, _, cx| this.turn_to(Back::Emoji, cx)))
                    .child(icon("dots", rgba(colors().text_dim))),
            )
        });
        let others = div()
            .flex()
            .items_center()
            .gap(px(TILE_GAP))
            .children(own_emoji)
            .children(custom.into_iter().flatten())
            .child(none)
            .child(upload);
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(kinds)
                    .child(others),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(ICONS_ACROSS)
                    .gap_y(px(TILE_GAP))
                    .children(built_in)
                    .children(more),
            )
    }

    /// Arc's color picker: ready-made colors, then a pad of hues (left to
    /// right) and saturation (top to bottom) with a dot per color to drag,
    /// and under it how many colors there are, how strong they are, and the
    /// grain.
    fn render_colors(&self, cx: &mut Context<Self>) -> (AnyElement, AnyElement) {
        let on_mixing_side = self.mixing;
        let theme = &self.theme;
        // A color of its own, mixed on the pad: none of the ready-made ones.
        let ready_made = theme_presets().into_iter().any(|preset| {
            SpaceTheme {
                grain: theme.grain,
                ..preset
            } == *theme
        });
        let mix = div()
            .id("space-color-mix")
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .size(px(24.))
            .rounded_full()
            .cursor_pointer()
            .border_2()
            .border_color(if !ready_made {
                rgba(colors().text)
            } else {
                rgba(colors().stroke)
            })
            .hover(|style| style.bg(rgba(colors().glass_hover)))
            // Its press is its own: not a click outside the popover, which
            // would put that away before this brings it out again.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(|this, _, _, cx| this.turn_to(Back::Colors, cx)))
            .child(
                gpui::svg()
                    .path("icons/adjustments-horizontal.svg")
                    .size(px(13.))
                    .text_color(rgba(colors().text_dim)),
            );
        let presets = theme_presets()
            .into_iter()
            .enumerate()
            .map(|(index, preset)| {
                // The grain is the space's own, whatever the color.
                let preset = SpaceTheme {
                    grain: theme.grain,
                    ..preset
                };
                let selected = preset == *theme;
                let first = SpaceTheme::display(preset.colors[0]);
                let last = SpaceTheme::display(*preset.colors.last().unwrap_or(&preset.colors[0]));
                div()
                    .id(ElementId::NamedInteger("space-preset".into(), index as u64))
                    .size(px(24.))
                    .flex_shrink_0()
                    .rounded_full()
                    .cursor_pointer()
                    .border_2()
                    .border_color(if selected {
                        rgba(colors().text)
                    } else {
                        rgba(0x00000000)
                    })
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(first), 0.),
                        linear_color_stop(rgb(last), 1.),
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| this.set_theme(preset.clone(), cx)))
            });

        // The pad: six hue bands side by side, fading to grey at the bottom.
        let bands = (0..6).map(|band| {
            let hue = band as f32 * 60.;
            div()
                .flex_1()
                .h_full()
                // Nothing here clips to round corners, so the pad's are
                // the outer corners of its first band and its last.
                .when(band == 0, |band| band.rounded_l(px(PAD_RADIUS)))
                .when(band == 5, |band| band.rounded_r(px(PAD_RADIUS)))
                .bg(linear_gradient(
                    90.,
                    linear_color_stop(rgb(hsl(hue, 0.9, 0.62)), 0.),
                    linear_color_stop(rgb(hsl(hue + 60., 0.9, 0.62)), 1.),
                ))
        });
        let knob_shadow =
            || vec![BoxShadow::new(px(0.), px(1.), rgba(0x00000066).into()).blur_radius(px(4.))];
        let dots = theme.colors.iter().enumerate().map(|(index, color)| {
            div()
                .absolute()
                .left(relative(color.hue / 360.))
                .top(relative(1. - color.saturation))
                .ml(px(-8.))
                .mt(px(-8.))
                .size(px(16.))
                .rounded_full()
                .border_2()
                .border_color(rgba(0xffffffff))
                .bg(rgb(SpaceTheme::display(*color)))
                .shadow(knob_shadow())
                // The leading color's dot is a little larger.
                .when(index == 0, |dot| dot.size(px(18.)).ml(px(-9.)).mt(px(-9.)))
        });
        let pad_bounds = self.pad_bounds.clone();
        let this = cx.entity().downgrade();
        let pad = div()
            .id("space-color-pad")
            .relative()
            .h(px(176.))
            .rounded(px(PAD_RADIUS))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.start_theme_drag(event.position, cx);
                }),
            )
            .child(
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .size_full()
                    .rounded(px(PAD_RADIUS))
                    .overflow_hidden()
                    .flex()
                    .children(bands)
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .size_full()
                            .rounded(px(PAD_RADIUS))
                            .bg(linear_gradient(
                                180.,
                                linear_color_stop(rgba(0x9e9ea600), 0.),
                                linear_color_stop(rgba(0x9e9ea6ff), 1.),
                            )),
                    ),
            )
            // The dots keep a little in from the pad's edge, where they
            // would hang out over it and past its round corners: this is
            // the part of the pad they move in, and what a press is
            // measured against.
            .child(
                div()
                    .absolute()
                    .top(px(PAD_INSET))
                    .bottom(px(PAD_INSET))
                    .left(px(PAD_INSET))
                    .right(px(PAD_INSET))
                    .child(
                        gpui::canvas(
                            move |bounds, _, _| pad_bounds.set(bounds),
                            move |_, _, window, _| Self::track_theme_drag(this, window),
                        )
                        .absolute()
                        .size_full(),
                    )
                    .children(dots),
            );

        // Intensity: from nearly neutral to as vivid as the colors go.
        let slider_bounds = self.slider_bounds.clone();
        let neutral = SpaceTheme {
            intensity: 0.,
            ..theme.clone()
        };
        let vivid = SpaceTheme {
            intensity: 1.,
            ..theme.clone()
        };
        let slider = div()
            .id("space-color-intensity")
            .relative()
            .flex_1()
            .h(px(14.))
            .rounded_full()
            .border_1()
            .border_color(rgba(colors().stroke))
            .bg(linear_gradient(
                90.,
                linear_color_stop(rgb(neutral.shade(0, 0.)), 0.),
                linear_color_stop(rgb(vivid.shade(0, 0.)), 1.),
            ))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.drag = Some(ThemeDrag::Intensity);
                    this.drag_theme(ThemeDrag::Intensity, event.position, cx);
                }),
            )
            .child(
                gpui::canvas(
                    move |bounds, _, _| slider_bounds.set(bounds),
                    |_, _, _, _| {},
                )
                .absolute()
                .size_full(),
            )
            .child(
                div()
                    .absolute()
                    .top(px(-2.))
                    .left(relative(theme.intensity))
                    .ml(px(-8.))
                    .size(px(16.))
                    .rounded_full()
                    .bg(rgba(0xffffffff))
                    .shadow(knob_shadow()),
            );

        let grain = theme.grain;
        let row = div()
            .flex()
            .justify_between()
            .children(presets)
            // The way to the mixing side, which has no use for it.
            .children((!on_mixing_side).then_some(mix))
            .into_any_element();
        // Under the pad, a row each for what else there is to a color,
        // named, with its control at the far end.
        let row_of = |name: &'static str, control: AnyElement| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .h(px(26.))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba(colors().text_dim))
                        .child(name),
                )
                .child(control)
        };
        // The colors the space runs through, each as what it is: a round
        // swatch of it, which shows a cross under the pointer and goes when
        // pressed, while there is more than one. After them, while there is
        // room for another, an empty one with a plus that adds it.
        let several = theme.colors.len() > 1;
        let swatches = theme.colors.iter().enumerate().map(|(index, color)| {
            let group = SharedString::from(format!("space-swatch-{index}"));
            div()
                .id(ElementId::NamedInteger("space-swatch".into(), index as u64))
                .group(group.clone())
                .flex()
                .items_center()
                .justify_center()
                .size(px(22.))
                .rounded_full()
                .border_1()
                .border_color(rgba(0xffffff59))
                .bg(rgb(SpaceTheme::display(*color)))
                .when(several, |swatch| {
                    swatch
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| this.remove_color(index, cx)))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .size_full()
                                .rounded_full()
                                .bg(rgba(0x00000073))
                                .opacity(0.)
                                .group_hover(group, |style| style.opacity(1.))
                                .child(
                                    gpui::svg()
                                        .path("icons/x.svg")
                                        .size(px(11.))
                                        .text_color(rgba(0xffffffff)),
                                ),
                        )
                })
        });
        let add = (theme.colors.len() < MAX_THEME_COLORS).then(|| {
            div()
                .id("space-swatch-add")
                .flex()
                .items_center()
                .justify_center()
                .size(px(22.))
                .rounded_full()
                .cursor_pointer()
                .border_1()
                .border_color(rgba(colors().stroke))
                .hover(|style| style.bg(rgba(colors().glass_hover)))
                .on_click(cx.listener(|this, _, _, cx| this.add_color(cx)))
                .child(
                    gpui::svg()
                        .path("icons/plus.svg")
                        .size(px(11.))
                        .text_color(rgba(colors().text_dim)),
                )
        });
        let run = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .children(swatches)
            .children(add);
        // A switch: a track with a knob at the end that says on.
        let switch = div()
            .id("space-color-grain")
            .flex()
            .items_center()
            .w(px(34.))
            .h(px(20.))
            .p(px(2.))
            .rounded_full()
            .cursor_pointer()
            .bg(if grain {
                rgb(theme.accent())
            } else {
                rgba(colors().glass_active)
            })
            .when(grain, |track| track.justify_end())
            .on_click(cx.listener(|this, _, _, cx| {
                this.theme.grain = !this.theme.grain;
                this.changed(true, cx);
            }))
            .child(
                div()
                    .size(px(16.))
                    .rounded_full()
                    .bg(rgba(0xffffffff))
                    .shadow(knob_shadow()),
            );
        let mixer = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(pad)
            .child(div().h(px(2.)))
            .child(row_of("Gradient", run.into_any_element()))
            .child(row_of(
                "Intensity",
                div()
                    .w(px(190.))
                    .flex()
                    .items_center()
                    .child(slider)
                    .into_any_element(),
            ))
            .child(row_of("Grain", switch.into_any_element()))
            .into_any_element();
        (row, mixer)
    }

    /// The profiles there are, the main one first, and a new one last: a
    /// chip each, and under them what the one chosen means.
    fn render_profiles(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let accent = self.theme.accent();
        let chips = self.profiles.iter().enumerate().map(|(index, choice)| {
            let selected = index == self.profile;
            div()
                .id(ElementId::NamedInteger(
                    "space-profile".into(),
                    index as u64,
                ))
                .flex()
                .items_center()
                .gap(px(6.))
                .h(px(28.))
                .px(px(10.))
                .rounded(px(8.))
                .text_sm()
                .cursor_pointer()
                .border_1()
                .border_color(if selected {
                    rgb(accent)
                } else {
                    rgba(colors().stroke)
                })
                .when(selected, |chip| chip.bg(rgba(colors().glass_hover)))
                .text_color(rgba(if selected {
                    colors().text
                } else {
                    colors().text_dim
                }))
                .hover(|style| style.bg(rgba(colors().glass_hover)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.profile = index;
                    cx.notify();
                }))
                .when(choice.profile == Profile::New, |chip| {
                    chip.child(icon("plus", rgba(colors().text_dim)))
                })
                .child(choice.label())
        });
        let about = self
            .profiles
            .get(self.profile)
            .map(|choice| choice.about())
            .unwrap_or_default();
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(div().flex().flex_wrap().gap(px(6.)).children(chips))
            .child(
                div()
                    .text_xs()
                    // Room for two lines, which the longest of them takes:
                    // the dialog is as tall whichever is chosen.
                    .line_height(px(17.))
                    .min_h(px(34.))
                    .text_color(rgba(colors().text_dim))
                    .child(SharedString::from(about)),
            )
    }

    /// Cancel and Create Space, or Delete Space and Done.
    fn render_buttons(&self, cx: &mut Context<Self>) -> impl IntoElement {
        // Black on a light page, white on a dark one: the one thing to press.
        let (tone, on_tone) = if is_dark() {
            (rgb(0xffffff), rgb(0x111111))
        } else {
            (rgb(0x111111), rgb(0xffffff))
        };
        let button = |id: &'static str| {
            div()
                .id(id)
                .flex()
                .items_center()
                .gap(px(6.))
                .h(px(32.))
                .px_3()
                .rounded(px(9.))
                .text_sm()
                .cursor_pointer()
        };
        let (other, yes): (Option<AnyElement>, &'static str) = match self.mode {
            Mode::New => (
                Some(
                    button("space-cancel")
                        .text_color(rgba(colors().text_dim))
                        .hover(|style| style.bg(rgba(colors().glass_hover)))
                        .active(|style| style.bg(rgba(colors().glass_active)))
                        .on_click(cx.listener(|this, _, _, cx| this.close(false, cx)))
                        .child("Cancel")
                        .into_any_element(),
                ),
                "Create Space",
            ),
            Mode::Edit { can_delete } => (
                can_delete.then(|| {
                    button("space-delete")
                        .text_color(rgba(colors().text_dim))
                        .hover(|style| {
                            style
                                .bg(rgba(colors().glass_hover))
                                .text_color(rgba(colors().danger))
                        })
                        .active(|style| style.bg(rgba(colors().glass_active)))
                        .on_click(cx.listener(|this, _, _, cx| this.answer(Answer::Delete, cx)))
                        .child(icon("trash", rgba(colors().text_dim)))
                        .child("Delete Space…")
                        .into_any_element()
                }),
                "Done",
            ),
        };
        let confirm = button("space-confirm")
            .font_weight(FontWeight::MEDIUM)
            .bg(tone)
            .text_color(on_tone)
            .hover(|style| style.opacity(0.9))
            .active(|style| style.opacity(0.8))
            .on_click(cx.listener(|this, _, _, cx| this.confirm(cx)))
            .child(yes);
        // Deleting is at the far side from Done; Cancel sits beside Create.
        let editing = self.mode != Mode::New;
        div()
            .flex()
            .items_center()
            .gap_2()
            .pt_1()
            .when(editing, |row| row.justify_between())
            .when(!editing, |row| row.justify_end())
            .children(other.or_else(|| editing.then(|| div().into_any_element())))
            .child(confirm)
    }
}

impl Render for SpaceDialog {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // How far gone it is, once answered: it fades and lifts a little,
        // and then its window closes.
        let out = self.leaving.map_or(0., |since| {
            let t = (since.elapsed().as_secs_f32() / LEAVE).clamp(0., 1.);
            t * t
        });
        if self.leaving.is_some() {
            if out < 1. {
                window.request_animation_frame();
            } else if !std::mem::replace(&mut self.gone, true) {
                window.defer(cx, |window, _| window.remove_window());
            }
        }
        // A color just chosen comes in over the one before it.
        let blend = self.theme_before.clone().and_then(|(before, since)| {
            let t = since.elapsed().as_secs_f32() / BLEND;
            (t < 1.).then(|| (before, 1. - (1. - t).powi(3)))
        });
        if blend.is_some() {
            window.request_animation_frame();
        } else {
            self.theme_before = None;
        }

        // The keyboard goes with the turn: to the search on the side of
        // the emoji, and to the name on the front.
        if std::mem::take(&mut self.refocus) {
            // Back on the front the keyboard is the dialog's, for Enter and
            // Escape: the name has its caret only while it is being typed.
            if self.mixing && self.back == Back::Emoji {
                window.focus(&self.emoji.focus_handle(cx), cx);
            } else {
                window.focus(&self.focus, cx);
            }
        }
        let palette = colors();
        let theme = self.theme.clone();
        let label = |text: &'static str| {
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba(colors().text_faint))
                .child(text)
        };
        let section = || div().flex().flex_col().gap(px(8.));
        let title = div()
            .text_size(px(15.))
            .font_weight(FontWeight::MEDIUM)
            .child(match self.mode {
                Mode::New => "New Space",
                Mode::Edit { .. } => "Edit Space",
            });
        // The space as it shows in the sidebar, its icon in its color beside
        // its name. The icon is the way to the icons: they come out under
        // it when it is pressed.
        let icons_open = self.popover == Some(Popover::Icons);
        let icon_tile = div()
            .id("space-icon-tile")
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .size(px(36.))
            .rounded(px(9.))
            .cursor_pointer()
            .border_1()
            .border_color(rgba(palette.stroke))
            .bg(rgba(if icons_open {
                palette.glass_active
            } else {
                palette.glass
            }))
            .hover(|style| style.bg(rgba(colors().glass_hover)))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(|this, _, window, cx| {
                window.focus(&this.focus, cx);
                this.toggle_popover(Popover::Icons, cx)
            }))
            .child(BrowserWindow::render_space_icon(
                &icon_only(&self.icon, &theme),
                true,
            ));
        let naming = self.name.focus_handle(cx).is_focused(window);
        let name = div()
            .id("space-name")
            .flex()
            .flex_1()
            .min_w_0()
            .items_center()
            .h(px(36.))
            .px(px(10.))
            .rounded(px(9.))
            .bg(rgba(palette.glass))
            .border_1()
            // Lit while it is being typed in, as a field is.
            .border_color(if naming {
                rgb(theme.accent())
            } else {
                rgba(palette.stroke)
            })
            .text_sm()
            .cursor(gpui::CursorStyle::IBeam)
            // A press anywhere in the box is the name's, to type in, its
            // edges too and not only the line of text. One anywhere else in
            // the dialog takes the keyboard from it, and its caret with it.
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.close_popover(cx);
                    let name = this.name.focus_handle(cx);
                    if !name.is_focused(window) {
                        window.focus(&name, cx);
                    }
                }),
            )
            .child(div().flex_1().min_w_0().child(self.name.clone()));
        // The icons hang from the icon, over the dialog, which stays as it
        // is under them.
        let icons = icons_open.then(|| {
            let content = div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .w(px(ICONS_ACROSS as f32 * (TILE + TILE_GAP)))
                .child(self.render_icons(cx))
                .children(self.note.clone().map(|note| {
                    div()
                        .text_xs()
                        .text_color(rgba(colors().danger))
                        .child(note)
                }));
            self.popover_card("space-icons", "Icon", false, content.into_any_element())
        });
        let identity = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(div().relative().child(icon_tile).children(icons))
            .child(name);
        // And the pad to mix a color on hangs from the end of the colors.
        // How far the turn to the other side has come, eased.
        if self.turned.is_some() && self.turn_frames < TURN_WARM_UP {
            self.turn_frames += 1;
            self.turned = Some(Instant::now());
        }
        let turn = self.turned.and_then(|since| {
            let t = since.elapsed().as_secs_f32() / TURN;
            (t < 1.).then(|| 1. - (1. - t).powi(4))
        });
        if turn.is_some() {
            window.request_animation_frame();
        } else {
            self.turned = None;
        }
        let mixing = self.mixing;
        let heights = self.heights.clone();
        // A side of the dialog, which says how tall it came out.
        let side = |id: &'static str, mixing_side: bool| {
            let heights = heights.clone();
            div()
                .id(id)
                .relative()
                .w_full()
                .p(px(18.))
                .flex()
                .flex_col()
                .gap(px(16.))
                .child(
                    gpui::canvas(
                        move |bounds, _, _| {
                            let (front, back) = heights.get();
                            let tall = f32::from(bounds.size.height);
                            heights.set(if mixing_side {
                                (front, tall)
                            } else {
                                (tall, back)
                            });
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .size_full(),
                )
        };
        // The front: what a space is, with a row of colors to take one from.
        let front = (!mixing || turn.is_some()).then(|| {
            let was = std::mem::replace(&mut self.mixing, false);
            let (color_row, _) = self.render_colors(cx);
            self.mixing = was;
            side("space-front", false)
                .child(title)
                .child(identity)
                .child(section().child(label("Color")).child(color_row))
                .child(
                    section()
                        .child(label("Profile"))
                        .child(self.render_profiles(cx)),
                )
                .child(self.render_buttons(cx))
        });
        // The mixing side: the same colors to start from, the pad, and
        // what else there is to a color, with the way back at both ends.
        let which = self.back;
        let back = (mixing || turn.is_some()).then(|| {
            if which == Back::Emoji {
                let rows = self.emoji_rows.len();
                let list = if rows == 0 {
                    div()
                        .h(px(EMOJI_LIST))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_sm()
                        .text_color(rgba(colors().text_dim))
                        .child("No emoji by that name")
                        .into_any_element()
                } else {
                    gpui::uniform_list(
                        "space-emoji-list",
                        rows,
                        cx.processor(|this, range: Range<usize>, _, cx| {
                            this.render_emoji_rows(range, cx)
                        }),
                    )
                    .w_full()
                    .h(px(EMOJI_LIST))
                    .into_any_element()
                };
                return side("space-emoji-side", true)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .ml(px(-5.))
                            .child(Self::tool(
                                "space-emoji-back",
                                "chevron-left",
                                true,
                                cx,
                                |this, cx| this.turn(false, cx),
                            ))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child("Emoji"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .h(px(36.))
                            .px(px(10.))
                            .rounded(px(9.))
                            .bg(rgba(palette.glass))
                            .border_1()
                            .border_color(rgba(palette.stroke))
                            .text_sm()
                            .child(icon("search", rgba(colors().text_faint)))
                            .child(div().flex_1().min_w_0().child(self.emoji.clone())),
                    )
                    .child(list);
            }
            let was = std::mem::replace(&mut self.mixing, true);
            let (color_row, color_mixer) = self.render_colors(cx);
            self.mixing = was;
            let (tone, on_tone) = if is_dark() {
                (rgb(0xffffff), rgb(0x111111))
            } else {
                (rgb(0x111111), rgb(0xffffff))
            };
            side("space-mixing", true)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .ml(px(-5.))
                        .child(Self::tool(
                            "space-mixing-back",
                            "chevron-left",
                            true,
                            cx,
                            |this, cx| this.turn(false, cx),
                        ))
                        .child(
                            div()
                                .text_size(px(15.))
                                .font_weight(FontWeight::MEDIUM)
                                .child("Color"),
                        ),
                )
                .child(color_row)
                .child(color_mixer)
                .child(
                    div().flex().justify_end().pt_1().child(
                        div()
                            .id("space-mixing-done")
                            .flex()
                            .items_center()
                            .h(px(32.))
                            .px_3()
                            .rounded(px(9.))
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .cursor_pointer()
                            .bg(tone)
                            .text_color(on_tone)
                            .hover(|style| style.opacity(0.9))
                            .active(|style| style.opacity(0.8))
                            .on_click(cx.listener(|this, _, _, cx| this.turn(false, cx)))
                            .child("Done"),
                    ),
                )
        });
        // Still, the side showing is all there is, as tall as it is. In
        // the turn both are there: the one left slides off to its side and
        // fades, the other comes in from its own, and the dialog goes from
        // the height of the first to that of the second.
        let sides = match turn {
            None => div().children(front).children(back),
            Some(t) => {
                // How far towards the mixing side it is.
                let towards = if mixing { t } else { 1. - t };
                let (front_height, back_height) = heights.get();
                let lay = |side: Option<gpui::Stateful<gpui::Div>>, shown: f32, from: f32| {
                    side.map(|side| {
                        div()
                            .absolute()
                            .top_0()
                            .left(px(from * (1. - shown) * SLIDE))
                            .w_full()
                            // Each fades over a little more than its half
                            // of the turn, so that at the middle of it the
                            // dialog is not, for a moment, empty.
                            .opacity((shown * 2. - 0.7).clamp(0., 1.))
                            .child(side)
                    })
                };
                div()
                    .relative()
                    .overflow_hidden()
                    .h(px(front_height + (back_height - front_height) * towards))
                    .children(lay(front, 1. - towards, -1.))
                    .children(lay(back, towards, 1.))
            }
        };

        // A card of the space: the backdrop of its color, a little above
        // the middle of the window. This window lies over the whole browser
        // window, so the panel's place in it is its place there.
        let size = window.viewport_size();
        let room = f32::from(size.height);
        // Where it sits goes by how tall it opens: what comes out later
        // grows it downwards, and it does not jump.
        let top = ((room - CLOSED_HEIGHT) / 2. - 40.).max(16.);
        let place = gpui::Bounds::new(
            gpui::point((size.width - px(WIDTH)) / 2., px(top)),
            gpui::size(px(WIDTH), px(HEIGHT)),
        );
        // With the grain a space has, when it has it: the dialog is the
        // place the grain is turned on, and shows what that does.
        let backdrop = |theme: &SpaceTheme| {
            if theme.grain {
                space_card_backdrop(theme, size, place, FLOATING_SIDEBAR_RADIUS)
            } else {
                space_card_color(theme, size, place, FLOATING_SIDEBAR_RADIUS)
            }
        };
        let panel = div()
            .relative()
            .children(blend.as_ref().map(|(before, _)| backdrop(before)))
            .child(backdrop(&theme).opacity(blend.as_ref().map_or(1., |(_, shown)| *shown)))
            .border_1()
            .border_color(rgba(palette.stroke))
            .shadow(floating_card_shadow())
            .w(px(WIDTH))
            .mt(px(top))
            // In a window too short for it, what does not fit scrolls.
            .max_h(px((room - top - 16.).max(200.)))
            .rounded(px(FLOATING_SIDEBAR_RADIUS))
            .text_color(rgba(palette.text))
            // Clicks inside the panel must not count as clicks outside it.
            // One with a popover out puts the popover away.
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.close_popover(cx);
                    window.focus(&this.focus, cx);
                }),
            )
            .child(
                div()
                    .id("space-dialog-parts")
                    .relative()
                    .max_h_full()
                    .overflow_y_scroll()
                    .child(sides),
            )
            // It comes in as the hover sidebar does, with its curve and in
            // its time, only from above.
            .with_animation(
                "space-dialog-panel",
                Animation::new(PEEK_SLIDE_IN).with_easing(ease_peek_in),
                move |panel, delta| {
                    panel
                        .opacity((delta * 3.).min(1.) * (1. - out))
                        .mt(px(top - 24. * (1. - delta) - 10. * out))
                },
            );

        // The window dims the browser behind it, so the dialog is the one
        // thing lit. A click anywhere but the panel closes it.
        div()
            .size_full()
            .flex()
            .justify_center()
            .items_start()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                match event.keystroke.key.as_str() {
                    "escape" => this.step_back(cx),
                    // On the mixing side, Enter is its Done.
                    // or, with emoji searched for, takes the first found.
                    "enter" if this.mixing => {
                        let first = match this.emoji_rows.first() {
                            Some(EmojiRow::Glyphs(found)) if this.back == Back::Emoji => {
                                found.first().copied()
                            }
                            _ => None,
                        };
                        match first {
                            Some(glyph) => this.pick_emoji(glyph, cx),
                            None => this.turn(false, cx),
                        }
                    }
                    "enter" => this.confirm(cx),
                    _ => {}
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.step_back(cx)),
            )
            .child(panel)
            .with_animation(
                "space-dialog-scrim",
                Animation::new(Duration::from_millis(220)),
                move |scrim, delta| scrim.bg(rgba((SCRIM as f32 * delta * (1. - out)) as u32)),
            )
    }
}

/// The dialog while it is open, and the space it edits, if it edits one.
pub(super) struct OpenDialog {
    window: WindowHandle<SpaceDialog>,
    editing: Option<u64>,
    _answered: Option<Subscription>,
}

impl BrowserWindow {
    /// Each profile there is, with the spaces that have it, then a new one.
    /// `but` is a space left out of that: the one being edited does not
    /// share with itself.
    fn profile_choices(&self, but: Option<u64>) -> Vec<Choice> {
        let using = |profile: Option<&str>| -> Vec<String> {
            let spaces = self.spaces.iter().filter(|space| Some(space.id) != but);
            let has_it = spaces.filter(|space| space.profile.as_deref() == profile);
            has_it.map(|space| space.name.clone()).collect()
        };
        let mut choices: Vec<Choice> = self
            .known_profiles()
            .into_iter()
            .map(|profile| Choice {
                spaces: using(profile.as_deref()),
                extensions: profile
                    .as_ref()
                    .and_then(|name| self.profile_extensions.get(name).copied().flatten()),
                profile: profile.map_or(Profile::Main, Profile::Existing),
            })
            .collect();
        choices.push(Choice {
            profile: Profile::New,
            spaces: Vec::new(),
            extensions: None,
        });
        choices
    }

    /// What the dialog opens with: a space not there yet, plain, with the
    /// first icon no space has; or the current space as it is.
    fn space_dialog_opening(&self, editing: bool) -> Opening {
        if editing {
            let space = self.space();
            return Opening {
                mode: Mode::Edit {
                    can_delete: self.spaces.len() > 1,
                },
                draft: Draft {
                    name: space.name.clone(),
                    icon: space.icon.clone(),
                    theme: space.theme.clone(),
                    profile: space
                        .profile
                        .clone()
                        .map_or(Profile::Main, Profile::Existing),
                },
                unnamed: format!("Space {}", self.current + 1),
                profiles: self.profile_choices(Some(space.id)),
            };
        }
        let icon = SPACE_SYMBOLS
            .iter()
            .find(|icon| self.spaces.iter().all(|space| space.icon != **icon))
            .copied()
            .unwrap_or_default();
        let name = format!("Space {}", self.spaces.len() + 1);
        Opening {
            mode: Mode::New,
            draft: Draft {
                name: name.clone(),
                icon: icon.to_string(),
                // The plain one to begin with: a color is something to
                // choose, not something to find already chosen.
                theme: theme_presets().remove(0),
                profile: Profile::Main,
            },
            unnamed: name,
            profiles: self.profile_choices(None),
        }
    }

    /// Opens the dialog over the middle of the window: for a new space, or
    /// for the current one. With the keyboard, unless it is only to be
    /// looked at.
    pub(super) fn open_space_dialog(
        &mut self,
        editing: bool,
        takes_keyboard: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.space_dialog.is_some() {
            return;
        }
        let opening = self.space_dialog_opening(editing);
        let edited = editing.then(|| self.space().id);
        if editing {
            self.check_extensions_reach(window, cx);
        }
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
        let over = crate::window_chrome::screen_frame(window);
        let opened = cx.open_window(options, move |window, cx| {
            crate::window_chrome::lay_over(window, over, cx);
            cx.new(|cx| {
                let mut dialog = SpaceDialog::new(opening, cx);
                if takes_keyboard {
                    dialog.attach(window, cx);
                }
                dialog
            })
        });
        let handle = match opened {
            Ok(handle) => handle,
            Err(error) => {
                log::error!("could not open the space dialog: {error}");
                return;
            }
        };
        let answered = handle.entity(cx).ok().map(|dialog| {
            cx.subscribe_in(&dialog, window, |this, _, answer: &Answer, window, cx| {
                this.on_space_dialog_answer(answer, window, cx)
            })
        });
        self.space_dialog = Some(OpenDialog {
            window: handle,
            editing: edited,
            _answered: answered,
        });
    }

    fn on_space_dialog_answer(
        &mut self,
        answer: &Answer,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let edited = self.space_dialog.as_ref().and_then(|open| open.editing);
        match (answer, edited) {
            (Answer::Changed { draft, settled }, Some(id)) => {
                self.show_draft(id, draft, *settled, cx);
            }
            (Answer::Changed { .. }, None) => {}
            (Answer::Done(draft), Some(id)) => {
                self.let_space_dialog_go(cx);
                window.activate_window();
                self.show_draft(id, draft, true, cx);
                // Its profile last, and only for the space showing: tabs
                // move to it, which is not something to do at every click.
                if self.space().id == id {
                    match &draft.profile {
                        Profile::Main => self.set_space_profile(None, window, cx),
                        Profile::Existing(name) => {
                            self.set_space_profile(Some(name.clone()), window, cx)
                        }
                        Profile::New => self.new_space_profile(window, cx),
                    }
                }
                self.focus_page(window, cx);
            }
            (Answer::Done(draft), None) => {
                self.let_space_dialog_go(cx);
                window.activate_window();
                self.create_space(draft, window, cx);
            }
            (Answer::Cancel { deactivated }, _) => {
                self.let_space_dialog_go(cx);
                if !deactivated {
                    window.activate_window();
                    self.focus_page(window, cx);
                }
            }
            (Answer::Delete, edited) => {
                self.let_space_dialog_go(cx);
                window.activate_window();
                let index = edited.and_then(|id| self.spaces.iter().position(|s| s.id == id));
                if let Some(index) = index {
                    self.confirm_delete_space(index, window, cx);
                }
            }
        }
    }

    /// Makes the space with this id look as the dialog has it. A whole new
    /// color blends in; one being dragged follows the pointer as it is, and
    /// nothing is saved until it is let go.
    fn show_draft(&mut self, id: u64, draft: &Draft, settled: bool, cx: &mut Context<Self>) {
        let Some(index) = self.spaces.iter().position(|space| space.id == id) else {
            return;
        };
        self.spaces[index].name = draft.name.clone();
        self.spaces[index].icon = draft.icon.clone();
        if self.spaces[index].theme != draft.theme {
            if settled && index == self.current {
                self.set_space_theme(draft.theme.clone(), cx);
            } else {
                self.spaces[index].theme = draft.theme.clone();
                self.space_switch = None;
            }
        }
        if settled {
            self.save_spaces(cx);
        }
        cx.notify();
    }

    /// The dialog has been answered: it fades and closes its own window.
    /// Should it not, for not being drawn, the window is closed from here a
    /// little after.
    fn let_space_dialog_go(&mut self, cx: &mut Context<Self>) {
        let Some(open) = self.space_dialog.take() else {
            return;
        };
        let window = open.window;
        cx.spawn(async move |_, cx| {
            cx.background_executor()
                .timer(Duration::from_secs_f32(LEAVE + 0.3))
                .await;
            cx.update(|cx| close_overlay(window.into(), cx));
        })
        .detach();
    }

    /// Closes the dialog there and then, with nothing asked of it: the
    /// space it was about is no longer the one showing.
    pub(super) fn close_space_dialog(&mut self, cx: &mut Context<Self>) {
        if let Some(open) = self.space_dialog.take() {
            // Not while this window may be being drawn.
            let window = open.window;
            cx.defer(move |cx| close_overlay(window.into(), cx));
        }
    }

    /// Makes the space asked for, and shows it.
    fn create_space(&mut self, draft: &Draft, window: &mut Window, cx: &mut Context<Self>) {
        self.spaces.push(Space {
            id: crate::prefs::new_space_id(),
            name: draft.name.clone(),
            icon: draft.icon.clone(),
            theme: draft.theme.clone(),
            tabs: Vec::new(),
            favorites: Vec::new(),
            last_active: None,
            pins_collapsed: false,
            folders: Vec::new(),
            profile: None,
        });
        self.enter_space(self.spaces.len() - 1, None, window, cx);
        // Saved once it is the one showing, so that it still is next time.
        self.save_spaces(cx);
        // And then its profile: a new one is named after it.
        match &draft.profile {
            Profile::Main => {}
            Profile::Existing(name) => self.set_space_profile(Some(name.clone()), window, cx),
            Profile::New => self.new_space_profile(window, cx),
        }
        // Nothing was changed that anyone had: a space with no tabs yet got
        // the profile it was made with, and there is nothing to say of it.
        self.toast = None;
    }

    /// Dev tool: has a popover out, to look at. ORBIT_DEV_NEW_SPACE=icons
    /// or =colors, and ORBIT_DEV_SPACE_EDITOR the same.
    pub(super) fn dev_open_space_popover(&mut self, back: Option<Back>, cx: &mut Context<Self>) {
        if let Some(open) = &self.space_dialog {
            open.window
                .update(cx, |dialog, _, cx| match back {
                    Some(back) => dialog.turn_to(back, cx),
                    None => {
                        dialog.popover = Some(Popover::Icons);
                        cx.notify();
                    }
                })
                .ok();
        }
    }

    /// Dev tool: fills the dialog in and answers it, as someone would, to
    /// check that a space comes of it. ORBIT_DEV_NEW_SPACE=create.
    pub(super) fn dev_answer_space_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(window) = self.space_dialog.as_ref().map(|open| open.window) else {
            return;
        };
        cx.spawn(async move |_, cx| {
            let pause = Duration::from_millis(1500);
            cx.background_executor().timer(pause).await;
            window
                .update(cx, |dialog, _, cx| {
                    dialog
                        .name
                        .update(cx, |name, cx| name.set_text("Work", false, cx));
                    dialog.set_icon("briefcase".into(), cx);
                    let theme = theme_presets().remove(4);
                    dialog.set_theme(theme, cx);
                })
                .ok();
            cx.background_executor().timer(pause).await;
            window.update(cx, |dialog, _, cx| dialog.confirm(cx)).ok();
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icons_come_in_whole_rows() {
        // Every row full, of icons and of emoji, so the grid is the same
        // on both sides.
        let across = ICONS_ACROSS as usize;
        assert_eq!(SPACE_SYMBOLS.len() % across, 0);
        // The emoji with the way to all the others after them.
        assert_eq!((SPACE_ICONS.len() + 1) % across, 0);
        // And the popover they are in is no wider than the dialog.
        assert!(across as f32 * (TILE + TILE_GAP) + 22. <= WIDTH);
    }

    #[test]
    fn every_emoji_is_there_to_look_through_and_to_search() {
        let all = all_emoji();
        assert!(all.len() > 1500, "{}", all.len());
        assert!(all
            .iter()
            .all(|emoji| !emoji.glyph.is_empty() && !emoji.name.is_empty()));
        // All of them: a heading a group, and no row longer than a row.
        let rows = emoji_rows("");
        assert_eq!(rows[0], EmojiRow::Heading("Smileys & Emotion"));
        let headings = rows
            .iter()
            .filter(|row| matches!(row, EmojiRow::Heading(_)));
        assert_eq!(headings.count(), 9);
        let shown: usize = rows
            .iter()
            .map(|row| match row {
                EmojiRow::Glyphs(glyphs) => {
                    assert!(!glyphs.is_empty() && glyphs.len() <= EMOJI_ACROSS);
                    glyphs.len()
                }
                EmojiRow::Heading(_) => 0,
            })
            .sum();
        assert_eq!(shown, all.len());
        // Searched: every word, in any case, and no headings.
        let found = emoji_rows("Rocket");
        assert_eq!(found, vec![EmojiRow::Glyphs(vec!["🚀"])]);
        assert!(matches!(&emoji_rows("cat")[0], EmojiRow::Glyphs(cats) if cats.len() > 3));
        assert_eq!(emoji_rows("face cat"), vec![EmojiRow::Glyphs(vec!["🐱"])]);
        assert!(emoji_rows("no such thing at all").is_empty());
    }

    #[test]
    fn a_profile_says_who_it_is_shared_with() {
        let choice = |profile, spaces: &[&str]| Choice {
            profile,
            spaces: spaces.iter().map(|name| name.to_string()).collect(),
            extensions: None,
        };
        let main = choice(Profile::Main, &["Personal"]);
        assert_eq!(main.label(), "Main");
        assert_eq!(
            main.about(),
            "Shares sign-ins and extensions with Personal."
        );
        let work = choice(
            Profile::Existing("work".into()),
            &["Work", "Clients", "Side"],
        );
        assert_eq!(work.label(), "work");
        assert!(work.about().ends_with("with Work, Clients and Side."));
        let alone = choice(Profile::Existing("solo".into()), &[]);
        assert!(alone.about().starts_with("The sign-ins"));
        let unreached = Choice {
            extensions: Some(false),
            ..choice(Profile::Existing("solo".into()), &["Solo"])
        };
        assert!(unreached.about().starts_with("Shares sign-ins"));
        assert!(unreached.about().ends_with("on Main."));
        let new = choice(Profile::New, &[]);
        assert_eq!(new.label(), "New");
        assert!(new.about().starts_with("Its own"));
        assert_eq!(listed(&["A".to_string(), "B".to_string()]), "A and B");
    }

    #[test]
    fn an_icon_only_space_is_just_that() {
        let theme = theme_presets().remove(0);
        let space = icon_only("home", &theme);
        assert_eq!((space.icon.as_str(), space.name.as_str()), ("home", ""));
        assert!(space.tabs.is_empty() && space.profile.is_none());
    }
}
