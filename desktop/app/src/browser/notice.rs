//! Cards over the top of the page, for what wants an answer or has
//! something to say: a page's `alert`, a permission, a password to save,
//! that the last run crashed. They hang where a browser's bubbles do, and
//! the page keeps its place under them. Each is a piece of its space, as the
//! hover sidebar and the command bar are.
//!
//! gpui cannot draw over a windowed page, so each card gets a hole in it
//! (`Webview::set_overlay_spots`), cut where the card was laid out the frame
//! before. The hover sidebar's own hole comes first: while that is out the
//! cards are under the page.

use std::{cell::RefCell, rc::Rc};

use gpui::{
    canvas, div, linear_color_stop, linear_gradient, prelude::*, px, rgba, AnyElement, Bounds, Div,
    ElementId, Entity, FontWeight, MouseButton, Pixels, Role, SharedString, Stateful, Window,
};

use super::BrowserWindow;
use crate::{style::*, text_input::TextInput};

/// How wide a card is, where the page has room for it.
const WIDTH: f32 = 420.;
pub(super) const RADIUS: f32 = 14.;
/// How far below the page's top edge the first card hangs, and how far it
/// keeps from the sides of a narrow page.
const INSET: f32 = 12.;
const GAP: f32 = 8.;

/// Where one window's cards were laid out, for their holes.
#[derive(Default)]
pub(super) struct Notices {
    places: Rc<RefCell<Vec<Bounds<Pixels>>>>,
}

/// A card: `icon_name` beside `body`, and `buttons` in a row under them, the
/// one to press last.
pub(super) fn card(
    id: impl Into<ElementId>,
    icon_name: &'static str,
    body: impl IntoElement,
    buttons: Vec<AnyElement>,
) -> Stateful<Div> {
    // No ground of its own: `render_notices` lays the space's under it.
    div()
        .id(id)
        .border_1()
        .border_color(rgba(colors().stroke))
        .shadow(vec![edge_highlight()])
        .w(px(WIDTH))
        .max_w_full()
        .rounded(px(RADIUS))
        .p(px(12.))
        .flex()
        .flex_col()
        .gap(px(10.))
        // Nothing under a card hears of a press on it.
        .occlude()
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(10.))
                .child(
                    div()
                        .flex_shrink_0()
                        .pt(px(1.))
                        .child(icon(icon_name, rgba(colors().accent))),
                )
                .child(div().flex_1().min_w_0().child(body)),
        )
        .when(!buttons.is_empty(), |card| {
            card.child(div().flex().justify_end().gap_1().children(buttons))
        })
}

/// What a card says: a heading, and under it anything more, dimmer.
pub(super) fn text(heading: impl Into<SharedString>, detail: Option<String>) -> Div {
    let heading = heading.into();
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .min_w_0()
        .text_sm()
        .child(
            div()
                .id("notice-heading")
                .role(Role::Label)
                .aria_label(heading.clone())
                .text_color(rgba(colors().text))
                .child(heading),
        )
        .children(detail.map(|detail| {
            let detail = SharedString::from(detail);
            div()
                .id("notice-detail")
                .role(Role::Label)
                .aria_label(detail.clone())
                .text_xs()
                .text_color(rgba(colors().text_dim))
                .child(detail)
        }))
}

/// A button on a card, filled if it is the one to press.
pub(super) fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    primary: bool,
) -> Stateful<Div> {
    let label = label.into();
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label.clone())
        .flex_shrink_0()
        .px_3()
        .py(px(5.))
        .rounded(px(8.))
        .text_sm()
        .cursor_pointer()
        .when(primary, |button| {
            button
                .bg(rgba(colors().accent))
                .text_color(rgba(colors().on_accent))
                .font_weight(FontWeight::MEDIUM)
                .hover(|style| style.opacity(0.9))
        })
        .when(!primary, |button| {
            button
                .text_color(rgba(colors().text_dim))
                .hover(|style| style.bg(rgba(colors().glass_hover)))
        })
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(label)
}

/// A field on a card.
pub(super) fn field(input: &Entity<TextInput>) -> Div {
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .items_center()
        .h(px(28.))
        .px_2()
        .rounded(px(8.))
        .bg(rgba(colors().glass))
        .border_1()
        .border_color(rgba(colors().stroke))
        .text_sm()
        .child(input.clone())
}

impl BrowserWindow {
    /// Where the page needs holes for `count` cards: where the cards were a
    /// frame ago. Asks for another frame when their number has changed, as
    /// nothing else would draw one.
    pub(super) fn notice_places(&self, count: usize, window: &mut Window) -> Vec<Bounds<Pixels>> {
        let mut places = std::mem::take(&mut *self.notices.places.borrow_mut());
        if places.len() != count {
            window.request_animation_frame();
        }
        places.truncate(count);
        places
    }

    /// The cards in a column over the top of the page. `holes` is what
    /// `notice_places` gave for this frame.
    pub(super) fn render_notices(
        &self,
        cards: Vec<AnyElement>,
        holes: &[Bounds<Pixels>],
        window: &Window,
    ) -> Option<Div> {
        if cards.is_empty() {
            return None;
        }
        let theme = &self.space().theme;
        let (tint_top, tint_bottom) = theme.tint();
        let size = window.viewport_size();
        let cards = cards.into_iter().enumerate().map(|(index, card)| {
            let places = self.notices.places.clone();
            let hole = holes.get(index).copied();
            // Where this card is in the window, known once it is laid out:
            // its hole follows a frame behind.
            let locate = canvas(
                move |bounds: Bounds<Pixels>, window, _| {
                    places.borrow_mut().push(bounds);
                    if hole != Some(bounds) {
                        window.request_animation_frame();
                    }
                },
                |_, _, _, _| {},
            )
            .absolute()
            .top_0()
            .left_0()
            .size_full();
            div()
                .relative()
                .max_w_full()
                .rounded(px(RADIUS))
                // The space's color, and over it the window's own backdrop
                // where the card is: a piece of the space, as the hover
                // sidebar is.
                .bg(linear_gradient(
                    180.,
                    linear_color_stop(rgba(tint_top << 8 | 0xff), 0.),
                    linear_color_stop(rgba(tint_bottom << 8 | 0xff), 1.),
                ))
                .children(hole.map(|hole| space_card_backdrop(theme, size, hole, RADIUS)))
                .child(card)
                .child(locate)
        });
        Some(
            div()
                .absolute()
                .top(px(INSET))
                .left_0()
                .w_full()
                .px(px(INSET))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(GAP))
                .children(cards),
        )
    }
}
