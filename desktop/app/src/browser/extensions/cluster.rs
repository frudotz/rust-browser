//! The extensions that are not pinned, as bubbles that wrap round the end of
//! the address pill while the pointer is on the pinned ones.
//!
//! They are packed as the cells of a honeycomb are, which is the one way to
//! have every bubble the same gap from all of its neighbors. The comb is
//! laid so that the same gap is kept from the pill: its rows run along
//! under the pill that far below it, and one row has a place that far past
//! the pill's end. Nothing lies on the pill or on the buttons above it.
//!
//! The whole is round. Its middle is the place under the pill's end, and
//! the last pinned button, which the pointer is on, is one of the six places
//! round that: with five extensions the button and they ring the middle,
//! and with more the next ring fills. Within a ring the places nearest the
//! button come first, so it grows from the button outwards and stays close
//! under the pill; the places that reach round the pill, above its middle
//! or far along under it, are a ring's last. The way to the list of them
//! all is always in the same place, under the pill beside the button.
//!
//! A windowed page is a native view above everything gpui draws, so the page
//! has a round hole cut in it under each bubble that reaches it
//! (`Webview::set_overlay_spots`). Only while the sidebar floats over the
//! page do they keep off it: the page's one mask is the sidebar's then.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

use gpui::{
    div, img, point, prelude::*, px, rgba, size, AnyElement, Bounds, Context, Entity, MouseButton,
    Pixels, Point, Role, SharedString,
};

use super::{Hub, BUTTON_SIZE, MENU_TOP};
use crate::{browser::BrowserWindow, extensions, style::*};

/// How long the pointer rests on the pinned extensions before the rest show.
const OPEN_AFTER: Duration = Duration::from_millis(90);
/// How long they stay once the pointer is on none of them: time to cross
/// from one bubble to the next.
const CLOSE_AFTER: Duration = Duration::from_millis(180);
/// How long a bubble takes to come out, how far behind the one before it
/// each sets off, and how long they all take to go again.
const BLOOM: f32 = 0.38;
const STAGGER: f32 = 0.022;
const FOLD: f32 = 0.11;
/// Under the pointer a bubble swells by this much, taking this long over
/// it, and its icon with it; it lightens by this much of the way to white.
/// A little: half the gap round it, so it stirs without pushing at its
/// neighbors.
const SWELL: f32 = 3.;
const RISE: f32 = 0.16;
const LIGHTEN: f32 = 0.1;
/// What a bubble starts from: this much of its size.
const BUD: f32 = 0.45;
/// How far behind its bubble a hole in the page keeps, coming out, and
/// ahead of it going back. The page's mask and what gpui draws do not
/// reach the screen in the same instant: a hole that is the smaller of the
/// two only trims the bubble's edge, where a larger one would show round it.
const HOLE_LAG: f32 = 0.035;
/// Room around a bubble that still counts as it, so that neighbors meet.
const HALO: f32 = 5.;
/// How wide a bubble is, and the gap kept all round it: to the pill, to
/// the next bubble, to the buttons above the pill. So this far from one
/// bubble's middle to the next.
const SIZE: f32 = 36.;
const GAP: f32 = 6.;
const PITCH: f32 = SIZE + GAP;
/// No more extensions than this: about three rings of them. The rest are
/// in the list.
const MOST: usize = 18;
/// From the middle of the last pinned button: how far right the address
/// pill ends, and the sidebar; how far up and down the pill reaches; and
/// how round its corners are.
const PILL_END: f32 = 17.;
const SIDEBAR_END: f32 = 21.;
const PILL_HALF: f32 = 17.;
const PILL_CORNER: f32 = 10.;
/// How far off a gap may be: places are on whole points, which the comb's
/// rows are not.
const SNAP: f32 = 0.75;
/// No higher than this: the window's top is not far above.
const TOP: f32 = -45.;

/// What the pointer is doing around the pinned extensions.
#[derive(Default)]
pub(in crate::browser) struct Cluster {
    open: bool,
    over_anchor: bool,
    /// The bubble under the pointer.
    over: Option<SharedString>,
    /// The name the address pill shows for it.
    label: Option<SharedString>,
    /// The bubble the pointer came onto, and the one it last left, with
    /// when: each swells or settles from then.
    risen: Option<(SharedString, Instant)>,
    fallen: Option<(SharedString, Instant)>,
    /// When they began to come out, and if they are going again, when that
    /// began and how long they had been coming out by then.
    opened: Option<Instant>,
    closing: Option<(Instant, f32)>,
    /// Counts changes, so a timer knows it was overtaken.
    changes: usize,
    /// Kept open whatever the pointer does: ORBIT_DEV_EXTENSIONS_CLUSTER.
    pub(super) held: bool,
    /// Where the bubbles' middles are, from the middle of the pinned
    /// buttons, as last drawn; and where that middle is in the window, as
    /// last laid out. Together, where the page needs its holes.
    offsets: RefCell<Vec<(SharedString, f32, f32)>>,
    origin: Rc<Cell<Option<Point<Pixels>>>>,
}

impl Cluster {
    pub(super) fn hold_open(&mut self) {
        self.open = true;
        self.held = true;
        self.opened = Some(Instant::now());
    }

    /// How far out the bubble in this place is, from nothing to all the
    /// way. They come out one after another, each fast at first and slow
    /// to settle, and go back together.
    fn out(&self, index: usize) -> f32 {
        self.out_behind(index, 0.)
    }

    /// The same, as it was this long ago coming out, or will be this long
    /// from now going back: the less far out of the two.
    fn out_behind(&self, index: usize, behind: f32) -> f32 {
        let Some(opened) = self.opened else {
            return 1.;
        };
        let bloom = |after: f32| ease_out(((after - STAGGER * index as f32) / BLOOM).clamp(0., 1.));
        match self.closing {
            None => bloom(opened.elapsed().as_secs_f32() - behind),
            Some((since, after)) => {
                let gone = ((since.elapsed().as_secs_f32() + behind) / FOLD).clamp(0., 1.);
                bloom(after) * (1. - gone * gone)
            }
        }
    }

    /// How far a bubble has swelled under the pointer, from not at all to
    /// all the way: up from when the pointer came onto it, and back down
    /// from when it left.
    fn swell(&self, id: &SharedString) -> f32 {
        let since = |at: &Instant| at.elapsed().as_secs_f32();
        match (&self.risen, &self.fallen) {
            (Some((risen, at)), _) if risen == id => ease_out((since(at) / RISE).clamp(0., 1.)),
            (_, Some((fallen, at))) if fallen == id => {
                1. - ease_out((since(at) / RISE).clamp(0., 1.))
            }
            _ => 0.,
        }
    }

    /// The pointer came onto this bubble, or left it.
    fn point_at(&mut self, id: &SharedString, on: bool) {
        let now = Instant::now();
        let was = self.risen.take();
        match (on, was) {
            (true, Some((other, at))) if other == *id => self.risen = Some((other, at)),
            (true, was) => {
                self.fallen = was.map(|(other, _)| (other, now)).or(self.fallen.take());
                self.risen = Some((id.clone(), now));
            }
            (false, Some((other, _))) if other == *id => self.fallen = Some((other, now)),
            (false, was) => self.risen = was,
        }
    }

    /// Whether any of this many bubbles is still on its way out or back, or
    /// swelling or settling under the pointer.
    fn moving(&self, bubbles: usize) -> bool {
        let coming = self.opened.is_some_and(|opened| {
            opened.elapsed().as_secs_f32() < BLOOM + STAGGER * bubbles as f32
        });
        let recent = |change: &Option<(SharedString, Instant)>| {
            change
                .as_ref()
                .is_some_and(|(_, at)| at.elapsed().as_secs_f32() < RISE + 0.05)
        };
        self.closing.is_some() || coming || recent(&self.risen) || recent(&self.fallen)
    }
}

/// The gap between the pill, with its round corners, and a bubble here.
fn gap_to_pill(x: f32, y: f32) -> f32 {
    let across = (x - (PILL_END - PILL_CORNER)).max(0.);
    let down = (y.abs() - (PILL_HALF - PILL_CORNER)).max(0.);
    across.hypot(down) - PILL_CORNER - SIZE / 2.
}

/// Whether a bubble may be at this place, from the middle of the last
/// pinned button: the gap clear of the pill and of the buttons above it,
/// inside the sidebar on the left, and on the page only if `over_page`.
fn fits(x: f32, y: f32, reach: f32, over_page: bool) -> bool {
    let half = SIZE / 2.;
    if x < -reach || y < TOP {
        return false;
    }
    if !over_page && x + half > PILL_END + 0.5 {
        return false;
    }
    // The buttons' strip is all that is above the pill, as far right as
    // the sidebar goes.
    let across = (x - SIDEBAR_END).max(0.);
    let down = (y + PILL_HALF).max(0.);
    across.hypot(down) - half >= GAP - SNAP && gap_to_pill(x, y) >= GAP - SNAP
}

/// Where the bubbles' middles are, from the middle of the last pinned
/// button, for this many extensions: first the way to the list, then each
/// extension's, the nearest the button first. Fewer come back when there
/// is no room for them all.
fn places(extensions: usize, reach: f32, over_page: bool) -> Vec<(f32, f32)> {
    let rows = PITCH * 0.866_025_4;
    // The comb is hung from two places: the first row under the pill, the
    // gap below it, and in the row above that, the place the gap past the
    // pill's end.
    let under = PILL_HALF + GAP + SIZE / 2.;
    let past = PILL_END + GAP + SIZE / 2.;
    let place = |row: i32, across: i32| {
        // Each row half a place across from the one above.
        let x = past + (row as f32 / 2. + across as f32) * PITCH;
        (x, under + (row - 1) as f32 * rows)
    };
    // Under the pill: the round's middle is the place below its end, and
    // the list's the one before that.
    let (middle, list) = ((1, -1), (1, -2));
    let list_at = place(list.0, list.1);
    let list_at = (list_at.0.round(), list_at.1.round());
    let mut found = Vec::new();
    for row in -2..=6 {
        for across in -10..=10 {
            let (x, y) = place(row, across);
            if (row, across) == list || !fits(x, y, reach, over_page) {
                continue;
            }
            // How many rings out from the middle, as a comb counts them.
            let (down, over) = (row - middle.0, across - middle.1);
            let ring = down.abs().max(over.abs()).max((down + over).abs());
            // Reaching round the pill: above its middle, or further along
            // right under it than the list.
            let round = y < 0. || (x < list_at.0 && y < list_at.1 + 1.);
            // From the button, to the half point: places that are as far
            // by reckoning must also be as far when compared.
            let far = (x.hypot(y) * 2.).round() as i32;
            // On whole points: the bubble and its hole in the page are
            // then drawn to the same pixels, so its edge is the same all
            // round wherever it lies.
            found.push(((ring, round, far), (x.round(), y.round())));
        }
    }
    found.sort_by_key(|(rank, _)| *rank);
    let mut places = vec![list_at];
    places.extend(
        found
            .iter()
            .take(extensions.min(MOST))
            .map(|(_, place)| *place),
    );
    places
}

/// What a bubble is filled with: the floating panels' color with the hue
/// taken out of it. Theirs leans blue, which reads as a tint on something
/// this small sitting on the sidebar's plain grey.
///
/// Nothing shows through it, nor through its edge: a bubble lies on the
/// sidebar, on tabs, on the page, and one that let any of that through
/// would look different on each.
fn face_color() -> u32 {
    let glass = colors().glass_over_page;
    let grey = ((glass >> 24) + (glass >> 16 & 0xff) + (glass >> 8 & 0xff)) / 3;
    grey << 24 | grey << 16 | grey << 8 | 0xff
}

/// What `top` looks like laid over `base`, which nothing shows through,
/// with `more` added to how much of `top` there is.
fn laid_over(base: u32, top: u32, more: f32) -> u32 {
    let much = (((top & 0xff) as f32 + more) / 255.).clamp(0., 1.);
    let part = |shift: u32| {
        let (under, over) = ((base >> shift & 0xff) as f32, (top >> shift & 0xff) as f32);
        ((under + (over - under) * much).round() as u32).min(255) << shift
    };
    part(24) | part(16) | part(8) | 0xff
}

/// How much of its size a bubble this far out has.
fn grown(out: f32) -> f32 {
    BUD + (1. - BUD) * out
}

/// Fast away and slow to settle, with no going past: what reads as smooth.
fn ease_out(t: f32) -> f32 {
    1. - (1. - t).powi(4)
}

struct Bubble {
    id: SharedString,
    name: SharedString,
    /// Its own icon, or none: a puzzle piece then, or the list's dots.
    icon: Option<std::path::PathBuf>,
    badge: Option<(SharedString, u32)>,
}

/// A badge on a bubble: what the extension counts, at the top right. It is
/// all inside the bubble's round, corners and all, where a pinned button's
/// hangs off the corner: a bubble on the page shows through a hole its own
/// size, and anything past its edge is cut off there.
fn bubble_badge(text: SharedString, color: u32) -> impl IntoElement {
    div()
        .absolute()
        .top(px(5.))
        .right(px(4.))
        .px(px(3.))
        .rounded(px(5.))
        .bg(rgba(color))
        .text_color(rgba(0xffffffff))
        .text_size(px(9.))
        .line_height(px(11.))
        .font_weight(gpui::FontWeight::MEDIUM)
        .child(text)
}

/// A color this much of the way to white, its clearness kept.
fn lightened(color: u32, by: f32) -> u32 {
    let part = |shift: u32| {
        let was = (color >> shift & 0xff) as f32;
        ((was + (255. - was) * by).round() as u32).min(255) << shift
    };
    part(24) | part(16) | part(8) | (color & 0xff)
}

impl BrowserWindow {
    /// The name of the extension whose bubble the pointer is on: the address
    /// pill shows it in place of the address.
    pub(in crate::browser) fn extension_label(&self) -> Option<SharedString> {
        self.extension_cluster
            .label
            .clone()
            .filter(|_| self.extension_cluster.open)
    }

    pub(super) fn cluster_is_open(&self) -> bool {
        self.extension_cluster.open && !self.extensions_open && !self.address_hidden
    }

    /// Forgets where the bubbles were: nothing is drawn until they are
    /// drawn again.
    pub(super) fn clear_cluster_places(&self) {
        self.extension_cluster.offsets.borrow_mut().clear();
    }

    /// Where the page needs a hole for a bubble to show in: each bubble's
    /// own round, in the window. Those not over the page cost nothing.
    pub(in crate::browser) fn cluster_spots(&self) -> Vec<(Bounds<Pixels>, Pixels)> {
        let cluster = &self.extension_cluster;
        let Some(origin) = cluster.origin.get().filter(|_| self.cluster_is_open()) else {
            return Vec::new();
        };
        cluster
            .offsets
            .borrow()
            .iter()
            .enumerate()
            .filter_map(|(index, (id, x, y))| {
                // The hole grows with the bubble, where the bubble is and
                // a moment behind it as it comes out, so no rim of it
                // shows. At rest it is the
                // bubble's own round exactly, so the page takes nothing
                // off the bubble's edge.
                let out = cluster.out_behind(index, HOLE_LAG);
                // Not behind it when it swells under the pointer, though:
                // that is so little that being behind would show, as the
                // edge cut off, more than being a frame out can.
                let swell = SWELL * cluster.swell(id);
                let radius = (SIZE * grown(out) + swell) / 2.;
                let corner = origin + point(px(x - radius), px(y - radius));
                let round = size(px(radius * 2.), px(radius * 2.));
                (out > 0.02).then_some((Bounds::new(corner, round), px(radius)))
            })
            .collect()
    }

    /// Dev tool: has them go back and come out again, over and over, to
    /// watch how they move without a pointer.
    pub(super) fn replay_cluster(&mut self, cx: &mut Context<Self>) {
        self.extension_cluster.hold_open();
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(1600))
                .await;
            let closed = this.update(cx, |this, cx| {
                this.extension_cluster.held = false;
                this.close_cluster(cx);
            });
            cx.background_executor()
                .timer(Duration::from_millis(900))
                .await;
            let opened = this.update(cx, |this, cx| {
                this.extension_cluster.closing = None;
                this.extension_cluster.hold_open();
                cx.notify();
            });
            if closed.is_err() || opened.is_err() {
                break;
            }
            // And the pointer goes over a few of them, one after another.
            cx.background_executor()
                .timer(Duration::from_millis(900))
                .await;
            for at in [3, 4, 1] {
                let pointed = this.update(cx, |this, cx| {
                    let id = this
                        .extension_cluster
                        .offsets
                        .borrow()
                        .get(at)
                        .map(|place| place.0.clone());
                    if let Some(id) = id {
                        this.hover_bubble(&id, &id, true, cx);
                    }
                });
                if pointed.is_err() {
                    return;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(450))
                    .await;
            }
        })
        .detach();
    }

    pub(super) fn close_cluster(&mut self, cx: &mut Context<Self>) {
        let cluster = &mut self.extension_cluster;
        if cluster.held {
            return;
        }
        cluster.over = None;
        cluster.label = None;
        cluster.risen = None;
        cluster.changes += 1;
        cx.notify();
        if !cluster.open || cluster.closing.is_some() {
            return;
        }
        // They go back first, and are gone when that is done: unless the
        // pointer has come back by then, and they are on their way out
        // again.
        let since = Instant::now();
        let after = cluster
            .opened
            .map_or(f32::MAX, |opened| opened.elapsed().as_secs_f32());
        cluster.closing = Some((since, after));
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs_f32(FOLD))
                .await;
            this.update(cx, |this, cx| {
                let cluster = &mut this.extension_cluster;
                if cluster.closing.is_some_and(|(began, _)| began == since) {
                    cluster.open = false;
                    cluster.closing = None;
                    cluster.opened = None;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    /// The pointer came onto the pinned extensions, or left them.
    pub(super) fn hover_cluster_anchor(&mut self, hovered: bool, cx: &mut Context<Self>) {
        self.extension_cluster.over_anchor = hovered;
        self.cluster_pointer_moved(cx);
    }

    fn hover_bubble(
        &mut self,
        id: &SharedString,
        name: &SharedString,
        hovered: bool,
        cx: &mut Context<Self>,
    ) {
        let cluster = &mut self.extension_cluster;
        cluster.point_at(id, hovered);
        if hovered {
            cluster.over = Some(id.clone());
            cluster.label = Some(name.clone());
        } else if cluster.over.as_ref() == Some(id) {
            cluster.over = None;
            cluster.label = None;
        }
        self.cluster_pointer_moved(cx);
    }

    /// Opens after a moment on the pinned extensions, and closes after a
    /// longer one on nothing.
    fn cluster_pointer_moved(&mut self, cx: &mut Context<Self>) {
        let cluster = &mut self.extension_cluster;
        cluster.changes += 1;
        // Going back is as good as gone: the pointer coming back onto them
        // brings them out again.
        let (changes, open) = (cluster.changes, cluster.open && cluster.closing.is_none());
        let on_it = cluster.over_anchor || cluster.over.is_some();
        cx.notify();
        if on_it == open {
            return;
        }
        let wait = if on_it { OPEN_AFTER } else { CLOSE_AFTER };
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(wait).await;
            this.update(cx, |this, cx| {
                let cluster = &mut this.extension_cluster;
                if cluster.changes != changes {
                    return;
                }
                if on_it {
                    cluster.open = true;
                    cluster.closing = None;
                    cluster.opened = Some(Instant::now());
                    cx.notify();
                } else {
                    this.close_cluster(cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// The bubbles, round the middle of the last of the pinned buttons,
    /// which are `anchor_width` wide together. Nothing when the pointer is elsewhere.
    pub(super) fn render_cluster(
        &self,
        hub_entity: &Entity<Hub>,
        anchor_width: f32,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.cluster_is_open() {
            return None;
        }
        let hub = hub_entity.read(cx);
        let tab = self.tab_for_badges(hub, cx);
        let mut bubbles: Vec<Bubble> = hub
            .extensions
            .iter()
            .filter(|extension| !hub.is_pinned(&extension.info))
            .map(|extension| Bubble {
                id: extension.id.clone().into(),
                name: extension.info.name.clone().into(),
                icon: extension.info.icon.clone(),
                badge: hub
                    .badge(&extension.id, tab)
                    .map(|badge| (SharedString::from(badge.text.clone()), badge.color)),
            })
            .collect();
        // The last one leads to the list: pinning, and Manage Extensions.
        bubbles.push(Bubble {
            id: "".into(),
            name: "All Extensions".into(),
            icon: None,
            badge: None,
        });

        // From the last pinned button's middle to the sidebar's left edge,
        // less the pill's 4 and the sidebar's 10 on the right, and room on
        // the left for half a bubble and some air.
        let reach = self.visible_sidebar_width - BUTTON_SIZE / 2. - 14. - SIZE / 2. - 10.;
        let mut elements = Vec::new();
        // The way to the list goes first. Floating, the sidebar has the
        // page's mask to itself. More than fit: the rest are in the list.
        if let Some(list) = bubbles.pop() {
            bubbles.insert(0, list);
        }
        let places = places(bubbles.len() - 1, reach, self.sidebar_inset <= 0.);
        bubbles.truncate(places.len());
        *self.extension_cluster.offsets.borrow_mut() = bubbles
            .iter()
            .zip(&places)
            .map(|(bubble, (x, y))| (bubble.id.clone(), *x, *y))
            .collect();
        // Where all this is in the window, for the holes in the page: known
        // once laid out, so the frame after.
        // And another frame after this one while they are moving: they and
        // their holes are drawn by the clock.
        let origin = self.extension_cluster.origin.clone();
        let moving = self.extension_cluster.moving(bubbles.len());
        let locate = gpui::canvas(
            move |bounds: Bounds<Pixels>, window, _| {
                let moved = origin.get() != Some(bounds.origin);
                origin.set(Some(bounds.origin));
                if moved || moving {
                    window.request_animation_frame();
                }
            },
            |_, _, _, _| {},
        )
        .absolute()
        .size_0();
        for (index, (bubble, (x, y))) in bubbles.into_iter().zip(places).enumerate() {
            let out = self.extension_cluster.out(index);
            let swell = self.extension_cluster.swell(&bubble.id);
            elements.push(self.render_bubble(hub_entity, bubble, out, swell, x, y, cx));
        }
        Some(
            gpui::deferred(
                div()
                    .absolute()
                    .left(px(anchor_width - BUTTON_SIZE / 2.))
                    .top(px(BUTTON_SIZE / 2.))
                    .size_0()
                    .child(locate)
                    .children(elements),
            )
            .into_any_element(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_bubble(
        &self,
        hub_entity: &Entity<Hub>,
        bubble: Bubble,
        out: f32,
        swell: f32,
        x: f32,
        y: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Bubble {
            id,
            name,
            icon: own,
            badge,
        } = bubble;
        let is_list = id.is_empty();
        // Its icon swells with it.
        let symbol: AnyElement = match own {
            Some(path) => img(path).size(px(20. + 1.5 * swell)).into_any_element(),
            None => {
                let name = if is_list { "dots" } else { "puzzle" };
                icon(name, rgba(colors().text_dim)).into_any_element()
            }
        };
        let press = {
            let (hub, id) = (hub_entity.clone(), id.clone());
            cx.listener(move |this, event: &gpui::ClickEvent, window, cx| {
                cx.stop_propagation();
                this.extension_cluster.held = false;
                this.close_cluster(cx);
                if is_list {
                    this.toggle_extensions_list(cx);
                    return;
                }
                // Under the address, as a pinned button's popup hangs.
                let left = (event.position().x - px(BUTTON_SIZE)).max(px(8.));
                let anchor = window.bounds().origin + point(left, px(MENU_TOP));
                let (hub, id) = (hub.clone(), id.to_string());
                // After this update, as for a pinned button.
                cx.defer(move |cx| hub.update(cx, |hub, cx| hub.press(&id, anchor, cx)));
            })
        };
        // A right click pins it: it joins the buttons the cluster hangs from.
        let pin = {
            let (hub, id) = (hub_entity.clone(), id.clone());
            move |_: &gpui::MouseDownEvent, _: &mut gpui::Window, cx: &mut gpui::App| {
                cx.stop_propagation();
                hub.update(cx, |hub, cx| {
                    let key = hub
                        .extensions
                        .iter()
                        .find(|extension| extension.id.as_str() == id.as_ref())
                        .map(|extension| extensions::folder_key(&extension.info.dir));
                    if let Some(key) = key {
                        hub.toggle_pin(&key, cx);
                    }
                });
            }
        };
        let hover = {
            let (id, name) = (id.clone(), name.clone());
            cx.listener(move |this, hovered: &bool, _, cx| {
                this.hover_bubble(&id, &name, *hovered, cx)
            })
        };
        let face = div()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            // It grows where it is as it comes out, clearing as it does:
            // nothing travels, so one over the page stays in its hole.
            .size(px(SIZE * grown(out) + SWELL * swell))
            .opacity((out * 1.6).min(1.))
            .rounded_full()
            // Under the pointer it swells into the gap round it and
            // lightens, fill and edge by the same measure, so it eases in
            // and out as one thing. No shadow: the page would cut it off
            // round the bubbles that lie on it, and not round the rest.
            .bg(rgba(lightened(face_color(), LIGHTEN * swell)))
            .border_1()
            .border_color(rgba(laid_over(face_color(), colors().stroke, 56. * swell)))
            .shadow(vec![edge_highlight()])
            .child(symbol)
            .children(badge.map(|(text, color)| bubble_badge(text, color)));
        let half = SIZE / 2. + HALO;
        div()
            .id(SharedString::from(format!("bubble-{id}")))
            .role(Role::Button)
            .aria_label(name)
            .absolute()
            .left(px(x - half))
            .top(px(y - half))
            .flex()
            .items_center()
            .justify_center()
            .size(px(half * 2.))
            .cursor_pointer()
            .occlude()
            .on_hover(hover)
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .when(!is_list, |bubble| {
                bubble.on_mouse_down(MouseButton::Right, pin)
            })
            .on_click(press)
            .child(face)
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apart(a: &(f32, f32), b: &(f32, f32)) -> f32 {
        (a.0 - b.0).hypot(a.1 - b.1)
    }

    #[test]
    fn every_gap_is_the_same() {
        let placed = places(40, 190., true);
        assert_eq!(placed.len(), MOST + 1);
        for (i, a) in placed.iter().enumerate() {
            // Each is the gap from every neighbor it has: none nearer, and
            // one at least exactly that near.
            let mut beside = 0;
            for (j, b) in placed.iter().enumerate() {
                if i == j {
                    continue;
                }
                let gap = apart(a, b) - SIZE;
                assert!(gap >= GAP - SNAP, "{a:?} and {b:?} are {gap} apart");
                beside += usize::from((gap - GAP).abs() < SNAP);
            }
            assert!(beside >= 1, "{a:?} has {beside} beside it");
            // And no nearer the pill than that.
            assert!(gap_to_pill(a.0, a.1) >= GAP - SNAP, "{a:?}");
        }
        // The row under the pill is just the gap below it, and the place
        // past its end just the gap from it.
        let under = placed
            .iter()
            .filter(|p| (gap_to_pill(p.0, p.1) - GAP).abs() < SNAP);
        assert!(under.clone().count() >= 3);
        assert!(under
            .clone()
            .any(|p| p.0 > PILL_END && p.1.abs() < PILL_HALF));
    }

    #[test]
    fn it_is_round_about_the_button() {
        // Two rings' worth.
        let placed = places(14, 190., true);
        // The first three are all round the button: past the pill's end,
        // and under it either side.
        let near: Vec<_> = placed[..3].iter().map(|p| p.0.hypot(p.1)).collect();
        assert!(near.iter().all(|far| (38. ..50.).contains(far)), "{near:?}");
        // And as wide as it is tall, give or take a bubble.
        let span = |of: fn(&(f32, f32)) -> f32| {
            let all = placed.iter().map(of);
            all.clone().fold(f32::MIN, f32::max) - all.fold(f32::MAX, f32::min)
        };
        assert!((span(|p| p.0) - span(|p| p.1)).abs() <= PITCH * 1.5);
    }

    /// The place this many rows below the button's and this many places
    /// along from the one the pill's end covers, where the button is.
    fn cell(row: i32, across: f32) -> (f32, f32) {
        let rows = PITCH * 0.866_025_4;
        let button = (
            PILL_END + GAP + SIZE / 2. - PITCH,
            PILL_HALF + GAP + SIZE / 2. - rows,
        );
        (button.0 + across * PITCH, button.1 + row as f32 * rows)
    }

    #[test]
    fn it_grows_from_the_button_outwards_and_stays_under_the_pill() {
        // The list; under the pill's end; past it; then the rest of the
        // ring round the middle, nearest the button first; then the next
        // ring, the same way.
        let order = [
            cell(1, -0.5),
            cell(1, 0.5),
            cell(0, 1.),
            cell(1, 1.5),
            cell(2, 0.),
            cell(2, 1.),
            cell(0, 2.),
            cell(2, -1.),
            cell(1, 2.5),
            cell(2, 2.),
            cell(3, 0.5),
        ];
        let placed = places(10, 190., true);
        for (at, (place, wanted)) in placed.iter().zip(&order).enumerate() {
            assert!(
                apart(place, wanted) < 0.5,
                "{at}: {place:?}, not {wanted:?}"
            );
        }
        // What reaches round the pill is the second ring's last: above the
        // pill's middle, and along under it past the list.
        let placed = places(14, 190., true);
        assert!(apart(&placed[13], &cell(-1, 1.5)) < 0.5, "{:?}", placed[13]);
        assert!(apart(&placed[14], &cell(1, -1.5)) < 0.5, "{:?}", placed[14]);
    }

    #[test]
    fn it_grows_without_gaps_or_tails() {
        let button = cell(0, 0.);
        let middle = cell(1, 0.5);
        for extensions in 2..=14 {
            let placed = places(extensions, 190., true);
            // Each has two beside it at least, the button counting as one.
            for a in &placed {
                let beside = placed.iter().chain([&button]).filter(|b| {
                    let gap = apart(a, b) - SIZE;
                    (gap - GAP).abs() < SNAP
                });
                assert!(beside.count() >= 2, "{a:?} sticks out of {extensions}");
            }
        }
        // With five, they and the button ring the middle; with fourteen,
        // a second ring is round that, less what the pill takes.
        let placed = places(5, 190., true);
        assert!(placed.iter().any(|p| apart(p, &middle) < 0.5));
        let ring = placed
            .iter()
            .filter(|p| (apart(p, &middle) - PITCH).abs() < 0.5);
        assert_eq!(ring.count(), 5);
        let placed = places(14, 190., true);
        assert!(placed.iter().all(|p| apart(p, &middle) <= 2. * PITCH + 0.5));
    }

    #[test]
    fn nothing_is_on_the_buttons_above_the_pill_or_off_the_window() {
        for extensions in [0, 1, 2, 3, 5, 8, 12, 40] {
            let placed = places(extensions, 190., true);
            assert_eq!(placed.len(), extensions.min(MOST) + 1);
            for place in &placed {
                let (x, y) = *place;
                // Above the pill only past the sidebar's end, by the gap.
                let across = (x - SIDEBAR_END).max(0.);
                let down = (y + PILL_HALF).max(0.);
                assert!(across.hypot(down) - SIZE / 2. >= GAP - SNAP, "{place:?}");
                assert!(y >= TOP && x >= -190., "{place:?}");
            }
        }
    }

    #[test]
    fn the_list_keeps_its_place_under_the_pill() {
        let list = places(0, 190., true)[0];
        assert!(list.0 < 0. && (gap_to_pill(list.0, list.1) - GAP).abs() < SNAP);
        for (extensions, over_page) in [(1, true), (3, true), (20, true), (5, false)] {
            assert_eq!(places(extensions, 190., over_page)[0], list);
        }
    }

    #[test]
    fn kept_to_the_sidebar_it_stays_off_the_page() {
        for reach in [60., 120., 190.] {
            let placed = places(40, reach, false);
            assert!(placed.len() >= 4, "{}", placed.len());
            for (i, a) in placed.iter().enumerate() {
                assert!(a.0 + SIZE / 2. <= PILL_END + 0.5, "{a:?} is on the page");
                assert!(
                    a.0 >= -reach && gap_to_pill(a.0, a.1) >= GAP - SNAP,
                    "{a:?}"
                );
                for b in &placed[i + 1..] {
                    assert!(apart(a, b) - SIZE >= GAP - SNAP, "{a:?} covers {b:?}");
                }
            }
        }
    }

    #[test]
    fn a_bubble_swells_under_the_pointer_and_settles_after() {
        let mut cluster = Cluster::default();
        let (a, b): (SharedString, SharedString) = ("a".into(), "b".into());
        assert_eq!(cluster.swell(&a), 0.);
        cluster.point_at(&a, true);
        cluster.risen.as_mut().unwrap().1 = Instant::now() - Duration::from_secs_f32(RISE / 2.);
        let half = cluster.swell(&a);
        assert!(half > 0.5 && half < 1., "{half}");
        assert!(cluster.moving(0));
        // Straight onto the next: the first settles as the second swells.
        cluster.risen.as_mut().unwrap().1 = Instant::now() - Duration::from_secs(1);
        assert_eq!(cluster.swell(&a), 1.);
        cluster.point_at(&b, true);
        assert!(cluster.swell(&a) > 0.9 && cluster.swell(&b) < 0.1);
        cluster.fallen.as_mut().unwrap().1 = Instant::now() - Duration::from_secs(1);
        assert_eq!(cluster.swell(&a), 0.);
        // Leaving one the pointer is not on changes nothing.
        cluster.point_at(&a, false);
        assert!(cluster.risen.as_ref().is_some_and(|(id, _)| *id == b));
        cluster.point_at(&b, false);
        assert!(cluster.risen.is_none() && cluster.swell(&b) > 0.9);
    }

    #[test]
    fn lightening_keeps_how_clear_a_color_is() {
        assert_eq!(lightened(0x202020e8, 0.), 0x202020e8);
        assert_eq!(lightened(0x202020e8, 1.), 0xffffffe8);
        assert_eq!(lightened(0x000000ff, 0.5), 0x808080ff);
    }

    #[test]
    fn a_bubble_is_grey_and_nothing_shows_through_it_or_its_edge() {
        let face = face_color();
        assert_eq!(face >> 24, face >> 16 & 0xff);
        assert_eq!(face >> 24, face >> 8 & 0xff);
        assert_eq!(face & 0xff, 0xff);
        assert_eq!(laid_over(0x202020ff, 0xffffff00, 0.), 0x202020ff);
        assert_eq!(laid_over(0x000000ff, 0xffffff80, 0.), 0x808080ff);
        assert_eq!(laid_over(0x000000ff, 0xffffff00, 255.), 0xffffffff);
        assert_eq!(laid_over(face, colors().stroke, 0.) & 0xff, 0xff);
    }

    #[test]
    fn bubbles_are_on_whole_points() {
        for place in places(40, 190., true) {
            assert_eq!((place.0.fract(), place.1.fract()), (0., 0.), "{place:?}");
        }
    }

    #[test]
    fn a_bubble_comes_out_smoothly_and_all_the_way() {
        assert!(ease_out(0.).abs() < 1e-5);
        assert!((ease_out(1.) - 1.).abs() < 1e-5);
        // Never back, and never past where it is going.
        let steps: Vec<f32> = (0..=20).map(|step| ease_out(step as f32 / 20.)).collect();
        assert!(steps
            .windows(2)
            .all(|pair| pair[1] >= pair[0] && pair[1] <= 1.));
        assert_eq!((grown(0.), grown(1.)), (BUD, 1.));
    }

    #[test]
    fn bubbles_come_out_in_turn_and_go_back_together() {
        let mut cluster = Cluster::default();
        // Never opened by the clock: all the way out.
        assert_eq!(cluster.out(3), 1.);
        cluster.opened = Some(Instant::now() - Duration::from_secs_f32(BLOOM / 2.));
        assert!(cluster.out(0) > cluster.out(4) && cluster.out(0) < 1.);
        assert!(cluster.moving(5));
        cluster.opened = Some(Instant::now() - Duration::from_secs(2));
        assert_eq!(cluster.out(9), 1.);
        assert!(!cluster.moving(10));
        // Going back from all the way out, each is as far as the others.
        cluster.closing = Some((Instant::now() - Duration::from_secs_f32(FOLD / 2.), 2.));
        assert!(cluster.moving(10));
        assert!(cluster.out(0) < 1. && (cluster.out(0) - cluster.out(9)).abs() < 0.05);
        // A hole is never further out than its bubble, either way.
        assert!(cluster.out_behind(0, HOLE_LAG) < cluster.out(0));
        cluster.closing = None;
        cluster.opened = Some(Instant::now() - Duration::from_secs_f32(BLOOM / 2.));
        assert!(cluster.out_behind(0, HOLE_LAG) < cluster.out(0));
        cluster.closing = Some((Instant::now() - Duration::from_secs(1), 2.));
        assert_eq!(cluster.out(0), 0.);
    }
}
