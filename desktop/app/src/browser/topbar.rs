//! The top bar layout: a tab strip across the top of the window with the
//! toolbar under it, in place of the sidebar.
//!
//! It is only another view of the window's tabs and spaces. Nothing here
//! owns state of its own beyond how the strip is scrolled: the tabs, pins,
//! favorites, drags, menus, shortcuts and spaces are the sidebar's, and a
//! tab dragged or clicked in the strip goes through the same methods.
//!
//! Chrome's own arrangement is the model: pinned tabs and favorites are
//! small squares at the strip's start, the others share what room is left
//! and shrink to a floor, after which the strip scrolls. On Windows the strip
//! is the caption bar, with the window's buttons at its right; on macOS the
//! traffic lights are at its left.

use gpui::{
    div, point, prelude::*, px, rgba, AnyElement, Context, DragMoveEvent, ElementId, MouseButton,
    Role, ScrollHandle, ScrollWheelEvent, SharedString, Window,
};

use super::{BrowserWindow, DraggedTab, DropSlot, Tab};
use crate::{layout::Layout, style::*};

/// The height of the tab strip. It holds the traffic lights on macOS and the
/// caption buttons on Windows.
pub(super) const STRIP_HEIGHT: f32 = 40.;
/// The height of the toolbar under it.
pub(super) const TOOLBAR_HEIGHT: f32 = 44.;
/// Everything the page is pushed down by.
pub(super) const TOPBAR_HEIGHT: f32 = STRIP_HEIGHT + TOOLBAR_HEIGHT;
/// The tab itself, within the strip.
const TAB_HEIGHT: f32 = 32.;
/// A pinned tab or a favorite: a square with the icon.
const SMALL_TAB_WIDTH: f32 = 36.;
/// The widest an ordinary tab gets, with the strip nearly empty.
const TAB_MAX_WIDTH: f32 = 220.;
/// The narrowest, with the strip crowded: after this it scrolls.
const TAB_MIN_WIDTH: f32 = 72.;
const TAB_GAP: f32 = 2.;
/// A tab this narrow or less has no room for a close button until it is
/// the one showing.
const TAB_CLOSE_ROOM: f32 = 96.;
/// The button after the last tab.
const NEW_TAB_WIDTH: f32 = 32.;
/// Space kept at the strip's right for dragging the window by.
const DRAG_ROOM: f32 = 40.;
#[cfg(target_os = "macos")]
const LIGHTS_ROOM: f32 = TRAFFIC_LIGHTS_WIDTH;

/// What the strip needs to keep: how it is scrolled, and which tab it was
/// last scrolled to, so that a tab becoming the one showing comes into view
/// without fighting the person's own scrolling.
pub(super) struct StripState {
    pub scroll: ScrollHandle,
    pub scrolled_to: std::cell::Cell<Option<u64>>,
}

impl Default for StripState {
    fn default() -> Self {
        Self {
            scroll: ScrollHandle::new(),
            scrolled_to: std::cell::Cell::new(None),
        }
    }
}

/// How the strip's room is shared out.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct TabWidths {
    /// The width of each ordinary tab.
    pub tab: f32,
    /// More tabs than fit even at the narrowest: the strip scrolls.
    pub overflowing: bool,
}

/// How wide each ordinary tab is, given the strip's `available` width, the
/// `small` tabs (pinned and favorites) that keep their own width, and how
/// many `ordinary` ones share the rest. The new-tab button is counted by
/// the caller in `available`.
pub(super) fn tab_widths(available: f32, small: usize, ordinary: usize) -> TabWidths {
    if ordinary == 0 {
        return TabWidths {
            tab: TAB_MAX_WIDTH,
            overflowing: false,
        };
    }
    let small_total = small as f32 * (SMALL_TAB_WIDTH + TAB_GAP);
    let room = (available - small_total).max(0.);
    let each = room / ordinary as f32 - TAB_GAP;
    if each < TAB_MIN_WIDTH {
        return TabWidths {
            tab: TAB_MIN_WIDTH,
            overflowing: true,
        };
    }
    TabWidths {
        tab: each.min(TAB_MAX_WIDTH),
        overflowing: false,
    }
}

/// Whether a tab being dragged from position `from` takes the place of the
/// one at `over`, given how far `across` that tab the pointer is (0 at its
/// left edge, 1 at its right).
///
/// A tab only changes places once the pointer is past the middle of the one
/// it is crossing, as in Chrome: crossing from the left it must be over the
/// right half, from the right over the left half. Otherwise the two would
/// trade places back and forth at the border between them.
pub(super) fn reorder_should_move(from: usize, over: usize, across: f32) -> bool {
    match from.cmp(&over) {
        std::cmp::Ordering::Less => across >= 0.5,
        std::cmp::Ordering::Greater => across <= 0.5,
        std::cmp::Ordering::Equal => false,
    }
}

/// How much of the strip's width the tabs have, out of the window's, with
/// room kept for what the platform puts in the strip and the controls after
/// the tabs.
pub(super) fn strip_room(window_width: f32, left_inset: f32, right_inset: f32) -> f32 {
    (window_width - left_inset - right_inset - NEW_TAB_WIDTH - DRAG_ROOM).max(0.)
}

/// The scroll offset after a wheel turn of `delta`, sideways (negative) from
/// `offset` and kept within the strip: `max` is how far it can scroll.
pub(super) fn scrolled(offset: f32, delta: f32, max: f32) -> f32 {
    (offset + delta).clamp(-max.max(0.), 0.)
}

/// How many rows a tab's right-click menu has, to know how tall it is. The
/// conditions are those of `render_tab_menu`.
pub(super) fn tab_menu_rows(
    favorite: bool,
    pinned: bool,
    loaded: bool,
    can_split: bool,
    split: bool,
    in_folder: bool,
) -> usize {
    // Duplicate, pin or unpin, and close or remove are always there.
    let mut rows = 3;
    rows += (pinned && loaded) as usize;
    // Rename and Add to Favorites.
    rows += 2 * (!favorite) as usize;
    rows += can_split as usize;
    rows += split as usize;
    rows += (pinned && !favorite) as usize;
    rows += in_folder as usize;
    rows
}

/// How tall a menu of `rows` is: each row's height, the separator, and the
/// surface's padding.
pub(super) fn tab_menu_height(rows: usize) -> f32 {
    rows as f32 * 30. + 9. + 8.
}

impl BrowserWindow {
    /// Whether the window is in the top bar layout. An agent's window and a
    /// first run have no tabs to show, and keep their own.
    pub(super) fn topbar_layout(&self) -> bool {
        crate::layout::current() == Layout::Topbar && !self.has_no_sidebar()
    }

    /// How far the page is pushed down by the strip and toolbar: nothing
    /// in the sidebar layout, or while a page has the whole window.
    pub(super) fn topbar_height(&self) -> f32 {
        if self.topbar_layout() && !self.is_page_fullscreen() {
            TOPBAR_HEIGHT
        } else {
            0.
        }
    }

    /// Brings the tab showing into view when it changes.
    fn scroll_strip_to_active(&self, order: &[u64]) {
        let active = self.active;
        if self.topbar.scrolled_to.get() == active {
            return;
        }
        self.topbar.scrolled_to.set(active);
        if let Some(index) = active.and_then(|id| order.iter().position(|tab| *tab == id)) {
            self.topbar.scroll.scroll_to_item(index);
        }
    }

    /// The strip and the toolbar.
    pub(super) fn render_topbar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let fullscreen = window.is_fullscreen();
        let width = f32::from(window.viewport_size().width);
        div()
            .absolute()
            .top_0()
            .left_0()
            .w_full()
            .h(px(TOPBAR_HEIGHT))
            .flex()
            .flex_col()
            .child(self.render_tab_strip(width, fullscreen, window, cx))
            .child(self.render_toolbar(cx))
            .children(self.render_tab_menu(cx))
            .into_any_element()
    }

    /// The tabs in the order they show: favorites, pinned tabs, the rest.
    fn strip_tabs(&self) -> Vec<&Tab> {
        self.space()
            .favorites
            .iter()
            .chain(self.tabs().iter())
            .collect()
    }

    fn render_tab_strip(
        &self,
        window_width: f32,
        fullscreen: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tabs = self.strip_tabs();
        let order: Vec<u64> = tabs.iter().map(|tab| tab.id).collect();
        self.scroll_strip_to_active(&order);

        #[cfg(target_os = "macos")]
        let left_inset = if fullscreen { 8. } else { LIGHTS_ROOM };
        #[cfg(not(target_os = "macos"))]
        let left_inset = {
            let _ = fullscreen;
            8.
        };
        #[cfg(target_os = "windows")]
        let right_inset = 3. * crate::window_chrome::WINDOWS_CAPTION_BUTTON_WIDTH;
        #[cfg(not(target_os = "windows"))]
        let right_inset = 8.;

        let small = tabs
            .iter()
            .filter(|tab| tab.pinned || self.favorite_index(tab.id).is_some())
            .count();
        let widths = tab_widths(
            strip_room(window_width, left_inset, right_inset),
            small,
            tabs.len() - small,
        );

        let row = div()
            .id("topbar-tabs")
            .role(Role::TabList)
            .aria_label("Tabs")
            .flex()
            .items_center()
            .gap(px(TAB_GAP))
            .h_full()
            .min_w_0()
            .overflow_x_scroll()
            .track_scroll(&self.topbar.scroll)
            // The wheel turns the strip sideways, as it does in Chrome.
            .on_scroll_wheel(cx.listener(|this, event: &ScrollWheelEvent, _, cx| {
                let delta = event.delta.pixel_delta(px(20.));
                if delta.x != px(0.) || delta.y == px(0.) {
                    return;
                }
                let offset = this.topbar.scroll.offset();
                let max = f32::from(this.topbar.scroll.max_offset().x);
                let x = scrolled(f32::from(offset.x), f32::from(delta.y), max);
                this.topbar.scroll.set_offset(point(px(x), offset.y));
                cx.stop_propagation();
                cx.notify();
            }))
            .children(
                tabs.iter()
                    .map(|tab| self.render_strip_tab(tab, widths.tab, cx)),
            );

        let new_tab = div()
            .id("topbar-new-tab")
            .role(Role::Button)
            .aria_label("New Tab")
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .size(px(NEW_TAB_WIDTH))
            .rounded(px(8.))
            .cursor_pointer()
            .hover(|style| style.bg(rgba(colors().glass_hover)))
            .active(|style| style.bg(rgba(colors().glass_active)))
            .when(cfg!(target_os = "windows"), |button| button.occlude())
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(|this, _, window, cx| this.open_command_bar(true, window, cx)))
            .child(icon("plus", rgba(colors().text_dim)));

        // What is left of the strip: dragging it moves the window, and a
        // tab dropped on it goes to the end.
        let spare = Self::strip_drop_zone(
            div()
                .flex_1()
                .h_full()
                .min_w(px(DRAG_ROOM))
                .when(cfg!(target_os = "windows"), |spare| {
                    spare.window_control_area(gpui::WindowControlArea::Drag)
                })
                .on_mouse_down(MouseButton::Left, window_drag_handle),
            DropSlot::TodayEnd,
            cx,
        );

        let strip = div()
            .flex()
            .flex_shrink_0()
            .items_center()
            .w_full()
            .h(px(STRIP_HEIGHT))
            .gap(px(TAB_GAP))
            .when(cfg!(target_os = "windows"), |strip| {
                strip.window_control_area(gpui::WindowControlArea::Drag)
            })
            // Before the tabs: the traffic lights' place, which drags the
            // window. The tabs themselves must not, or dragging one would
            // move the window.
            .child(
                div()
                    .flex_shrink_0()
                    .w(px(left_inset))
                    .h_full()
                    .on_mouse_down(MouseButton::Left, window_drag_handle),
            )
            .child(row)
            .child(new_tab)
            .child(spare);
        // Windows' own buttons, which a fullscreen window has no use for.
        #[cfg(target_os = "windows")]
        let strip = strip.when(!fullscreen, |strip| {
            strip.child(crate::window_chrome::windows_caption_buttons(window))
        });
        #[cfg(not(target_os = "windows"))]
        let _ = window;
        strip.into_any_element()
    }

    /// A tab in the strip.
    fn render_strip_tab(
        &self,
        tab: &Tab,
        ordinary_width: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = tab.id;
        let favorite = self.favorite_index(id).is_some();
        let small = tab.pinned || favorite;
        let width = if small {
            SMALL_TAB_WIDTH
        } else {
            ordinary_width
        };
        let selected = self.shows_tab(id);
        let loaded = tab.webview.is_some();
        let group = SharedString::from(format!("strip-tab-{id}"));
        let label_color = if selected {
            rgba(colors().text)
        } else if loaded || !tab.pinned {
            rgba(colors().text_dim)
        } else {
            rgba(colors().text_faint)
        };
        let dragged = DraggedTab {
            id,
            title: SharedString::from(tab.label(cx)),
            icon: tab.icon,
            favicon: tab.favicon.clone(),
            ground: self.space().theme.tint().0,
            joining: self.tab_joining(),
        };
        let slot = if favorite {
            DropSlot::Favorite(id)
        } else {
            DropSlot::Tab(id)
        };
        let face = match tab.webview.as_ref() {
            Some(page) if page.read(cx).is_loading() => {
                Self::render_loading_mark(id, label_color.into())
            }
            _ => Self::render_tab_icon(tab, label_color.into()),
        };
        // The close button takes room only where there is some, or on the
        // tab showing.
        let closable = !small && (selected || width >= TAB_CLOSE_ROOM);
        let tab_el = if selected {
            glass(div())
        } else {
            div().border_1().border_color(gpui::transparent_black())
        };
        let tab_el = Self::strip_drop_zone(tab_el, slot, cx);
        tab_el
            .id(ElementId::NamedInteger("strip-tab".into(), id))
            .role(Role::Tab)
            .aria_label(self.tab_accessible_label(tab, cx))
            .aria_selected(selected)
            .group(group.clone())
            .on_drag(dragged, {
                let held = self.tab_grab();
                move |dragged, grab, _, cx| {
                    held.set(grab);
                    cx.new(|_| dragged.clone())
                }
            })
            .when(self.dragging_tab == Some(id), |tab| tab.opacity(0.35))
            .relative()
            .flex()
            .flex_shrink_0()
            .items_center()
            .when(small, |tab| tab.justify_center())
            .gap_2()
            .w(px(width))
            .h(px(TAB_HEIGHT))
            .when(!small, |tab| tab.pl_2().pr(px(2.)))
            .rounded(px(8.))
            .text_sm()
            .text_color(label_color)
            // Over the caption, a tab is a click and not a window drag.
            .when(cfg!(target_os = "windows"), |tab| tab.occlude())
            .when(!selected, |tab| {
                tab.cursor_pointer()
                    .hover(|style| style.bg(rgba(colors().glass)))
                    .active(|style| style.bg(rgba(colors().glass_hover)))
            })
            .on_click(
                cx.listener(move |this, event: &gpui::ClickEvent, window, cx| {
                    if this.is_renaming_tab(id) {
                        return;
                    }
                    if event.click_count() == 2 && !favorite {
                        this.start_tab_rename(id, window, cx);
                    } else {
                        this.activate(id, window, cx);
                    }
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event, _, cx| this.open_tab_menu(id, event, cx)),
            )
            .when(self.tab_menu_is_on(id), |tab| {
                tab.bg(rgba(colors().glass_hover))
            })
            .child(
                div()
                    .when(tab.webview.is_none() && small, |face| face.opacity(0.6))
                    .child(face),
            )
            .when(!small, |tab_el| {
                tab_el
                    .child(self.render_tab_label(tab, cx))
                    .children(self.render_request_mark(tab, cx))
                    .children(Self::render_call_indicator(tab, cx))
                    .children(self.render_crash_mark(tab, cx))
                    .children(self.render_unread_badge(tab, cx))
                    .children(self.render_audio_button(tab, cx))
            })
            // A pinned tab or favorite is only its icon: the unread count
            // sits in its corner.
            .when(small, |tab_el| {
                tab_el.children(
                    self.render_request_mark(tab, cx)
                        .map(|mark| div().absolute().top(px(3.)).right(px(3.)).child(mark))
                        .or_else(|| {
                            self.render_unread_badge(tab, cx).map(|badge| {
                                div().absolute().top(px(1.)).right(px(1.)).child(badge)
                            })
                        }),
                )
            })
            .when(closable, |tab_el| {
                tab_el.child(
                    div()
                        .when(!selected, |close| {
                            close
                                .invisible()
                                .group_hover(group, |style| style.visible())
                        })
                        .child(
                            self.tab_button(
                                ElementId::NamedInteger("strip-close-tab".into(), id),
                                "x",
                                cx,
                                move |this, window, cx| this.close_tab(id, window, cx),
                            )
                            .aria_label("Close Tab"),
                        ),
                )
            })
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                if *hovered {
                    this.hovered_tab = Some(id);
                } else if this.hovered_tab == Some(id) {
                    this.hovered_tab = None;
                }
                cx.notify();
            }))
            .into_any_element()
    }

    /// Makes an element in the strip a place a dragged tab can be dropped:
    /// held over a tab's far half, it takes that tab's place.
    fn strip_drop_zone<E: InteractiveElement>(
        element: E,
        slot: DropSlot,
        cx: &mut Context<Self>,
    ) -> E {
        element
            .on_drag_move(
                cx.listener(move |this, event: &DragMoveEvent<DraggedTab>, _, cx| {
                    let (at, row) = (event.event.position, event.bounds);
                    if !row.contains(&at) {
                        return;
                    }
                    let dragged = event.drag(cx).id;
                    let across = f32::from(at.x - row.left()) / f32::from(row.size.width).max(1.);
                    let moves = match slot {
                        DropSlot::Tab(target) if target == dragged => false,
                        DropSlot::Tab(target) => {
                            match this.index_of(dragged).zip(this.index_of(target)) {
                                Some((from, over)) => reorder_should_move(from, over, across),
                                // From another list: it takes the place.
                                None => true,
                            }
                        }
                        DropSlot::Favorite(target) if target == dragged => false,
                        DropSlot::Favorite(target) => {
                            match this
                                .favorite_index(dragged)
                                .zip(this.favorite_index(target))
                            {
                                Some((from, over)) => reorder_should_move(from, over, across),
                                None => true,
                            }
                        }
                        _ => true,
                    };
                    if moves {
                        this.drag_tab_over(dragged, slot, cx);
                    }
                }),
            )
            .on_drop(cx.listener(|this, _: &DraggedTab, _, cx| this.end_tab_drag(cx)))
    }

    /// The row under the strip: navigation, the address, and the buttons.
    fn render_toolbar(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .flex_shrink_0()
            .items_center()
            .gap(px(6.))
            .w_full()
            .h(px(TOOLBAR_HEIGHT))
            .px(px(8.))
            .on_mouse_down(MouseButton::Left, window_drag_handle)
            .child(self.render_nav_buttons(cx))
            // The address takes what the rest leave. Its own width comes
            // from the column it sits in.
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(self.render_address_bar(cx)),
            )
            .child(self.render_space_chooser(cx))
            .child(
                self.icon_button("topbar-downloads", "download", true, cx, |_, window, cx| {
                    window.dispatch_action(Box::new(crate::actions::ShowDownloads), cx)
                })
                .aria_label("Downloads"),
            )
            .child(
                self.icon_button("topbar-history", "history", true, cx, |_, window, cx| {
                    window.dispatch_action(Box::new(crate::actions::ShowHistory), cx)
                })
                .aria_label("History"),
            )
            .child(
                self.icon_button("topbar-settings", "settings", true, cx, |_, window, cx| {
                    window.dispatch_action(Box::new(crate::actions::ShowSettings), cx)
                })
                .aria_label("Settings"),
            )
            .into_any_element()
    }

    /// The spaces, compactly: an icon for each, the one showing lit, and a
    /// button to add one. A tab dropped on a space's icon moves there, and
    /// a right-click edits the space.
    fn render_space_chooser(&self, cx: &mut Context<Self>) -> AnyElement {
        let spaces =
            self.spaces.iter().enumerate().map(|(index, space)| {
                let selected = index == self.current;
                let name = if space.name.is_empty() {
                    SharedString::from(format!("Space {}", index + 1))
                } else {
                    SharedString::from(space.name.clone())
                };
                div()
                    .id(ElementId::NamedInteger("topbar-space".into(), index as u64))
                    .role(Role::Tab)
                    .aria_label(name)
                    .aria_selected(selected)
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .justify_center()
                    .size(px(super::SPACE_ICON))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .when(cfg!(target_os = "windows"), |space| space.occlude())
                    .when(selected, |space| space.bg(rgba(colors().glass_active)))
                    .hover(|style| style.bg(rgba(colors().glass_hover)))
                    .drag_over::<DraggedTab>(|style, _, _, _| style.bg(rgba(colors().glass_active)))
                    .on_drop(cx.listener(move |this, dragged: &DraggedTab, window, cx| {
                        this.end_tab_drag(cx);
                        this.move_tab_to_space(dragged.id, index, window, cx);
                    }))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.enter_space(index, None, window, cx)
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.enter_space(index, None, window, cx);
                            this.open_space_editor(window, cx);
                        }),
                    )
                    .child(Self::render_space_icon(space, selected))
            });
        div()
            .id("topbar-spaces")
            .role(Role::TabList)
            .aria_label("Spaces")
            .flex()
            .flex_shrink_0()
            .items_center()
            .gap(px(super::SPACE_ICON_GAP))
            .children(spaces)
            .child(
                self.icon_button("topbar-new-space", "plus", true, cx, |this, window, cx| {
                    this.new_space(window, cx)
                })
                .aria_label("New Space"),
            )
            .into_any_element()
    }

    /// Where the right-click menu of a tab is in the window, so the page has
    /// a hole cut where it hangs over it. A windowed page would cover it.
    pub(super) fn topbar_menu_spot(&self) -> Option<(gpui::Bounds<gpui::Pixels>, gpui::Pixels)> {
        if !self.topbar_layout() {
            return None;
        }
        let (id, position) = self.tab_menu?;
        let tab = self.all_tabs().find(|tab| tab.id == id)?;
        let favorite = self.favorite_index(id).is_some();
        let split = self.links.splits.partner(id).is_some();
        let can_split = !favorite && !split && self.active.is_some_and(|active| active != id);
        let rows = tab_menu_rows(
            favorite,
            tab.pinned,
            tab.webview.is_some(),
            can_split,
            split,
            tab.folder.is_some(),
        );
        let left = f32::from(position.x)
            .min(self.topbar_width - super::TAB_MENU_WIDTH - 6.)
            .max(6.);
        let bounds = gpui::Bounds::new(
            point(px(left), position.y),
            gpui::size(px(super::TAB_MENU_WIDTH), px(tab_menu_height(rows))),
        );
        Some((bounds, px(10.)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_roomy_strip_gives_tabs_their_widest() {
        let widths = tab_widths(1200., 0, 3);
        assert_eq!(widths.tab, TAB_MAX_WIDTH);
        assert!(!widths.overflowing);
    }

    #[test]
    fn a_crowded_strip_shares_its_room_equally() {
        // 10 tabs in 1000px: each its share, less the gap.
        let widths = tab_widths(1000., 0, 10);
        assert!((widths.tab - (1000. / 10. - TAB_GAP)).abs() < 1e-3);
        assert!(!widths.overflowing);
        // And all of them fit.
        let used = 10. * (widths.tab + TAB_GAP);
        assert!(used <= 1000. + 1e-3);
    }

    #[test]
    fn pinned_tabs_keep_their_size_and_take_their_room_first() {
        let with_pins = tab_widths(1000., 4, 8);
        let without = tab_widths(1000., 0, 8);
        assert!(with_pins.tab < without.tab);
        let used = 4. * (SMALL_TAB_WIDTH + TAB_GAP) + 8. * (with_pins.tab + TAB_GAP);
        assert!((used - 1000.).abs() < 1e-2, "{used}");
    }

    #[test]
    fn past_the_floor_the_strip_scrolls() {
        let widths = tab_widths(400., 0, 30);
        assert_eq!(widths.tab, TAB_MIN_WIDTH);
        assert!(widths.overflowing);
        // Pins alone fill a narrow strip: the rest scroll at the floor.
        let crowded = tab_widths(100., 6, 1);
        assert_eq!(crowded.tab, TAB_MIN_WIDTH);
        assert!(crowded.overflowing);
    }

    #[test]
    fn no_ordinary_tabs_is_nothing_to_share() {
        assert_eq!(
            tab_widths(500., 3, 0),
            TabWidths {
                tab: TAB_MAX_WIDTH,
                overflowing: false
            }
        );
        assert!(!tab_widths(0., 0, 0).overflowing);
    }

    #[test]
    fn a_tab_crosses_another_only_past_its_middle() {
        // Moving right: over the near half stays, past the middle swaps.
        assert!(!reorder_should_move(0, 1, 0.2));
        assert!(!reorder_should_move(0, 1, 0.49));
        assert!(reorder_should_move(0, 1, 0.5));
        assert!(reorder_should_move(0, 3, 0.9));
        // Moving left: the mirror image.
        assert!(!reorder_should_move(3, 2, 0.8));
        assert!(reorder_should_move(3, 2, 0.5));
        assert!(reorder_should_move(3, 2, 0.1));
        // Over itself: nothing.
        assert!(!reorder_should_move(2, 2, 0.5));
    }

    #[test]
    fn two_tabs_do_not_trade_back_and_forth_at_their_border() {
        // After 0 and 1 swap, the dragged tab is at 1 over the other at 0,
        // with the pointer where it was: at the far half of the old tab,
        // which is now the near half of the new position.
        assert!(reorder_should_move(0, 1, 0.6));
        // The pointer just past the middle is now at 0.4 of the tab it
        // crossed, from the other side: that does not swap it back.
        assert!(!reorder_should_move(1, 0, 0.6));
    }

    #[test]
    fn the_strips_room_leaves_the_platforms_share() {
        let room = strip_room(1000., 84., 8.);
        assert_eq!(room, 1000. - 84. - 8. - NEW_TAB_WIDTH - DRAG_ROOM);
        assert_eq!(strip_room(50., 84., 8.), 0.);
    }

    #[test]
    fn the_wheel_scrolls_the_strip_within_its_ends() {
        // Scrolled left by 10, wheel down 25 moves right 25 more.
        assert_eq!(scrolled(-10., -25., 200.), -35.);
        // Never past the start or the end.
        assert_eq!(scrolled(-10., 50., 200.), 0.);
        assert_eq!(scrolled(-190., -50., 200.), -200.);
        // Nothing to scroll.
        assert_eq!(scrolled(0., -30., 0.), 0.);
    }

    #[test]
    fn the_menus_height_follows_its_rows() {
        assert_eq!(tab_menu_rows(false, false, false, false, false, false), 5);
        // A pinned, loaded tab in a folder, that can split.
        assert_eq!(tab_menu_rows(false, true, true, true, false, true), 9);
        // A favorite has no name to edit.
        assert_eq!(tab_menu_rows(true, false, true, false, false, false), 3);
        assert!(tab_menu_height(9) > tab_menu_height(5));
    }

    #[test]
    fn the_strip_and_the_toolbar_stack() {
        assert_eq!(TOPBAR_HEIGHT, STRIP_HEIGHT + TOOLBAR_HEIGHT);
        // A tab fits the strip with room above and below.
        assert!(TAB_HEIGHT < STRIP_HEIGHT);
        assert!(SMALL_TAB_WIDTH < TAB_MIN_WIDTH);
    }
}
