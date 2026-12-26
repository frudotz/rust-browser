//! Tabs leaving the sidebar, and things landing on it.

use gpui::{point, px, size, Bounds, Context, ExternalPaths, Pixels, Point, Size, Window};

use super::{
    links::{file_url, incoming_url},
    BrowserWindow,
};
use crate::link_drop::LinkDropArea;

/// Where the pointer ends up on a torn-off window: over the strip along its
/// top, as if the window had been picked up by it.
const GRAB: (f32, f32) = (120., 18.);

/// Whether a drag let go at `at` is outside the sidebar, or the window.
pub(super) fn leaves_sidebar(
    at: Point<Pixels>,
    sidebar_width: f32,
    viewport: Size<Pixels>,
) -> bool {
    let (x, y) = (f32::from(at.x), f32::from(at.y));
    x < 0. || x > sidebar_width || y < 0. || y > f32::from(viewport.height)
}

/// Whether a drag let go at `at` is outside the window altogether.
fn leaves_window(at: Point<Pixels>, viewport: Size<Pixels>) -> bool {
    let (x, y) = (f32::from(at.x), f32::from(at.y));
    x < 0. || y < 0. || x > f32::from(viewport.width) || y > f32::from(viewport.height)
}

/// A little window of its own makes sense for a Today tab with others left
/// behind. Pins and favorites belong to their space, and stay.
fn can_tear_off(pinned: bool, tabs_in_window: usize) -> bool {
    !pinned && tabs_in_window > 1
}

impl BrowserWindow {
    /// A tab being dragged moved to `at`: off the sidebar, it may be over a
    /// side of the page.
    pub(super) fn drag_tab_at(
        &mut self,
        dragged: u64,
        at: Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        // A sidebar that is only out for the pointer stays out for as long
        // as a tab is in hand, wherever it is taken: see `peek_on_mouse_move`.
        let sidebar_out = self.sidebar_visible();
        let over_sidebar =
            sidebar_out && !leaves_sidebar(at, self.visible_sidebar_width, window.viewport_size());
        self.note_drag_origin(dragged);
        let grab = self.tab_grab().get();
        self.follow_dragged_tab(at - grab, cx);
        self.drag_tab_over_page(dragged, at, over_sidebar, cx);
    }

    /// The mouse came up. A tab dragged over the sidebar has landed there
    /// already; let go outside the window, it leaves for one of its own.
    pub(super) fn drop_tab_at(
        &mut self,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dragged = self.dragging_tab;
        self.end_tab_drag(cx);
        let Some(id) = dragged else {
            return;
        };
        // Resting on another tab's row it splits with that tab, and over
        // the page it splits on that side of it. Only out of the window
        // does it leave for a window of its own: a tab that missed its
        // mark by a little stays where it was.
        if self.drop_tab_on_row(window, cx) || self.drop_tab_on_page(id, window, cx) {
            return;
        }
        if leaves_window(at, window.viewport_size()) {
            self.tear_off(id, at, window, cx);
        }
    }

    /// Moves a tab into a little window of its own, its page and all, the
    /// size the page was. An agent's tab stays the agent's, in a window like
    /// the one it left.
    pub(super) fn tear_off(
        &mut self,
        id: u64,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of(id) else {
            return;
        };
        let count = self.tabs().len() + self.space().favorites.len();
        if !can_tear_off(self.tabs()[index].pinned, count) {
            return;
        }
        let tab = self.tabs_mut().remove(index);
        let carried = self.carry_tab(&tab, window, cx);
        self.links.splits.leave(id);
        if let Some(webview) = &tab.webview {
            webview.read(cx).set_hidden(true);
        }
        self.leave_tab(id, window, cx);
        let here = window.bounds();
        let origin = here.origin + at - point(px(GRAB.0), px(GRAB.1));
        let display = window.display(cx).map(|display| display.id());
        if self.is_agent() {
            let bounds = Bounds::new(origin, here.size);
            self.open_window_with_tab(tab, carried, bounds, display, cx);
            return;
        }
        let sidebar = match self.show_sidebar && !self.topbar_layout() {
            true => self.visible_sidebar_width,
            false => 0.,
        };
        let page = size(
            here.size.width - px(sidebar),
            here.size.height - px(self.topbar_height()),
        );
        self.open_torn(tab, carried, Bounds::new(origin, page), display, window, cx);
    }

    /// Keeps the link drop area over the sidebar. Runs on every render. A
    /// floating sidebar is only passing, and stays out of it.
    pub(super) fn sync_link_drop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.links.link_drop.is_none() {
            let Some(handle) = window.window_handle().downcast::<BrowserWindow>() else {
                return;
            };
            let app = cx.to_async();
            self.links.link_drop = LinkDropArea::new(window, move |url| {
                let opened = app.spawn(async move |cx| {
                    handle
                        .update(cx, |this, window, cx| {
                            this.open_dropped_link(&url, window, cx)
                        })
                        .ok();
                });
                opened.detach();
            });
        }
        let width = match self.show_sidebar && !self.topbar_layout() && !self.is_page_fullscreen() {
            true => self.visible_sidebar_width,
            false => 0.,
        };
        if let Some(area) = &mut self.links.link_drop {
            area.set_width(width);
        }
    }

    /// A link dragged onto the sidebar opens as a tab. It can come from
    /// anywhere, so it is taken like any address from outside.
    fn open_dropped_link(&mut self, url: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(url) = incoming_url(url) {
            self.open_tab(url, window, cx);
        }
    }

    /// Files dragged onto the sidebar open as tabs.
    pub(super) fn open_dropped_files(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for path in paths.paths() {
            self.open_tab(file_url(path), window, cx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tab_let_go_over_the_sidebar_stays() {
        let viewport = size(px(1000.), px(800.));
        assert!(!leaves_sidebar(point(px(100.), px(400.)), 240., viewport));
    }

    #[test]
    fn a_tab_let_go_anywhere_else_leaves() {
        let viewport = size(px(1000.), px(800.));
        assert!(leaves_sidebar(point(px(500.), px(400.)), 240., viewport));
        assert!(leaves_sidebar(point(px(-30.), px(400.)), 240., viewport));
        assert!(leaves_sidebar(point(px(100.), px(900.)), 240., viewport));
    }

    #[test]
    fn only_a_tab_let_go_outside_the_window_gets_its_own() {
        let viewport = size(px(1000.), px(800.));
        assert!(!leaves_window(point(px(500.), px(400.)), viewport));
        assert!(leaves_window(point(px(-30.), px(400.)), viewport));
        assert!(leaves_window(point(px(1200.), px(400.)), viewport));
        assert!(leaves_window(point(px(100.), px(900.)), viewport));
    }

    #[test]
    fn pins_and_the_last_tab_stay_put() {
        assert!(can_tear_off(false, 2));
        assert!(!can_tear_off(true, 2));
        assert!(!can_tear_off(false, 1));
    }
}
