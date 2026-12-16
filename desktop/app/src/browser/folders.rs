//! Folders among a space's pinned tabs.
//!
//! `Space.tabs` stays one flat list with pinned tabs first, because nearly
//! everything counts on that. A folder is a name in `Space.folders` and a
//! `folder` id on the tabs in it. Where a folder sits follows from its first
//! tab, so there is no second order to keep in step with the first, and code
//! that knows nothing of folders cannot put the two out of step. The one thing
//! this gives up: a folder with nothing in it waits at the end of the folder
//! it is in, until something goes in it.
//!
//! The tree itself is [`Tree`], plain data with no gpui in it.

use std::collections::HashMap;

use gpui::{
    div, point, prelude::*, px, rgba, AnyElement, Context, ElementId, KeyDownEvent, MouseDownEvent,
    Render, Role, SharedString, Window,
};

use super::{menu_item, BrowserWindow, DropSlot, EditOutcome, LineEdit, Space, TAB_MENU_WIDTH};
use crate::{prefs::SavedFolder, style::*};

/// How much deeper each level of folders is drawn.
const FOLDER_INDENT: f32 = 16.;
/// What a new folder is called until it is renamed.
const NEW_FOLDER: &str = "New folder";

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Folder {
    pub id: u64,
    /// The folder it is in. `None` is the top of the pinned tabs.
    pub parent: Option<u64>,
    pub name: String,
    pub collapsed: bool,
}

/// A pinned tab, as far as the tree cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pin {
    pub id: u64,
    pub folder: Option<u64>,
}

/// Somewhere to put a pin or a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// The end of a folder.
    Into(u64),
    /// Just before a pin, in whichever folder that pin is.
    Before(u64),
    /// The top of the pinned tabs, outside every folder.
    Start,
    /// The bottom of the pinned tabs, outside every folder.
    End,
}

/// A line in the sidebar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Row {
    Folder { id: u64, depth: usize },
    Pin { id: u64, depth: usize },
}

/// A space's pins and folders. `pins` is in sidebar order once settled.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Tree {
    pub pins: Vec<Pin>,
    pub folders: Vec<Folder>,
}

impl Tree {
    pub fn new(pins: Vec<Pin>, folders: Vec<Folder>) -> Self {
        let mut tree = Self { pins, folders };
        tree.settle();
        tree
    }

    fn folder(&self, id: u64) -> Option<&Folder> {
        self.folders.iter().find(|folder| folder.id == id)
    }

    fn parent_of(&self, id: u64) -> Option<u64> {
        self.folder(id).and_then(|folder| folder.parent)
    }

    /// `folder` and every folder around it, innermost first.
    fn chain(&self, folder: Option<u64>) -> Vec<u64> {
        std::iter::successors(folder, |id| self.parent_of(*id)).collect()
    }

    fn is_inside(&self, folder: Option<u64>, ancestor: u64) -> bool {
        self.chain(folder).contains(&ancestor)
    }

    /// Makes sense of folders and pins that point at nothing, or a folder
    /// inside itself, by moving them to the top level. A damaged file costs
    /// the nesting, never a tab.
    fn heal(&mut self) {
        for index in 0..self.folders.len() {
            let id = self.folders[index].id;
            let mut above = self.folders[index].parent;
            for _ in 0..=self.folders.len() {
                let Some(parent) = above else { break };
                if parent == id || self.folder(parent).is_none() {
                    self.folders[index].parent = None;
                    break;
                }
                above = self.parent_of(parent);
            }
            if above.is_some() {
                self.folders[index].parent = None;
            }
        }
        for index in 0..self.pins.len() {
            if self.pins[index]
                .folder
                .is_some_and(|folder| self.folder(folder).is_none())
            {
                self.pins[index].folder = None;
            }
        }
    }

    /// Lists a level of the tree, depth first, each row with whether a
    /// collapsed folder hides it.
    fn walk(&self, parent: Option<u64>, depth: usize, hidden: bool, rows: &mut Vec<(Row, bool)>) {
        let mut seen = Vec::new();
        for pin in &self.pins {
            if pin.folder == parent {
                rows.push((Row::Pin { id: pin.id, depth }, hidden));
                continue;
            }
            // Nested here, through whichever folder of this level leads to it.
            let chain = self.chain(pin.folder);
            let child = chain
                .iter()
                .copied()
                .find(|id| self.parent_of(*id) == parent);
            if let Some(child) = child.filter(|child| !seen.contains(child)) {
                seen.push(child);
                self.walk_folder(child, depth, hidden, rows);
            }
        }
        for folder in &self.folders {
            if folder.parent == parent && !seen.contains(&folder.id) {
                self.walk_folder(folder.id, depth, hidden, rows);
            }
        }
    }

    fn walk_folder(&self, id: u64, depth: usize, hidden: bool, rows: &mut Vec<(Row, bool)>) {
        let collapsed = self.folder(id).is_some_and(|folder| folder.collapsed);
        rows.push((Row::Folder { id, depth }, hidden));
        self.walk(Some(id), depth + 1, hidden || collapsed, rows);
    }

    /// Puts `pins` in sidebar order, after anything that may have upset it.
    pub fn settle(&mut self) {
        self.heal();
        let mut rows = Vec::new();
        self.walk(None, 0, false, &mut rows);
        let rank: HashMap<u64, usize> = rows
            .iter()
            .filter_map(|(row, _)| match row {
                Row::Pin { id, .. } => Some(*id),
                Row::Folder { .. } => None,
            })
            .enumerate()
            .map(|(rank, id)| (id, rank))
            .collect();
        self.pins.sort_by_key(|pin| rank.get(&pin.id).copied());
    }

    /// The rows the sidebar shows. A pin `keep` picks stays in sight inside a
    /// collapsed folder, and so do the folders around it. With the whole
    /// pinned section `folded`, only those pins show, without their folders.
    pub fn rows(&self, keep: impl Fn(u64) -> bool, folded: bool) -> Vec<Row> {
        if folded {
            let kept = self.pins.iter().filter(|pin| keep(pin.id));
            return kept
                .map(|pin| Row::Pin {
                    id: pin.id,
                    depth: 0,
                })
                .collect();
        }
        let open: Vec<u64> = self
            .pins
            .iter()
            .filter(|pin| keep(pin.id))
            .flat_map(|pin| self.chain(pin.folder))
            .collect();
        let mut rows = Vec::new();
        self.walk(None, 0, false, &mut rows);
        rows.into_iter()
            .filter(|(row, hidden)| {
                !hidden
                    || match row {
                        Row::Pin { id, .. } => keep(*id),
                        Row::Folder { id, .. } => open.contains(id),
                    }
            })
            .map(|(row, _)| row)
            .collect()
    }

    /// The pins showing, in sidebar order: what Cmd-1 through Cmd-9 count.
    pub fn flatten(&self, keep: impl Fn(u64) -> bool, folded: bool) -> Vec<u64> {
        let rows = self.rows(keep, folded);
        rows.into_iter()
            .filter_map(|row| match row {
                Row::Pin { id, .. } => Some(id),
                Row::Folder { .. } => None,
            })
            .collect()
    }

    /// Adds a folder. `around` puts a pin in it, the folder taking the place
    /// the pin had.
    pub fn insert_folder(&mut self, mut folder: Folder, around: Option<u64>) {
        if let Some(pin) = self.pins.iter_mut().find(|pin| Some(pin.id) == around) {
            folder.parent = pin.folder;
            pin.folder = Some(folder.id);
        }
        self.folders.push(folder);
        self.settle();
    }

    /// Takes a folder away. What was in it stays, one level up.
    pub fn remove_folder(&mut self, id: u64) {
        let Some(index) = self.folders.iter().position(|folder| folder.id == id) else {
            return;
        };
        let parent = self.folders.remove(index).parent;
        for pin in self.pins.iter_mut().filter(|pin| pin.folder == Some(id)) {
            pin.folder = parent;
        }
        for folder in self.folders.iter_mut().filter(|f| f.parent == Some(id)) {
            folder.parent = parent;
        }
        self.settle();
    }

    pub fn move_pin(&mut self, id: u64, place: Place) {
        if place == Place::Before(id) {
            return;
        }
        let Some(from) = self.pins.iter().position(|pin| pin.id == id) else {
            return;
        };
        let mut pin = self.pins.remove(from);
        let to = match place {
            // Last of all: settling gathers it into the folder, at its end.
            Place::Into(folder) => {
                pin.folder = Some(folder);
                self.pins.len()
            }
            Place::Before(target) => match self.pins.iter().position(|pin| pin.id == target) {
                Some(index) => {
                    pin.folder = self.pins[index].folder;
                    index
                }
                None => from.min(self.pins.len()),
            },
            Place::Start => {
                pin.folder = None;
                0
            }
            Place::End => {
                pin.folder = None;
                self.pins.len()
            }
        };
        self.pins.insert(to, pin);
        self.settle();
    }

    /// Moves a folder and everything in it. Says no to a place inside itself.
    pub fn move_folder(&mut self, id: u64, place: Place) -> bool {
        let target = |target: u64| self.pins.iter().find(|pin| pin.id == target);
        let parent = match place {
            Place::Into(folder) => Some(folder),
            Place::Before(pin) => match target(pin) {
                Some(pin) => pin.folder,
                None => return false,
            },
            Place::Start | Place::End => None,
        };
        if self.folder(id).is_none() || self.is_inside(parent, id) {
            return false;
        }
        let (block, mut rest): (Vec<Pin>, Vec<Pin>) = self
            .pins
            .iter()
            .partition(|pin| self.is_inside(pin.folder, id));
        let to = match place {
            Place::Before(pin) => rest
                .iter()
                .position(|other| other.id == pin)
                .unwrap_or(rest.len()),
            Place::Start => 0,
            Place::Into(_) | Place::End => rest.len(),
        };
        rest.splice(to..to, block);
        self.pins = rest;
        if let Some(folder) = self.folders.iter_mut().find(|folder| folder.id == id) {
            folder.parent = parent;
        }
        self.settle();
        true
    }
}

impl Space {
    pub(super) fn tree(&self) -> Tree {
        let pins = self.tabs.iter().filter(|tab| tab.pinned).map(|tab| Pin {
            id: tab.id,
            folder: tab.folder,
        });
        Tree::new(pins.collect(), self.folders.clone())
    }

    pub(super) fn saved_folders(&self) -> Vec<SavedFolder> {
        self.folders
            .iter()
            .map(|folder| SavedFolder {
                id: folder.id,
                parent: folder.parent,
                name: folder.name.clone(),
                collapsed: folder.collapsed,
            })
            .collect()
    }

    /// Takes on a changed tree. Only the pinned tabs' order moves.
    pub(super) fn set_tree(&mut self, tree: Tree) {
        let count = self.pinned_count();
        let pins: HashMap<u64, (usize, Option<u64>)> = tree
            .pins
            .iter()
            .enumerate()
            .map(|(rank, pin)| (pin.id, (rank, pin.folder)))
            .collect();
        let pinned = &mut self.tabs[..count];
        pinned.sort_by_key(|tab| pins.get(&tab.id).map(|pin| pin.0));
        for tab in pinned {
            tab.folder = pins.get(&tab.id).and_then(|pin| pin.1);
        }
        self.folders = tree.folders;
    }
}

/// A folder being dragged in the sidebar, and the preview that follows the
/// pointer.
#[derive(Clone)]
pub(super) struct DraggedFolder {
    id: u64,
    name: SharedString,
}

impl DraggedFolder {
    pub(super) fn id(&self) -> u64 {
        self.id
    }
}

impl Render for DraggedFolder {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        floating_glass()
            .flex()
            .items_center()
            .gap_2()
            .w(px(220.))
            .h(px(34.))
            .px_2()
            .rounded(px(10.))
            .text_sm()
            .text_color(rgba(colors().text))
            .child(icon("folder", rgba(colors().text)))
            .child(div().flex_1().min_w_0().truncate().child(self.name.clone()))
    }
}

/// A space's folders as they are kept between launches.
pub(super) fn saved_folders(saved: &[SavedFolder]) -> Vec<Folder> {
    saved
        .iter()
        .map(|folder| Folder {
            id: folder.id,
            parent: folder.parent,
            name: folder.name.clone(),
            collapsed: folder.collapsed,
        })
        .collect()
}

/// Brings a file's folders into `here`, and says which folder each of the
/// file's ids became. One already here, by id or by name under the same
/// parent, is used as it is. A folder whose parent never turns up, as in a
/// damaged file, goes at the top.
fn merge_folders(
    here: &mut Vec<Folder>,
    saved: &[SavedFolder],
    mut new_id: impl FnMut() -> u64,
) -> HashMap<u64, u64> {
    let mut merged = HashMap::new();
    let mut waiting: Vec<&SavedFolder> = saved.iter().collect();
    while !waiting.is_empty() {
        let (ready, later): (Vec<_>, Vec<_>) = waiting.iter().copied().partition(|folder| {
            folder
                .parent
                .is_none_or(|parent| merged.contains_key(&parent))
        });
        // Nothing can move on, so what is left has no parent to wait for.
        let stuck = ready.is_empty();
        let (ready, later) = if stuck {
            (later, ready)
        } else {
            (ready, later)
        };
        for folder in ready {
            let parent = folder.parent.and_then(|id| merged.get(&id).copied());
            let same = |other: &&Folder| other.name == folder.name;
            let found = here
                .iter()
                .filter(same)
                .find(|other| other.id == folder.id)
                .or_else(|| {
                    here.iter()
                        .filter(same)
                        .find(|other| other.parent == parent)
                })
                .map(|other| other.id);
            let id = found.unwrap_or_else(|| {
                let id = new_id();
                here.push(Folder {
                    id,
                    parent,
                    name: folder.name.clone(),
                    collapsed: folder.collapsed,
                });
                id
            });
            merged.insert(folder.id, id);
        }
        waiting = later;
    }
    merged
}

impl BrowserWindow {
    /// Brings a file's folders into the current space. See [`merge_folders`].
    pub(super) fn merge_imported_folders(&mut self, saved: &[SavedFolder]) -> HashMap<u64, u64> {
        let folders = &mut self.spaces[self.current].folders;
        merge_folders(folders, saved, crate::prefs::new_space_id)
    }

    /// A new folder's id. Like a space's it is the same in every window, so
    /// a change in one reads the same in the others.
    pub(super) fn next_folder_id(&mut self) -> u64 {
        crate::prefs::new_space_id()
    }

    /// Changes the current space's tree.
    fn update_tree(&mut self, change: impl FnOnce(&mut Tree)) {
        let space = &mut self.spaces[self.current];
        let mut tree = space.tree();
        change(&mut tree);
        space.set_tree(tree);
    }

    /// Puts the current space's pins back in sidebar order.
    pub(super) fn settle_pins(&mut self) {
        self.update_tree(|_| {});
    }

    /// The folder a tab of the current space is in.
    pub(super) fn folder_of(&self, id: u64) -> Option<u64> {
        self.tabs()
            .iter()
            .find(|tab| tab.id == id)
            .and_then(|tab| tab.folder)
    }

    /// Pins that stay in sight whatever is folded: the tab showing, and a tab
    /// being dragged.
    fn keeps_in_sight(&self, id: u64) -> bool {
        self.active == Some(id) || self.dragging_tab == Some(id)
    }

    /// The rows of the pinned section.
    pub(super) fn pin_rows(&self) -> Vec<Row> {
        let folded = self.space().pins_collapsed;
        let keep = |id| self.keeps_in_sight(id);
        let rows = self.space().tree().rows(keep, folded);
        // The other half of a split shares its partner's row.
        rows.into_iter()
            .filter(|row| match row {
                Row::Pin { id, .. } => self.has_own_row(*id),
                Row::Folder { .. } => true,
            })
            .collect()
    }

    /// The tabs that show in the sidebar, top to bottom: what Cmd-1 through
    /// Cmd-9 and Cmd-Opt-Up and Down go through.
    pub(super) fn sidebar_order(&self) -> Vec<u64> {
        let folded = self.space().pins_collapsed;
        let keep = |id| self.keeps_in_sight(id);
        let mut order = self.space().tree().flatten(keep, folded);
        let today = self.tabs()[self.pinned_count()..].iter();
        order.extend(today.map(|tab| tab.id));
        order.retain(|id| self.has_own_row(*id));
        order
    }

    pub(super) fn render_pin_rows(&self, rows: &[Row], cx: &mut Context<Self>) -> Vec<AnyElement> {
        rows.iter()
            .filter_map(|row| match *row {
                Row::Pin { id, depth } => {
                    let tab = self.tabs().iter().find(|tab| tab.id == id)?;
                    Some(
                        div()
                            .pl(px(depth as f32 * FOLDER_INDENT))
                            .child(self.render_tab_row(tab, cx))
                            .into_any_element(),
                    )
                }
                Row::Folder { id, depth } => self.render_folder_row(id, depth, cx),
            })
            .collect()
    }

    /// A folder's row: click to fold it, right-click for its menu, drag it
    /// around, or drop tabs on it.
    fn render_folder_row(
        &self,
        id: u64,
        depth: usize,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let folder = self.space().folders.iter().find(|folder| folder.id == id)?;
        let name = SharedString::from(folder.name.clone());
        let dragged = DraggedFolder {
            id,
            name: name.clone(),
        };
        let accessible_name = if name.trim().is_empty() {
            SharedString::from("Folder")
        } else {
            SharedString::from(format!("Folder: {name}"))
        };
        let edit = self
            .folder_edit
            .as_ref()
            .filter(|(editing, _)| *editing == id)
            .map(|(_, edit)| edit);
        let label = match edit {
            Some(edit) => div()
                .id("folder-name")
                .role(Role::TextInput)
                .aria_label("Folder name")
                .aria_value(SharedString::from(edit.text.clone()))
                .track_focus(&self.folder_edit_focus)
                .on_key_down(cx.listener(Self::on_folder_edit_key))
                .on_mouse_down_out(
                    cx.listener(|this, _, window, cx| this.finish_folder_edit(window, cx)),
                )
                .flex_1()
                .min_w_0()
                .child(Self::render_field_text(edit, "Folder name"))
                .into_any_element(),
            None => div()
                .flex_1()
                .min_w_0()
                .truncate()
                .child(name)
                .into_any_element(),
        };
        // Laid out as a tab's row is, so its icon and name stand in the
        // columns the tabs' do: the same border, the same padding.
        let row = div().border_1().border_color(gpui::transparent_black());
        let row = Self::tab_drop_zone(row, DropSlot::Folder(id), cx);
        let group = SharedString::from(format!("folder-{id}"));
        Some(
            row.id(ElementId::NamedInteger("folder".into(), id))
                .group(group.clone())
                .role(Role::Button)
                .aria_label(accessible_name)
                .aria_expanded(!folder.collapsed)
                .on_drag(dragged, |dragged, _, _, cx| cx.new(|_| dragged.clone()))
                .flex()
                .items_center()
                .gap_2()
                .h(px(34.))
                .pl(px(8. + depth as f32 * FOLDER_INDENT))
                .pr_2()
                .rounded(px(10.))
                .text_sm()
                .text_color(rgba(colors().text_dim))
                .cursor_pointer()
                .hover(|style| style.bg(rgba(colors().glass)))
                .active(|style| style.bg(rgba(colors().glass_hover)))
                .drag_over::<super::DraggedTab>(|style, _, _, _| {
                    style.bg(rgba(colors().glass_active))
                })
                .drag_over::<DraggedFolder>(|style, _, _, _| style.bg(rgba(colors().glass_active)))
                .when(self.folder_menu_is_on(id), |row| {
                    row.bg(rgba(colors().glass_hover))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.is_editing_folder(id) {
                        this.toggle_folder(id, cx);
                    }
                }))
                .on_mouse_down(
                    gpui::MouseButton::Right,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.folder_menu = Some((id, event.position));
                        cx.notify();
                    }),
                )
                // The folder itself says whether it is open, where a tab has
                // its icon. Which way it folds shows only under the pointer,
                // at the far end, where it pushes nothing out of line.
                .child(icon(
                    if folder.collapsed {
                        "folder"
                    } else {
                        "folder-open"
                    },
                    rgba(colors().text_dim),
                ))
                .child(label)
                .child(
                    div()
                        .flex_shrink_0()
                        .invisible()
                        .group_hover(group, |style| style.visible())
                        .child(icon(
                            if folder.collapsed {
                                "chevron-right"
                            } else {
                                "chevron-down"
                            },
                            rgba(colors().text_faint),
                        )),
                )
                .into_any_element(),
        )
    }

    fn folder_menu_is_on(&self, id: u64) -> bool {
        self.folder_menu.is_some_and(|(menu, _)| menu == id)
    }

    fn is_editing_folder(&self, id: u64) -> bool {
        self.folder_edit
            .as_ref()
            .is_some_and(|(editing, _)| *editing == id)
    }

    /// What a right-click on a folder offers. Like a tab's menu, it floats
    /// where the folder was clicked, kept inside the sidebar.
    pub(super) fn render_folder_menu(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (id, position) = self.folder_menu?;
        self.space().folders.iter().find(|folder| folder.id == id)?;
        let left = position
            .x
            .min(px(self.visible_sidebar_width - TAB_MENU_WIDTH - 6.))
            .max(px(6.));
        let action = |run: fn(&mut Self, u64, &mut Window, &mut Context<Self>)| {
            cx.listener(move |this: &mut Self, _: &gpui::ClickEvent, window, cx| {
                this.folder_menu = None;
                run(this, id, window, cx);
                cx.notify();
            })
        };
        let menu = menu_surface()
            .id("folder-menu")
            .role(Role::Menu)
            .occlude()
            .w(px(TAB_MENU_WIDTH))
            .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                this.folder_menu = None;
                cx.notify();
            }))
            .child(
                menu_item("folder-menu-rename", "pencil", "Rename", false).on_click(action(
                    |this, id, window, cx| this.start_folder_edit(id, window, cx),
                )),
            )
            .child(
                menu_item("folder-menu-new", "folder", "New folder inside", false).on_click(
                    action(|this, id, window, cx| this.new_folder(Some(id), window, cx)),
                ),
            )
            .child(menu_separator())
            .child(
                menu_item("folder-menu-remove", "trash", "Remove folder", true).on_click(action(
                    |this, id, _, cx| {
                        this.remove_folder(id, cx);
                    },
                )),
            );
        Some(
            gpui::deferred(
                gpui::anchored()
                    .position(point(left, position.y))
                    .snap_to_window_with_margin(px(8.))
                    .child(menu),
            )
            .into_any_element(),
        )
    }

    /// Makes an empty folder inside `parent`, with its name ready to type.
    pub(super) fn new_folder(
        &mut self,
        parent: Option<u64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.add_folder(parent, None);
        self.start_folder_edit(id, window, cx);
    }

    /// Wraps a pin in a new folder, which takes the place the pin had.
    pub(super) fn new_folder_around(
        &mut self,
        pin: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self.add_folder(None, Some(pin));
        self.start_folder_edit(id, window, cx);
    }

    fn add_folder(&mut self, parent: Option<u64>, around: Option<u64>) -> u64 {
        let id = self.next_folder_id();
        self.spaces[self.current].pins_collapsed = false;
        self.update_tree(|tree| {
            tree.insert_folder(
                Folder {
                    id,
                    parent,
                    name: NEW_FOLDER.into(),
                    collapsed: false,
                },
                around,
            )
        });
        id
    }

    /// Takes a folder away. Its tabs stay pinned, one level up.
    fn remove_folder(&mut self, id: u64, cx: &mut Context<Self>) {
        self.update_tree(|tree| tree.remove_folder(id));
        self.save_spaces(cx);
        self.show_toast("Folder removed. Its tabs stayed pinned.", cx);
    }

    /// Takes a pin out of every folder, to the bottom of the pinned tabs.
    pub(super) fn move_out_of_folder(&mut self, id: u64, cx: &mut Context<Self>) {
        self.update_tree(|tree| tree.move_pin(id, Place::End));
        self.save_spaces(cx);
        cx.notify();
    }

    fn toggle_folder(&mut self, id: u64, cx: &mut Context<Self>) {
        let folders = &mut self.spaces[self.current].folders;
        if let Some(folder) = folders.iter_mut().find(|folder| folder.id == id) {
            folder.collapsed = !folder.collapsed;
            self.save_spaces(cx);
            cx.notify();
        }
    }

    fn start_folder_edit(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let folders = &self.spaces[self.current].folders;
        if let Some(folder) = folders.iter().find(|folder| folder.id == id) {
            self.folder_edit = Some((id, LineEdit::new(folder.name.clone(), true)));
            window.focus(&self.folder_edit_focus, cx);
            cx.notify();
        }
    }

    fn finish_folder_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, edit)) = self.folder_edit.take() else {
            return;
        };
        let name = edit.text.trim();
        let folders = &mut self.spaces[self.current].folders;
        if let Some(folder) = folders.iter_mut().find(|folder| folder.id == id) {
            if !name.is_empty() {
                folder.name = name.to_string();
            }
        }
        self.save_spaces(cx);
        if self.folder_edit_focus.is_focused(window) {
            self.focus_page(window, cx);
        }
        cx.notify();
    }

    fn on_folder_edit_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((_, edit)) = self.folder_edit.as_mut() else {
            return;
        };
        match edit.handle_key(&event.keystroke) {
            EditOutcome::Submit { .. } | EditOutcome::Cancel => self.finish_folder_edit(window, cx),
            EditOutcome::Edited => cx.notify(),
            EditOutcome::Ignored => {}
        }
    }

    /// Drops a tab of the current space, or a favorite, in a folder, pinning
    /// it if it was not.
    pub(super) fn move_tab_into_folder(&mut self, id: u64, folder: u64, cx: &mut Context<Self>) {
        self.unfavorite(id, cx);
        let Some(from) = self.index_of(id) else {
            return;
        };
        if self.tabs()[from].folder == Some(folder) {
            return;
        }
        if !self.tabs()[from].pinned {
            let mut tab = self.tabs_mut().remove(from);
            // Closing a pinned tab takes it back to where it was pinned.
            tab.url = tab.url(cx);
            tab.title = tab.title(cx);
            tab.pinned = true;
            let boundary = self.pinned_count();
            self.tabs_mut().insert(boundary, tab);
        }
        self.update_tree(|tree| tree.move_pin(id, Place::Into(folder)));
        cx.notify();
    }

    /// Lands a dragged folder on `slot`. Unlike tabs, folders move when let
    /// go: a whole folder sliding around under the pointer is hard to aim.
    pub(super) fn drop_folder(&mut self, id: u64, slot: DropSlot, cx: &mut Context<Self>) {
        let place = match slot {
            DropSlot::Tab(pin) if self.tabs().iter().any(|tab| tab.id == pin && tab.pinned) => {
                Place::Before(pin)
            }
            DropSlot::Folder(folder) => Place::Into(folder),
            DropSlot::PinnedStart => Place::Start,
            DropSlot::PinnedEnd => Place::End,
            _ => return,
        };
        self.update_tree(|tree| {
            tree.move_folder(id, place);
        });
        self.save_spaces(cx);
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: u64, parent: Option<u64>) -> Folder {
        Folder {
            id,
            parent,
            name: format!("Folder {id}"),
            collapsed: false,
        }
    }

    fn pin(id: u64, folder: Option<u64>) -> Pin {
        Pin { id, folder }
    }

    /// `1, [10: 2, [11: 3], 4], 5`
    fn sample() -> Tree {
        Tree::new(
            vec![
                pin(1, None),
                pin(2, Some(10)),
                pin(3, Some(11)),
                pin(4, Some(10)),
                pin(5, None),
            ],
            vec![folder(10, None), folder(11, Some(10))],
        )
    }

    fn order(tree: &Tree) -> Vec<u64> {
        tree.pins.iter().map(|pin| pin.id).collect()
    }

    fn shown(tree: &Tree) -> Vec<Row> {
        tree.rows(|_| false, false)
    }

    #[test]
    fn the_rows_nest_and_keep_the_flat_order() {
        let tree = sample();
        assert_eq!(
            shown(&tree),
            [
                Row::Pin { id: 1, depth: 0 },
                Row::Folder { id: 10, depth: 0 },
                Row::Pin { id: 2, depth: 1 },
                Row::Folder { id: 11, depth: 1 },
                Row::Pin { id: 3, depth: 2 },
                Row::Pin { id: 4, depth: 1 },
                Row::Pin { id: 5, depth: 0 },
            ]
        );
        assert_eq!(tree.flatten(|_| false, false), [1, 2, 3, 4, 5]);
        assert_eq!(order(&tree), [1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_folder_sits_where_its_first_pin_is() {
        let tree = Tree::new(
            vec![pin(1, None), pin(2, Some(10)), pin(3, None)],
            vec![folder(10, None)],
        );
        assert_eq!(
            shown(&tree),
            [
                Row::Pin { id: 1, depth: 0 },
                Row::Folder { id: 10, depth: 0 },
                Row::Pin { id: 2, depth: 1 },
                Row::Pin { id: 3, depth: 0 },
            ]
        );
    }

    #[test]
    fn scattered_pins_are_gathered_into_their_folder() {
        let tree = Tree::new(
            vec![pin(1, Some(10)), pin(2, None), pin(3, Some(10))],
            vec![folder(10, None)],
        );
        assert_eq!(order(&tree), [1, 3, 2]);
    }

    #[test]
    fn an_empty_folder_waits_at_the_end_of_its_parent() {
        let tree = Tree::new(
            vec![pin(1, None), pin(2, Some(10)), pin(3, None)],
            vec![folder(11, None), folder(12, Some(10)), folder(10, None)],
        );
        assert_eq!(
            shown(&tree),
            [
                Row::Pin { id: 1, depth: 0 },
                Row::Folder { id: 10, depth: 0 },
                Row::Pin { id: 2, depth: 1 },
                Row::Folder { id: 12, depth: 1 },
                Row::Pin { id: 3, depth: 0 },
                Row::Folder { id: 11, depth: 0 },
            ]
        );
    }

    #[test]
    fn a_collapsed_folder_hides_everything_inside() {
        let mut tree = sample();
        tree.folders[0].collapsed = true;
        assert_eq!(
            shown(&tree),
            [
                Row::Pin { id: 1, depth: 0 },
                Row::Folder { id: 10, depth: 0 },
                Row::Pin { id: 5, depth: 0 },
            ]
        );
        assert_eq!(tree.flatten(|_| false, false), [1, 5]);
    }

    #[test]
    fn the_tab_showing_stays_in_sight_with_its_folders() {
        let mut tree = sample();
        tree.folders[0].collapsed = true;
        tree.folders[1].collapsed = true;
        assert_eq!(
            tree.rows(|id| id == 3, false),
            [
                Row::Pin { id: 1, depth: 0 },
                Row::Folder { id: 10, depth: 0 },
                Row::Folder { id: 11, depth: 1 },
                Row::Pin { id: 3, depth: 2 },
                Row::Pin { id: 5, depth: 0 },
            ]
        );
        assert_eq!(tree.flatten(|id| id == 3, false), [1, 3, 5]);
    }

    #[test]
    fn a_folded_section_shows_only_the_tab_showing_without_its_folders() {
        let tree = sample();
        assert_eq!(
            tree.rows(|id| id == 3, true),
            [Row::Pin { id: 3, depth: 0 }]
        );
        assert_eq!(tree.flatten(|_| false, true), Vec::<u64>::new());
    }

    #[test]
    fn a_pin_moved_into_a_folder_lands_at_its_end() {
        let mut tree = sample();
        tree.move_pin(5, Place::Into(10));
        assert_eq!(order(&tree), [1, 2, 3, 4, 5]);
        assert_eq!(tree.pins[4], pin(5, Some(10)));
        tree.move_pin(1, Place::Into(11));
        assert_eq!(order(&tree), [2, 3, 1, 4, 5]);
        assert_eq!(tree.pins[2], pin(1, Some(11)));
    }

    #[test]
    fn a_pin_moved_into_an_empty_folder_brings_the_folder_with_it() {
        let mut tree = Tree::new(
            vec![pin(1, None), pin(2, None)],
            vec![folder(10, None), folder(11, None)],
        );
        tree.move_pin(1, Place::Into(11));
        assert_eq!(
            shown(&tree),
            [
                Row::Pin { id: 2, depth: 0 },
                Row::Folder { id: 11, depth: 0 },
                Row::Pin { id: 1, depth: 1 },
                Row::Folder { id: 10, depth: 0 },
            ]
        );
    }

    #[test]
    fn a_pin_can_leave_every_folder() {
        let mut tree = sample();
        tree.move_pin(3, Place::Start);
        assert_eq!(tree.pins[0], pin(3, None));
        tree.move_pin(2, Place::End);
        assert_eq!(tree.pins[4], pin(2, None));
        assert_eq!(order(&tree), [3, 1, 4, 5, 2]);
    }

    #[test]
    fn a_pin_placed_before_another_joins_its_folder() {
        let mut tree = sample();
        tree.move_pin(5, Place::Before(3));
        assert_eq!(order(&tree), [1, 2, 5, 3, 4]);
        assert_eq!(tree.pins[2], pin(5, Some(11)));
    }

    #[test]
    fn a_pin_placed_before_itself_stays_put() {
        let mut tree = sample();
        let before = tree.clone();
        tree.move_pin(3, Place::Before(3));
        tree.move_pin(99, Place::Start);
        assert_eq!(tree, before);
    }

    #[test]
    fn a_folder_moves_with_everything_in_it() {
        let mut tree = sample();
        assert!(tree.move_folder(10, Place::End));
        assert_eq!(order(&tree), [1, 5, 2, 3, 4]);
        assert!(tree.move_folder(10, Place::Before(1)));
        assert_eq!(order(&tree), [2, 3, 4, 1, 5]);
        assert!(tree.move_folder(11, Place::Start));
        assert_eq!(order(&tree), [3, 2, 4, 1, 5]);
        assert_eq!(tree.folders[1].parent, None);
    }

    #[test]
    fn a_folder_cannot_go_inside_itself() {
        let mut tree = sample();
        let before = tree.clone();
        assert!(!tree.move_folder(10, Place::Into(10)));
        assert!(!tree.move_folder(10, Place::Into(11)));
        assert!(!tree.move_folder(10, Place::Before(3)));
        assert_eq!(tree, before);
    }

    #[test]
    fn a_folder_can_nest_in_another() {
        let mut tree = Tree::new(
            vec![pin(1, Some(10)), pin(2, Some(11)), pin(3, None)],
            vec![folder(10, None), folder(11, None)],
        );
        assert!(tree.move_folder(11, Place::Into(10)));
        assert_eq!(
            shown(&tree),
            [
                Row::Folder { id: 10, depth: 0 },
                Row::Pin { id: 1, depth: 1 },
                Row::Folder { id: 11, depth: 1 },
                Row::Pin { id: 2, depth: 2 },
                Row::Pin { id: 3, depth: 0 },
            ]
        );
    }

    #[test]
    fn removing_a_folder_keeps_what_was_in_it() {
        let mut tree = sample();
        tree.remove_folder(10);
        assert_eq!(order(&tree), [1, 2, 3, 4, 5]);
        assert_eq!(tree.pins[1], pin(2, None));
        assert_eq!(tree.pins[2], pin(3, Some(11)));
        assert_eq!(tree.folders[0].parent, None);
    }

    #[test]
    fn a_new_folder_around_a_pin_takes_its_place() {
        let mut tree = sample();
        tree.insert_folder(folder(12, None), Some(3));
        assert_eq!(order(&tree), [1, 2, 3, 4, 5]);
        assert_eq!(tree.pins[2], pin(3, Some(12)));
        assert_eq!(tree.folders[2].parent, Some(11));
    }

    fn tab(id: u64, pinned: bool, folder: Option<u64>) -> crate::browser::Tab {
        crate::browser::Tab {
            folder,
            ..crate::browser::Tab::unloaded(id, String::new(), String::new(), pinned)
        }
    }

    fn space(tabs: Vec<crate::browser::Tab>, folders: Vec<Folder>) -> Space {
        Space {
            id: 0,
            name: String::new(),
            icon: String::new(),
            theme: theme_preset(0),
            tabs,
            favorites: Vec::new(),
            last_active: None,
            pins_collapsed: false,
            folders,
            profile: None,
        }
    }

    #[test]
    fn a_space_keeps_pins_first_and_today_as_it_was() {
        let mut space = space(
            vec![
                tab(1, true, None),
                tab(2, true, None),
                tab(3, true, Some(10)),
                tab(4, false, None),
                tab(5, false, None),
            ],
            vec![folder(10, None)],
        );
        let mut tree = space.tree();
        tree.move_pin(1, Place::Into(10));
        space.set_tree(tree);
        let ids: Vec<_> = space.tabs.iter().map(|tab| tab.id).collect();
        assert_eq!(ids, [2, 3, 1, 4, 5]);
        assert_eq!(space.pinned_count(), 3);
        assert_eq!(space.tabs[2].folder, Some(10));
        assert_eq!(space.tabs[3].folder, None);
    }

    #[test]
    fn a_pin_that_lost_its_folder_counts_as_outside_any() {
        let space = space(vec![tab(1, true, Some(99))], Vec::new());
        assert_eq!(space.tree().pins[0], pin(1, None));
    }

    fn saved_folder(id: u64, parent: Option<u64>, name: &str) -> SavedFolder {
        SavedFolder {
            id,
            parent,
            name: name.into(),
            collapsed: false,
        }
    }

    #[test]
    fn imported_folders_join_those_here_and_keep_their_nesting() {
        let mut here = saved_folders(&[saved_folder(1, None, "Work")]);
        let file = [
            saved_folder(8, Some(7), "Docs"),
            saved_folder(7, None, "Work"),
            saved_folder(9, None, "New"),
        ];
        let mut next = 100;
        let merged = merge_folders(&mut here, &file, || {
            next += 1;
            next
        });
        assert_eq!(merged[&7], 1);
        let docs = here.iter().find(|folder| folder.id == merged[&8]).unwrap();
        assert_eq!(docs.parent, Some(1));
        assert_eq!(here.len(), 3);
    }

    #[test]
    fn a_folder_loop_in_a_file_does_not_hang_the_import() {
        let file = [saved_folder(1, Some(2), "a"), saved_folder(2, Some(1), "b")];
        let mut here = Vec::new();
        let mut next = 0;
        let merged = merge_folders(&mut here, &file, || {
            next += 1;
            next
        });
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn saved_folders_read_back_the_same() {
        let space = space(Vec::new(), vec![folder(10, None), folder(11, Some(10))]);
        let saved = space.saved_folders();
        assert_eq!(saved[1].parent, Some(10));
        assert_eq!(saved[1].name, "Folder 11");
    }

    #[test]
    fn a_damaged_tree_loses_nesting_but_no_pin() {
        let tree = Tree::new(
            vec![pin(1, Some(99)), pin(2, Some(10)), pin(3, Some(12))],
            vec![
                folder(10, Some(11)),
                folder(11, Some(10)),
                folder(12, Some(98)),
            ],
        );
        assert_eq!(tree.pins.len(), 3);
        assert_eq!(tree.pins[0], pin(1, None));
        assert_eq!(tree.folder(12).unwrap().parent, None);
        // The loop is broken wherever it first shows.
        assert!(tree.chain(Some(10)).len() <= 2);
        assert_eq!(tree.flatten(|_| false, false).len(), 3);
    }
}
