//! Every command the browser has, its keyboard shortcut, and where it sits in
//! the menu bar.
//!
//! The shortcuts follow Arc's, plus the Chrome and macOS ones people expect.
//! gpui matches key bindings before the focused element sees the key, so these
//! work while a web page has focus and never reach the page.

use gpui::{actions, Action, App, KeyBinding, Menu, MenuItem, OsAction};

actions!(
    orbit_browser,
    [
        // Tabs
        NewTab,
        CloseTab,
        ReopenClosedTab,
        // The History menu's Recently Closed, most recent first.
        ReopenClosed1,
        ReopenClosed2,
        ReopenClosed3,
        ReopenClosed4,
        ReopenClosed5,
        ReopenClosed6,
        ReopenClosed7,
        ReopenClosed8,
        ReopenClosed9,
        ReopenClosed10,
        TogglePin,
        ClearUnpinnedTabs,
        DuplicateTab,
        MuteAllTabs,
        UnmuteAllTabs,
        NextTab,
        PreviousTab,
        RecentTab,
        ActivateTab1,
        ActivateTab2,
        ActivateTab3,
        ActivateTab4,
        ActivateTab5,
        ActivateTab6,
        ActivateTab7,
        ActivateTab8,
        ActivateLastTab,
        CopyUrl,
        CopyUrlAsMarkdown,
        PasteAndGo,
        ViewSource,
        // Spaces
        NewSpace,
        EditSpace,
        DeleteSpace,
        NextSpace,
        PreviousSpace,
        ActivateSpace1,
        ActivateSpace2,
        ActivateSpace3,
        ActivateSpace4,
        ActivateSpace5,
        ActivateSpace6,
        ActivateSpace7,
        ActivateSpace8,
        ActivateSpace9,
        // Page
        FocusAddressBar,
        Back,
        Forward,
        Reload,
        HardReload,
        StopLoading,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        Find,
        FindNext,
        FindPrevious,
        DevTools,
        Print,
        SaveAsPdf,
        ReaderMode,
        PictureInPicture,
        ToggleLittleLinks,
        // Orbit's own pages
        ShowAbout,
        ShowSettings,
        ShowHistory,
        ShowDownloads,
        ShowPasswords,
        ShowSiteInfo,
        ManageExtensions,
        ShowExtensions,
        LoadUnpackedExtension,
        InstallUblockLite,
        // Editing, routed to the address bar, the find bar, or the page
        Undo,
        Redo,
        Cut,
        Copy,
        Paste,
        SelectAll,
        // Window and app
        ToggleSidebar,
        ToggleSplitView,
        NewWindow,
        NewPrivateWindow,
        ToggleFullscreen,
        Minimize,
        ZoomWindow,
        BringAllToFront,
        Hide,
        HideOthers,
        MakeDefaultBrowser,
        Quit,
        // Help
        SendFeedback,
        ShowKnownIssues,
        ShowWebsite,
        ShowPrivacyPolicy,
    ]
);

/// Defines platform key bindings and their shortcut lists from one table each.
macro_rules! shortcuts {
    (
        macos: [$($(#[$m_comment:meta])* ($m_keys:literal, $m_action:expr)),* $(,)?],
        windows: [$($(#[$w_comment:meta])* ($w_keys:literal, $w_action:expr)),* $(,)?],
    ) => {
        pub fn bind_keys(cx: &mut App) {
            #[cfg(target_os = "windows")]
            cx.bind_keys([$(KeyBinding::new($w_keys, $w_action, None)),*]);
            #[cfg(not(target_os = "windows"))]
            cx.bind_keys([$(KeyBinding::new($m_keys, $m_action, None)),*]);
        }

        #[cfg_attr(target_os = "windows", allow(dead_code))]
        const MACOS_SHORTCUTS: &[&str] = &[$($m_keys),*];
        #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
        const WINDOWS_SHORTCUTS: &[&str] = &[$($w_keys),*];

        /// Every shortcut's keystroke for the current platform, in gpui binding syntax.
        #[cfg(target_os = "windows")]
        const ALL_SHORTCUTS: &[&str] = WINDOWS_SHORTCUTS;
        #[cfg(not(target_os = "windows"))]
        const ALL_SHORTCUTS: &[&str] = MACOS_SHORTCUTS;
    };
}

shortcuts![
    macos: [
        // Arc: everyday use
        ("cmd-t", NewTab),
        ("cmd-n", NewWindow),
        ("cmd-shift-n", NewPrivateWindow),
        ("cmd-w", CloseTab),
        ("cmd-shift-t", ReopenClosedTab),
        ("cmd-d", TogglePin),
        ("cmd-shift-c", CopyUrl),
        ("cmd-shift-alt-c", CopyUrlAsMarkdown),
        ("cmd-l", FocusAddressBar),
        ("cmd-s", ToggleSidebar),
        // Also bound apart from the save shortcut's key.
        ("cmd-alt-s", ToggleSidebar),
        ("ctrl-shift-s", ToggleSplitView),
        ("cmd-shift-k", ClearUnpinnedTabs),
        // Arc: quick navigation
        ("cmd-1", ActivateTab1),
        ("cmd-2", ActivateTab2),
        ("cmd-3", ActivateTab3),
        ("cmd-4", ActivateTab4),
        ("cmd-5", ActivateTab5),
        ("cmd-6", ActivateTab6),
        ("cmd-7", ActivateTab7),
        ("cmd-8", ActivateTab8),
        ("cmd-9", ActivateLastTab),
        ("ctrl-tab", RecentTab),
        ("cmd-alt-down", NextTab),
        ("cmd-alt-up", PreviousTab),
        // Arc: spaces
        ("ctrl-1", ActivateSpace1),
        ("ctrl-2", ActivateSpace2),
        ("ctrl-3", ActivateSpace3),
        ("ctrl-4", ActivateSpace4),
        ("ctrl-5", ActivateSpace5),
        ("ctrl-6", ActivateSpace6),
        ("ctrl-7", ActivateSpace7),
        ("ctrl-8", ActivateSpace8),
        ("ctrl-9", ActivateSpace9),
        ("cmd-alt-right", NextSpace),
        ("cmd-alt-left", PreviousSpace),
        // Chrome's tab cycling, which Arc also honors
        ("cmd-}", NextTab),
        ("cmd-{", PreviousTab),
        ("cmd-[", Back),
        ("cmd-]", Forward),
        // Arc: other
        ("cmd-r", Reload),
        ("cmd-shift-r", HardReload),
        ("cmd-.", StopLoading),
        ("cmd-=", ZoomIn),
        ("cmd-+", ZoomIn),
        ("cmd--", ZoomOut),
        ("cmd-0", ZoomReset),
        ("cmd-f", Find),
        ("cmd-g", FindNext),
        ("cmd-shift-g", FindPrevious),
        ("cmd-alt-i", DevTools),
        ("cmd-u", ViewSource),
        ("cmd-p", Print),
        ("cmd-y", ShowHistory),
        ("cmd-shift-j", ShowDownloads),
        ("cmd-,", ShowSettings),
        // Editing
        ("cmd-z", Undo),
        ("cmd-shift-z", Redo),
        ("cmd-x", Cut),
        ("cmd-c", Copy),
        ("cmd-v", Paste),
        ("cmd-a", SelectAll),
        // macOS
        ("ctrl-cmd-f", ToggleFullscreen),
        ("cmd-m", Minimize),
        ("cmd-h", Hide),
        ("cmd-alt-h", HideOthers),
        ("cmd-q", Quit),
    ],
    windows: [
        // Everyday use (Windows Chrome/Edge/Arc conventions)
        ("ctrl-t", NewTab),
        ("ctrl-n", NewWindow),
        ("ctrl-shift-n", NewPrivateWindow),
        ("ctrl-w", CloseTab),
        ("ctrl-f4", CloseTab),
        ("ctrl-shift-t", ReopenClosedTab),
        ("ctrl-d", TogglePin),
        ("ctrl-shift-c", CopyUrl),
        ("ctrl-shift-alt-c", CopyUrlAsMarkdown),
        ("ctrl-l", FocusAddressBar),
        ("alt-d", FocusAddressBar),
        ("ctrl-s", ToggleSidebar),
        ("ctrl-alt-s", ToggleSidebar),
        ("ctrl-shift-s", ToggleSplitView),
        ("ctrl-shift-k", ClearUnpinnedTabs),
        // Quick navigation
        ("ctrl-1", ActivateTab1),
        ("ctrl-2", ActivateTab2),
        ("ctrl-3", ActivateTab3),
        ("ctrl-4", ActivateTab4),
        ("ctrl-5", ActivateTab5),
        ("ctrl-6", ActivateTab6),
        ("ctrl-7", ActivateTab7),
        ("ctrl-8", ActivateTab8),
        ("ctrl-9", ActivateLastTab),
        ("ctrl-tab", NextTab),
        ("ctrl-shift-tab", PreviousTab),
        ("ctrl-pagedown", NextTab),
        ("ctrl-pageup", PreviousTab),
        ("ctrl-alt-down", NextTab),
        ("ctrl-alt-up", PreviousTab),
        // Spaces
        ("alt-1", ActivateSpace1),
        ("alt-2", ActivateSpace2),
        ("alt-3", ActivateSpace3),
        ("alt-4", ActivateSpace4),
        ("alt-5", ActivateSpace5),
        ("alt-6", ActivateSpace6),
        ("alt-7", ActivateSpace7),
        ("alt-8", ActivateSpace8),
        ("alt-9", ActivateSpace9),
        ("ctrl-alt-right", NextSpace),
        ("ctrl-alt-left", PreviousSpace),
        // History
        ("alt-left", Back),
        ("alt-right", Forward),
        ("back", Back),
        ("forward", Forward),
        // Page
        ("ctrl-r", Reload),
        ("f5", Reload),
        ("ctrl-shift-r", HardReload),
        ("ctrl-f5", HardReload),
        ("shift-f5", HardReload),
        ("ctrl-.", StopLoading),
        ("ctrl-=", ZoomIn),
        ("ctrl-+", ZoomIn),
        ("ctrl--", ZoomOut),
        ("ctrl-0", ZoomReset),
        ("ctrl-f", Find),
        ("ctrl-g", FindNext),
        ("f3", FindNext),
        ("ctrl-shift-g", FindPrevious),
        ("shift-f3", FindPrevious),
        ("ctrl-shift-i", DevTools),
        ("ctrl-shift-j", DevTools),
        ("f12", DevTools),
        ("ctrl-u", ViewSource),
        ("ctrl-p", Print),
        ("ctrl-h", ShowHistory),
        ("ctrl-j", ShowDownloads),
        ("ctrl-,", ShowSettings),
        // Editing
        ("ctrl-z", Undo),
        ("ctrl-y", Redo),
        ("ctrl-shift-z", Redo),
        ("ctrl-x", Cut),
        ("ctrl-c", Copy),
        ("ctrl-v", Paste),
        ("ctrl-a", SelectAll),
        // Window / App
        // Windows: F11 toggles borderless fullscreen cleanly.
        // TODO(windows-fullscreen): make Windows fullscreen behavior
        // (e.g. auto-hiding sidebar/chrome vs keeping sidebar toggleable)
        // a user preference once settings support platform-specific options.
        ("f11", ToggleFullscreen),
        ("ctrl-shift-q", Quit),
    ],
];

/// Platform undo shortcut reserved briefly after closing a tab.
#[cfg(target_os = "windows")]
pub const UNDO_SHORTCUT: &str = "ctrl-z";
#[cfg(not(target_os = "windows"))]
pub const UNDO_SHORTCUT: &str = "cmd-z";

/// Platform close-tab shortcut for secondary windows.
#[cfg(target_os = "windows")]
pub const CLOSE_TAB_SHORTCUT: &str = "ctrl-w";
#[cfg(not(target_os = "windows"))]
pub const CLOSE_TAB_SHORTCUT: &str = "cmd-w";

/// Keys that belong to whatever has the keyboard, the page included.
#[cfg_attr(target_os = "windows", allow(dead_code))]
const MACOS_EDITING_SHORTCUTS: &[&str] =
    &["cmd-z", "cmd-shift-z", "cmd-x", "cmd-c", "cmd-v", "cmd-a"];
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_EDITING_SHORTCUTS: &[&str] = &[
    "ctrl-z",
    "ctrl-y",
    "ctrl-shift-z",
    "ctrl-x",
    "ctrl-c",
    "ctrl-v",
    "ctrl-a",
];

#[cfg(target_os = "windows")]
const EDITING_SHORTCUTS: &[&str] = WINDOWS_EDITING_SHORTCUTS;
#[cfg(not(target_os = "windows"))]
const EDITING_SHORTCUTS: &[&str] = MACOS_EDITING_SHORTCUTS;

/// The shortcuts the browser takes even while a web page has the keyboard.
/// In windowed mode keys go straight to the page's own view, so these are
/// handed over (see `WebviewOptions::reserved_shortcuts`); editing keys are
/// left for the page.
pub fn browser_shortcuts() -> Vec<String> {
    ALL_SHORTCUTS
        .iter()
        .filter(|keys| !EDITING_SHORTCUTS.contains(keys))
        .map(|keys| keys.to_string())
        .collect()
}

/// Something the command bar can run.
pub struct Command {
    /// What it is called in the bar, and what `page.js` may ask for by name.
    pub name: &'static str,
    /// Other words for it, for finding it by.
    pub also: &'static str,
    pub icon: &'static str,
    pub action: fn() -> Box<dyn Action>,
}

/// Defines the command bar's commands from one table.
macro_rules! commands {
    ($(($name:expr, $also:literal, $icon:literal, $action:expr)),* $(,)?) => {
        pub const COMMANDS: &[Command] = &[$(Command {
            name: $name,
            also: $also,
            icon: $icon,
            action: || Box::new($action),
        }),*];
    };
}

commands![
    (
        "Install uBlock Origin Lite",
        "ublock block ads adblock",
        "puzzle",
        InstallUblockLite
    ),
    ("Close Tab", "", "x", CloseTab),
    ("Reopen Closed Tab", "undo", "refresh", ReopenClosedTab),
    ("Pin Tab", "unpin", "pin", TogglePin),
    ("Clear Today", "unpinned tabs", "trash", ClearUnpinnedTabs),
    ("Duplicate Tab", "copy clone", "copy", DuplicateTab),
    (
        "Mute All Tabs",
        "sound silence quiet",
        "volume-3",
        MuteAllTabs
    ),
    ("Unmute All Tabs", "sound", "volume", UnmuteAllTabs),
    ("Copy URL", "address link", "code", CopyUrl),
    (
        "Copy URL as Markdown",
        "address link",
        "code",
        CopyUrlAsMarkdown
    ),
    ("Paste and Go", "clipboard open", "clipboard", PasteAndGo),
    ("Reload", "refresh", "refresh", Reload),
    ("Hard Reload", "refresh cache", "refresh", HardReload),
    ("Back", "", "arrow-left", Back),
    ("Forward", "", "arrow-right", Forward),
    ("Find in Page", "search", "search", Find),
    ("Reader Mode", "article", "book", ReaderMode),
    (
        "Picture in Picture",
        "pip float video",
        "device-tv",
        PictureInPicture
    ),
    ("Developer Tools", "inspect devtools", "code", DevTools),
    ("Zoom In", "bigger", "plus", ZoomIn),
    ("Zoom Out", "smaller", "minus", ZoomOut),
    ("Actual Size", "zoom reset", "search", ZoomReset),
    (
        "Toggle Sidebar",
        "hide show",
        "layout-sidebar-left-collapse",
        ToggleSidebar
    ),
    ("New Space", "", "plus", NewSpace),
    ("Edit Space", "rename theme", "pencil", EditSpace),
    ("Next Space", "", "arrow-right", NextSpace),
    ("Previous Space", "", "arrow-left", PreviousSpace),
    ("New Window", "", "plus", NewWindow),
    (
        "New Private Window",
        "incognito",
        "eye-off",
        NewPrivateWindow
    ),
    (
        concat!(
            "Make ",
            crate::brand::short_name!(),
            " Your Default Browser"
        ),
        "default",
        "world",
        MakeDefaultBrowser
    ),
    (
        concat!("About ", crate::brand::short_name!()),
        "version license credits",
        "world",
        ShowAbout
    ),
    (
        "Little Windows for Links from Other Apps",
        "peek",
        "world",
        ToggleLittleLinks
    ),
    ("Settings", "preferences options", "settings", ShowSettings),
    ("History", "visited", "history", ShowHistory),
    ("Downloads", "files", "download", ShowDownloads),
    (
        "Passwords",
        "saved logins sign-ins password manager",
        "key",
        ShowPasswords
    ),
    (
        "Site Info",
        "connection certificate secure permissions camera microphone location",
        "adjustments-horizontal",
        ShowSiteInfo
    ),
    (
        "Extensions",
        "add-ons plugins list",
        "puzzle",
        ShowExtensions
    ),
    (
        "Manage Extensions",
        "add-ons plugins",
        "puzzle",
        ManageExtensions
    ),
    (
        "Add Extension from Folder",
        "unpacked extensions",
        "puzzle",
        LoadUnpackedExtension
    ),
    (
        "Send Feedback",
        "report problem bug help mail",
        "message-circle",
        SendFeedback
    ),
    (
        "Known Issues",
        "help problems bugs",
        "alert-triangle",
        ShowKnownIssues
    ),
    (
        concat!(crate::brand::short_name!(), " Website"),
        "help home page",
        "world",
        ShowWebsite
    ),
    ("Privacy Policy", "help data", "lock", ShowPrivacyPolicy),
];

/// How well a command fits what was typed, lower being better.
fn command_fit(command: &Command, query: &str) -> Option<u8> {
    let name = command.name.to_lowercase();
    let word_starts = |text: &str| text.split_whitespace().any(|word| word.starts_with(query));
    if name.starts_with(query) {
        Some(0)
    } else if word_starts(&name) {
        Some(1)
    } else if word_starts(command.also) || name.contains(query) && query.len() >= 4 {
        Some(2)
    } else {
        None
    }
}

/// The commands that fit what was typed, best first.
pub fn matching_commands(query: &str) -> Vec<&'static Command> {
    let query = query.trim().to_lowercase();
    if query.len() < 2 {
        return Vec::new();
    }
    let mut found: Vec<_> = COMMANDS
        .iter()
        .filter_map(|command| Some((command_fit(command, &query)?, command)))
        .collect();
    found.sort_by_key(|(fit, _)| *fit);
    found.into_iter().map(|(_, command)| command).collect()
}

/// A command by its exact name.
pub fn command_named(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| command.name == name)
}

/// Whether the browser itself uses a keystroke.
pub fn is_browser_shortcut(keystroke: &gpui::Keystroke) -> bool {
    ALL_SHORTCUTS.iter().any(|keys| {
        gpui::Keystroke::parse(keys)
            .is_ok_and(|ours| ours.modifiers == keystroke.modifiers && ours.key == keystroke.key)
    })
}

/// How many closed tabs the History menu lists.
pub const RECENTLY_CLOSED: usize = 10;

/// The command that reopens a closed tab, counted from the most recent.
fn reopen_closed(index: usize) -> Option<Box<dyn Action>> {
    Some(match index {
        0 => Box::new(ReopenClosed1),
        1 => Box::new(ReopenClosed2),
        2 => Box::new(ReopenClosed3),
        3 => Box::new(ReopenClosed4),
        4 => Box::new(ReopenClosed5),
        5 => Box::new(ReopenClosed6),
        6 => Box::new(ReopenClosed7),
        7 => Box::new(ReopenClosed8),
        8 => Box::new(ReopenClosed9),
        9 => Box::new(ReopenClosed10),
        _ => return None,
    })
}

/// What right-clicking Orbit's icon in the Dock offers.
pub fn dock_menu() -> Vec<MenuItem> {
    vec![
        MenuItem::action("New Window", NewWindow),
        MenuItem::action("New Private Window", NewPrivateWindow),
    ]
}

/// The menu bar. Each item shows its shortcut, which makes the bindings above
/// discoverable.
pub fn menus(recently_closed: &[String]) -> Vec<Menu> {
    fn menu(name: &'static str, items: Vec<MenuItem>) -> Menu {
        Menu {
            name: name.into(),
            items,
            disabled: false,
        }
    }
    let mut history = vec![
        MenuItem::action("Back", Back),
        MenuItem::action("Forward", Forward),
        MenuItem::separator(),
        MenuItem::action("Show All History", ShowHistory),
    ];
    let closed: Vec<MenuItem> = recently_closed
        .iter()
        .enumerate()
        .filter_map(|(index, title)| {
            Some(MenuItem::Action {
                name: title.clone().into(),
                action: reopen_closed(index)?,
                os_action: None,
                checked: false,
                disabled: false,
            })
        })
        .collect();
    if !closed.is_empty() {
        history.push(MenuItem::separator());
        history.push(MenuItem::submenu(menu("Recently Closed", closed)));
    }

    vec![
        menu(
            crate::brand::NAME,
            vec![
                MenuItem::action(concat!("About ", crate::brand::short_name!()), ShowAbout),
                MenuItem::separator(),
                MenuItem::action("Check for Updates…", crate::updates::CheckForUpdates),
                MenuItem::action(
                    concat!(
                        "Make ",
                        crate::brand::short_name!(),
                        " Your Default Browser…"
                    ),
                    MakeDefaultBrowser,
                ),
                MenuItem::action("Settings…", ShowSettings),
                MenuItem::action("Extensions…", ManageExtensions),
                MenuItem::separator(),
                MenuItem::action(concat!("Hide ", crate::brand::name!()), Hide),
                MenuItem::action("Hide Others", HideOthers),
                MenuItem::separator(),
                MenuItem::action(concat!("Quit ", crate::brand::name!()), Quit),
            ],
        ),
        menu(
            "File",
            vec![
                MenuItem::action("New Tab", NewTab),
                MenuItem::action("New Window", NewWindow),
                MenuItem::action("New Private Window", NewPrivateWindow),
                MenuItem::action("Open Location…", FocusAddressBar),
                MenuItem::separator(),
                MenuItem::action("Close Tab", CloseTab),
                MenuItem::action("Reopen Closed Tab", ReopenClosedTab),
                MenuItem::separator(),
                MenuItem::action("Save as PDF…", SaveAsPdf),
                MenuItem::action("Print…", Print),
            ],
        ),
        menu(
            "Edit",
            vec![
                MenuItem::os_action("Undo", Undo, OsAction::Undo),
                MenuItem::os_action("Redo", Redo, OsAction::Redo),
                MenuItem::separator(),
                MenuItem::os_action("Cut", Cut, OsAction::Cut),
                MenuItem::os_action("Copy", Copy, OsAction::Copy),
                MenuItem::os_action("Paste", Paste, OsAction::Paste),
                MenuItem::action("Paste and Go", PasteAndGo),
                MenuItem::os_action("Select All", SelectAll, OsAction::SelectAll),
                MenuItem::separator(),
                MenuItem::action("Find…", Find),
                MenuItem::action("Find Next", FindNext),
                MenuItem::action("Find Previous", FindPrevious),
            ],
        ),
        menu(
            "View",
            vec![
                MenuItem::action("Toggle Sidebar", ToggleSidebar),
                MenuItem::action("Split View", ToggleSplitView),
                MenuItem::action("Show Extensions", ShowExtensions),
                MenuItem::action("Downloads", ShowDownloads),
                MenuItem::separator(),
                MenuItem::action("Reload Page", Reload),
                MenuItem::action("Hard Reload", HardReload),
                MenuItem::action("Stop Loading", StopLoading),
                MenuItem::separator(),
                MenuItem::action("Reader Mode", ReaderMode),
                MenuItem::action("Picture in Picture", PictureInPicture),
                MenuItem::separator(),
                MenuItem::action("Zoom In", ZoomIn),
                MenuItem::action("Zoom Out", ZoomOut),
                MenuItem::action("Actual Size", ZoomReset),
                MenuItem::separator(),
                MenuItem::action("Enter Full Screen", ToggleFullscreen),
                MenuItem::separator(),
                // What is for people building pages and extensions, out of
                // the way of everyone else.
                MenuItem::submenu(menu(
                    "Developer",
                    vec![
                        MenuItem::action("Developer Tools", DevTools),
                        MenuItem::action("View Page Source", ViewSource),
                        MenuItem::separator(),
                        MenuItem::action("Add Extension from Folder…", LoadUnpackedExtension),
                    ],
                )),
            ],
        ),
        // Where a Mac's browsers have it: after View.
        menu("History", history),
        menu(
            "Spaces",
            vec![
                MenuItem::action("New Space", NewSpace),
                MenuItem::action("Edit Space…", EditSpace),
                MenuItem::action("Delete Space…", DeleteSpace),
                MenuItem::separator(),
                MenuItem::action("Next Space", NextSpace),
                MenuItem::action("Previous Space", PreviousSpace),
            ],
        ),
        menu(
            "Tabs",
            vec![
                MenuItem::action("Pin / Unpin Tab", TogglePin),
                MenuItem::action("Duplicate Tab", DuplicateTab),
                MenuItem::action("Copy URL", CopyUrl),
                MenuItem::action("Copy URL as Markdown", CopyUrlAsMarkdown),
                MenuItem::separator(),
                MenuItem::action("Next Tab", NextTab),
                MenuItem::action("Previous Tab", PreviousTab),
                MenuItem::action("Last Used Tab", RecentTab),
                MenuItem::separator(),
                MenuItem::action("Mute All Tabs", MuteAllTabs),
                MenuItem::action("Unmute All Tabs", UnmuteAllTabs),
                MenuItem::separator(),
                MenuItem::action("Clear Unpinned Tabs", ClearUnpinnedTabs),
            ],
        ),
        // gpui hands the menu called Window to AppKit, which lists the open
        // windows at the end of it.
        menu(
            "Window",
            vec![
                MenuItem::action("Minimize", Minimize),
                MenuItem::action("Zoom", ZoomWindow),
                MenuItem::separator(),
                MenuItem::action("Bring All to Front", BringAllToFront),
            ],
        ),
        // Last, where a Mac app has it, and macOS adds its search to it.
        menu(
            "Help",
            vec![
                MenuItem::action("Send Feedback…", SendFeedback),
                MenuItem::action("Known Issues", ShowKnownIssues),
                MenuItem::separator(),
                MenuItem::action(
                    concat!(crate::brand::short_name!(), " Website"),
                    ShowWebsite,
                ),
                MenuItem::action("Privacy Policy", ShowPrivacyPolicy),
            ],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shortcut_is_one_gpui_can_read() {
        for keys in MACOS_SHORTCUTS.iter().chain(WINDOWS_SHORTCUTS.iter()) {
            assert!(gpui::Keystroke::parse(keys).is_ok(), "{keys}");
        }
    }

    #[test]
    fn no_two_commands_share_a_shortcut() {
        for table in [MACOS_SHORTCUTS, WINDOWS_SHORTCUTS] {
            let mut keys = table.to_vec();
            keys.sort_unstable();
            let total = keys.len();
            keys.dedup();
            assert_eq!(keys.len(), total);
        }
    }

    #[test]
    fn the_browser_keeps_its_shortcuts_but_leaves_editing_to_the_page() {
        let reserved = browser_shortcuts();
        #[cfg(not(target_os = "windows"))]
        {
            for keys in ["cmd-y", "cmd-shift-j", "cmd-p", "cmd-,", "cmd-u", "cmd-."] {
                assert!(reserved.contains(&keys.to_string()), "{keys}");
            }
            assert!(!reserved.contains(&"cmd-c".to_string()));
        }
        let win_reserved: Vec<&str> = WINDOWS_SHORTCUTS
            .iter()
            .copied()
            .filter(|keys| !WINDOWS_EDITING_SHORTCUTS.contains(keys))
            .collect();
        for keys in [
            "ctrl-t",
            "ctrl-w",
            "ctrl-shift-t",
            "ctrl-l",
            "ctrl-r",
            "f5",
            "ctrl-tab",
            "ctrl-1",
            "ctrl-9",
            "ctrl-shift-n",
            "f11",
            "f12",
            "ctrl-shift-i",
            "ctrl-shift-j",
            "alt-left",
            "alt-right",
        ] {
            assert!(win_reserved.contains(&keys), "{keys}");
        }
        for editing in ["ctrl-c", "ctrl-v", "ctrl-x", "ctrl-a", "ctrl-z", "ctrl-y"] {
            assert!(!win_reserved.contains(&editing), "{editing}");
        }
    }

    fn names(query: &str) -> Vec<&'static str> {
        matching_commands(query)
            .into_iter()
            .map(|command| command.name)
            .collect()
    }

    #[test]
    fn commands_are_found_by_how_their_names_start() {
        assert_eq!(names("close")[0], "Close Tab");
        assert_eq!(names("Copy u")[0], "Copy URL");
        assert_eq!(names("sett"), ["Settings"]);
    }

    #[test]
    fn a_word_in_the_name_finds_a_command() {
        assert_eq!(names("sidebar"), ["Toggle Sidebar"]);
        assert!(names("tab").contains(&"Close Tab"));
    }

    #[test]
    fn other_words_find_it_too_but_come_after_the_name() {
        assert_eq!(names("preferences"), ["Settings"]);
        let found = names("re");
        let position = |name: &str| found.iter().position(|found| *found == name).unwrap();
        assert!(position("Reload") < position("Hard Reload"));
        assert!(!found.contains(&"Forward"));
    }

    #[test]
    fn ads_lead_to_the_blocker() {
        assert_eq!(names("adblock"), ["Install uBlock Origin Lite"]);
    }

    #[test]
    fn the_old_extension_commands_are_still_there() {
        // Show Extensions joined them when the puzzle button went.
        assert_eq!(names("extensions").len(), 3);
        assert!(names("extensions").contains(&"Extensions"));
    }

    #[test]
    fn one_letter_or_nothing_finds_nothing() {
        assert!(names("").is_empty());
        assert!(names("r").is_empty());
        assert!(names("qqq").is_empty());
    }

    #[test]
    fn a_command_can_be_found_by_its_exact_name_only() {
        assert!(command_named("Settings").is_some());
        assert!(command_named("settings").is_none());
    }

    #[test]
    fn the_help_menu_comes_last_and_starts_with_feedback() {
        let menus = menus(&[]);
        let help = menus.last().unwrap();
        assert_eq!(help.name.as_ref(), "Help");
        let MenuItem::Action { name, .. } = &help.items[0] else {
            panic!("the first item is not a command");
        };
        assert_eq!(name.as_ref(), "Send Feedback…");
        assert_eq!(names("feedback"), ["Send Feedback"]);
        assert_eq!(names("bug")[0], "Send Feedback");
    }

    #[test]
    fn every_command_makes_its_action_and_no_name_is_used_twice() {
        let mut seen = std::collections::HashSet::new();
        for command in COMMANDS {
            assert!(seen.insert(command.name), "{}", command.name);
            assert!(!(command.action)().name().is_empty());
        }
    }
}
