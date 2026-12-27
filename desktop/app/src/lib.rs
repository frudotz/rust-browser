//! The browser: Chromium with a gpui shell. Its name is in `brand.rs`.
//!
//! The window is a sheet of glass. macOS blurs the desktop behind it, and the
//! sidebar sits directly on that blur. The page is a rounded card floating
//! next to it. CEF renders the page off-screen, so gpui can clip it, shadow
//! it, and draw on top of it like any other element.

mod actions;
mod agent;
mod app_icon;
mod archive;
mod assets;
mod brand;
mod browser;
mod browser_import;
mod calc;
mod command_bar;
mod crash;
mod crash_report;
mod default_browser;
mod dev;
mod downloads;
mod extensions;
mod feedback;
mod history;
mod keychain;
mod layout;
mod link_drop;
mod logging;
mod login_item;
mod memory;
mod move_to_applications;
mod notifications;
mod page_channel;
mod pip_window;
mod prefs;
mod reader;
mod restore;
mod routes;
mod screen_capture;
mod session;
mod settings;
mod site_settings;
mod spelling;
mod style;
mod sync;
mod system;
mod telemetry;
mod text_input;
mod theme;
mod updates;
mod url;
mod window_chrome;

use std::panic::{catch_unwind, AssertUnwindSafe};

use gpui::{
    point, prelude::*, px, size, App, Bounds, Global, TitlebarOptions, WindowBackgroundAppearance,
    WindowBounds, WindowHandle, WindowOptions,
};
use gpui_cef::{Runtime, RuntimeOptions};

use crate::{
    actions::*,
    assets::Assets,
    browser::{Arrivals, BrowserWindow, WindowStart},
    session::SavedWindow,
};

/// The browser engine, for what needs it from anywhere in the app.
pub struct Engine(pub Runtime);

impl Global for Engine {}

/// Opens a window at the place `start` says, or else in the middle of the
/// screen. A window that cannot open is logged here: there is nothing more
/// a caller could tell the user.
fn open_window(start: WindowStart, cx: &mut App) -> Option<WindowHandle<BrowserWindow>> {
    let options = window_options(&start, cx);
    let opened = cx.open_window(options, |window, cx| {
        cx.new(|cx| BrowserWindow::new(start, window, cx))
    });
    match opened {
        Ok(handle) => Some(handle),
        Err(error) => {
            log::error!("could not open a window: {error}");
            None
        }
    }
}

/// "Quit while downloads are in progress?", with Cancel first, so Return
/// keeps them going. gpui only gives Escape to a cancel button, and a cancel
/// button loses Return, so Escape does nothing here. Quit is answer 1.
fn ask_about_downloads(
    window: &mut gpui::Window,
    running: usize,
    cx: &mut App,
) -> futures::channel::oneshot::Receiver<usize> {
    window.prompt(
        gpui::PromptLevel::Warning,
        "Quit while downloads are in progress?",
        Some(&downloads::quit_warning(running)),
        &[
            gpui::PromptButton::new("Cancel"),
            gpui::PromptButton::new("Quit"),
        ],
        cx,
    )
}

/// Where a window goes and what frames it, for what it is to open with.
fn window_options(start: &WindowStart, cx: &App) -> WindowOptions {
    let place = start
        .saved()
        .and_then(|saved| browser::restored_place(saved, cx));
    let display_id = place.map(|(_, display)| display).or(start.display());
    // An agent's window opens where the person last left one, fitted to
    // the screen (`browser::agent_place`).
    let (bounds, display_id) = if start.is_agent() && start.bounds().is_none() {
        let (bounds, display) = browser::agent_place(cx);
        (Some(bounds), display)
    } else {
        (place.map(|(bounds, _)| bounds), display_id)
    };
    let bounds = bounds.unwrap_or_else(|| {
        WindowBounds::Windowed(
            start
                .bounds()
                .unwrap_or_else(|| Bounds::centered(None, size(px(1280.), px(860.)), cx)),
        )
    });
    // A first run is a smaller window, in the middle of the screen. It is
    // held at that size once it is open (`begin_onboarding`): a window made
    // unresizable from the start never shows its page.
    let first_run = !windows_smoke_enabled()
        && !start.is_private()
        && !start.is_agent()
        && browser::onboarding_is_next();
    let (bounds, display_id) = if first_run {
        let (width, height) = browser::ONBOARDING_WINDOW;
        let middle = Bounds::centered(None, size(px(width), px(height)), cx);
        (WindowBounds::Windowed(middle), None)
    } else {
        (bounds, display_id)
    };
    let title = if start.is_private() {
        concat!("Private – ", brand::name!())
    } else if start.is_agent() {
        concat!("Agent – ", brand::name!())
    } else {
        brand::NAME
    };
    WindowOptions {
        window_bounds: Some(bounds),
        display_id,
        // An agent's window does not come to the front or take the keyboard:
        // whoever opens it puts it behind the window in front
        // (`window_chrome::show_behind`).
        focus: !start.is_agent(),
        show: !start.is_agent(),
        titlebar: Some(TitlebarOptions {
            title: Some(title.into()),
            // The sidebar draws its own titlebar strip; keep only the
            // traffic lights, centered in it.
            appears_transparent: true,
            traffic_light_position: Some(point(
                px(style::TRAFFIC_LIGHTS_ORIGIN.0),
                px(style::TRAFFIC_LIGHTS_ORIGIN.1),
            )),
        }),
        window_background: WindowBackgroundAppearance::Blurred,
        // Below this the sidebar and the page no longer both fit.
        window_min_size: Some(size(px(720.), px(480.))),
        ..Default::default()
    }
}

/// The look of the space `start`'s window will open on: the one it showed
/// last, or the one the browser was last left in.
fn first_theme(start: &WindowStart) -> style::SpaceTheme {
    // The looks alone: the spaces' pin icons are not needed for a color.
    let (spaces, current) = prefs::space_looks();
    let showed = start.saved().and_then(|saved| saved.current_space);
    let space = spaces
        .iter()
        .find(|(id, _)| Some(*id) == showed)
        .or_else(|| spaces.get(current))
        .or_else(|| spaces.first());
    space.map_or_else(|| style::theme_preset(0), |(_, theme)| theme.clone())
}

/// A window where `start`'s window will be, with nothing in it yet, covered
/// in its space's color. The color is a cover over the window and not
/// something drawn in it: the window is on the screen before anything has
/// been drawn, and bare, it is light glass, which under a dark browser shows
/// as a flash. See [`launch`].
fn open_ahead(start: &WindowStart, cx: &mut App) -> Option<WindowHandle<BrowserWindow>> {
    let options = window_options(start, cx);
    let theme = first_theme(start);
    let opened = cx.open_window(options, |window, cx| {
        // Light or dark first: a space's color is not the same in both.
        style::set_appearance(window.appearance());
        window_chrome::set_ground(window, Some(theme.tint().0));
        cx.new(BrowserWindow::waiting)
    });
    match opened {
        Ok(handle) => Some(handle),
        Err(error) => {
            log::error!("could not open a window ahead of the engine: {error}");
            None
        }
    }
}

/// Fills in a window opened ahead of the engine, and says whether it did.
fn open_waiting(
    ahead: WindowHandle<BrowserWindow>,
    start: WindowStart,
    cx: &mut App,
) -> Option<WindowHandle<BrowserWindow>> {
    let opened = ahead.update(cx, |this, window, cx| {
        this.open(start, window, cx);
        // The cover goes once the browser has drawn itself under it: taken
        // away now, the window would be bare for the frame in between.
        window.on_next_frame(|window, _| window_chrome::set_ground(window, None));
    });
    match opened {
        Ok(()) => Some(ahead),
        Err(error) => {
            log::error!("could not fill in a window opened ahead of the engine: {error}");
            None
        }
    }
}

/// macOS sends addresses as soon as it can, which can be before anything
/// else in here has run.
fn listening_for_urls(application: gpui::Application, arrivals: Arrivals) -> gpui::Application {
    application.on_open_urls(move |urls| arrivals.arrive(urls));
    application
}

/// The windows a start opens: what the last run left, or one new one when it
/// left none. `None` is that new one, which opens with whatever addresses
/// launched the app, and those are not looked at until the engine is up.
struct FirstWindows {
    starts: Vec<Option<WindowStart>>,
    /// The windows opened ahead of the engine, one for each of `starts` and
    /// in their order, where that was done.
    ahead: Vec<Option<WindowHandle<BrowserWindow>>>,
    /// The tabs that were out in little windows.
    little: Vec<session::SavedLittle>,
    /// The tabs come back without loading: the last run did not quit, and a
    /// page may be why. See `restore.rs`.
    asleep: bool,
    notice: Option<restore::Notice>,
}

/// A folder of the old name's that could not be moved this launch, for the
/// first window to say so.
static NOT_MOVED: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Plans them. Not before this copy is known to be the one that stays: it
/// counts the launch against the last run (`restore::plan`) and takes the
/// note of a panic to report (`crash::last_run_notice`), both only once.
fn plan_first_windows() -> FirstWindows {
    // Marked as running before any of it is restored: see `load_to_run`.
    let session = session::load_to_run();
    let plan = restore::plan(session.clean_exit);
    let crash = crash::last_run_notice(plan.last_run_quit());
    // "On startup: open a new tab" applies after a run that quit. After one
    // that did not, what it had still comes back (`restore.rs`).
    let fresh = session.clean_exit && settings::current().startup == settings::Startup::New;
    let mut windows: Vec<_> = if fresh {
        Vec::new()
    } else {
        session
            .windows
            .into_iter()
            .filter(SavedWindow::worth_restoring)
            .collect()
    };
    let mut little = if fresh { Vec::new() } else { session.little };
    if plan.asleep {
        // A window made for them shows the space the browser was last in.
        let (spaces, current) = prefs::space_looks();
        let shown = spaces.get(current).or_else(|| spaces.first());
        let shown = shown.map(|(id, _)| *id);
        restore::little_into_window(&mut windows, std::mem::take(&mut little), shown);
    }
    let restored = windows.iter().any(SavedWindow::has_tabs);
    let mut starts: Vec<_> = windows
        .into_iter()
        .map(|saved| Some(WindowStart::restored(saved)))
        .collect();
    if starts.is_empty() {
        starts.push(None);
    }
    FirstWindows {
        starts,
        ahead: Vec::new(),
        little,
        asleep: plan.asleep,
        notice: restore::Notice::new(crash, &plan, restored, NOT_MOVED.get().cloned()),
    }
}

/// Brings back what the last run left, or opens a new window, each in the
/// window opened ahead for it where one was. A window that cannot come back
/// must not cost the others, and with none open at all there is nothing to
/// run.
fn open_first_windows(first: FirstWindows, arrivals: &Arrivals, cx: &mut App) {
    // Links that launched the app open with what comes back, or instead of
    // the home page.
    let mut urls = arrivals.take_waiting(cx);
    browser::restore_asleep(first.asleep, cx);
    let mut ahead = first.ahead.into_iter();
    let mut windows = Vec::new();
    for start in first.starts {
        let start = start.unwrap_or_else(|| WindowStart::arrived(std::mem::take(&mut urls)));
        let opened = match ahead.next().flatten() {
            Some(ahead) => open_waiting(ahead, start, cx),
            None => open_window(start, cx),
        };
        windows.extend(opened);
    }
    if windows.is_empty() {
        match open_window(WindowStart::arrived(std::mem::take(&mut urls)), cx) {
            Some(window) => windows.push(window),
            None => crash::fail_to_start("no window would open"),
        }
    }
    browser::restore_asleep(false, cx);
    browser::restore_little(first.little, cx);
    // For Start Without Restoring, which closes these and none opened later.
    // Before the links that launched the app open: one of those can get a
    // little window of its own, and that one did not come back.
    browser::note_came_back(cx);
    if !urls.is_empty() {
        browser::open_urls(urls, cx);
    }
    // The tabs those links became, here or as what a first window opened
    // with, are not from the last run: a fresh start keeps them.
    browser::launch_links_opened(cx);
    if let (Some(notice), Some(window)) = (first.notice, windows.first()) {
        window
            .update(cx, |this, _, cx| this.show_crash_notice(notice, cx))
            .ok();
    }
    // A first launch asks on the welcome page instead.
    if settings::current().onboarded && telemetry::should_ask() {
        if let Some(window) = windows.first() {
            window
                .update(cx, |this, _, cx| this.ask_about_usage_counts(cx))
                .ok();
        }
    }
}

/// Whether a copy of the browser already has the profile open, as far as can
/// be told without Chromium: its lock in the profile names the process that
/// holds it. A lock left by a copy that is gone names nobody alive.
fn another_copy_is_running() -> bool {
    brand::profile_dir().is_some_and(|dir| brand::profile_in_use(&dir))
}

/// Where a start has got to, and how long after `main` began, in the log
/// under `RUST_LOG=perf=debug`: for seeing where a launch's time goes.
fn startup_mark(step: &str) {
    static BEGAN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let began = BEGAN.get_or_init(std::time::Instant::now);
    log::debug!(target: "perf", "startup: {step} at {:.1} ms", began.elapsed().as_secs_f64() * 1000.);
}

/// The first thing a start does: opens the windows, empty, and leaves the
/// rest for [`finish_launch`] at their first frame.
///
/// macOS takes some tens of milliseconds to put a new window on the screen,
/// and the engine takes about as long again to start. With the engine first,
/// those came one after the other, and the window was made, drawn and then
/// waited for. Opened first and sent to macOS at once, the window is on its
/// way to the screen while the engine starts, and is there in its space's
/// color a moment before the browser is in it: nothing is done later than it
/// was, and the window is up sooner.
fn launch(cef: &Runtime, arrivals: &Arrivals, cx: &mut App) {
    startup_mark("the app is running");
    // Not ahead of the engine when a copy is already running: this one is
    // about to hand over and go, and a window that opens to close again is
    // worse than none. Nor behind other windows, where a window is not drawn
    // and its first frame may never come.
    // Dev tool: ORBIT_DEV_BACKGROUND=1 opens behind whatever is in
    // front, for test runs while someone is using the Mac.
    let in_front = crate::dev::var("ORBIT_DEV_BACKGROUND").is_err();
    // `open_ahead` is a macOS-only glass cover (`window_chrome::set_ground` +
    // `CATransaction::flush`). On Windows and Linux start CEF first so normal
    // launch follows the exact same window-open path as smoke mode.
    if cfg!(any(target_os = "windows", target_os = "linux"))
        || windows_smoke_enabled()
        || linux_smoke_enabled()
        || !in_front
        || another_copy_is_running()
    {
        finish_launch(cef, None, arrivals, in_front, cx);
        return;
    }
    // Only now that this copy looks to be the one that stays: planning
    // counts the launch and takes the last run's notes, which a copy that
    // only hands over and goes must leave for the one that is running.
    let mut first = plan_first_windows();
    first.ahead = first
        .starts
        .iter()
        .map(|start| match start {
            Some(start) => open_ahead(start, cx),
            None => open_ahead(&WindowStart::home(), cx),
        })
        .collect();
    cx.activate(true);
    window_chrome::tell_the_screen_now();
    startup_mark("windows opened ahead");
    let Some(frame_of) = first.ahead.iter().flatten().next().copied() else {
        finish_launch(cef, Some(first), arrivals, false, cx);
        return;
    };
    // Whichever comes first has the rest of the start, and the other finds
    // it taken: the frame nearly always, and the wait when the window is
    // somewhere it is not drawn, another desktop or behind a locked screen.
    // From the frame it is put off to the end of the turn: a window cannot
    // be asked for from inside its own frame, and the rest asks.
    let rest = std::rc::Rc::new(std::cell::Cell::new(Some((
        cef.clone(),
        first,
        arrivals.clone(),
    ))));
    let on_frame = rest.clone();
    let scheduled = frame_of.update(cx, |_, window, _| {
        window.on_next_frame(move |_, cx| {
            cx.defer(move |cx| {
                if let Some((cef, first, arrivals)) = on_frame.take() {
                    guarded(|| finish_launch(&cef, Some(first), &arrivals, false, cx));
                }
            });
        });
    });
    if let Err(error) = scheduled {
        log::error!("the first window went before its first frame: {error}");
    }
    cx.spawn(async move |cx| {
        cx.background_executor()
            .timer(std::time::Duration::from_millis(250))
            .await;
        cx.update(|cx| {
            if let Some((cef, first, arrivals)) = rest.take() {
                guarded(|| finish_launch(&cef, Some(first), &arrivals, false, cx));
            }
        });
    })
    .detach();
}

/// Runs a part of the start that gpui calls from inside AppKit, where a
/// panic cannot unwind: left alone it aborts with nothing said to anyone.
fn guarded(part: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(part)).is_err() {
        // In case restoring is what tripped: the next launch starts without
        // the session, and says where it was put. It is renamed, not
        // deleted, so it can be put back.
        let aside = session::set_aside();
        restore::note_set_aside(aside.as_deref());
        crash::fail_to_start("a panic during launch");
    }
}

/// Starts the engine, sets the app up, and opens the browser's windows: by
/// filling in those opened ahead, or new. `activate` brings the app to the
/// front, where [`launch`] has not already. Without `first` the windows are
/// planned here, once the engine has started and so no other copy is running.
fn finish_launch(
    cef: &Runtime,
    first: Option<FirstWindows>,
    arrivals: &Arrivals,
    activate: bool,
    cx: &mut App,
) {
    match cef.start(cx) {
        Ok(()) => {}
        // Orbit is running, and has what this launch was given.
        Err(gpui_cef::Error::AlreadyRunning) => {
            log::info!("another copy is running, leaving it to open this");
            std::process::exit(0);
        }
        Err(err) => crash::fail_to_start(&format!("the browser runtime would not start: {err}")),
    }
    startup_mark("the engine has started");
    let mut events = cx.to_async();
    cef.on_event(move |event| browser::on_runtime_event(event, &mut events));
    cx.set_global(Engine(cef.clone()));
    browser::init(cx);
    browser::start_notifications(cx);
    agent::init(cx);
    downloads::Downloads::init(cx);
    history::History::init(cx);

    actions::bind_keys(cx);
    text_input::bind_keys(cx);
    command_bar::bind_keys(cx);
    cx.set_menus(actions::menus(&[]));
    cx.set_dock_menu(actions::dock_menu());
    app_icon::apply(&settings::current().app_icon);
    theme::set_current(settings::current().theme());
    layout::set_current(settings::current().layout());
    pip_window::watch();
    // Not while a first run has the browser to itself.
    // With none open, the window that was closed last comes back.
    cx.on_action(|_: &NewWindow, cx| {
        if !browser::onboarding_under_way() {
            browser::open_or_bring_back(Vec::new(), cx);
        }
    });
    // A window takes these itself. They get here with none to take them.
    cx.on_action(|_: &NewTab, cx| bring_a_window_back(cx));
    cx.on_action(|_: &ReopenClosedTab, cx| bring_a_window_back(cx));
    cx.on_action(|_: &NewPrivateWindow, cx| match WindowStart::private() {
        _ if browser::onboarding_under_way() => {}
        Some(start) => {
            open_window(start, cx);
        }
        None => log::error!("could not make a private window's store"),
    });
    cx.on_action(|_: &MakeDefaultBrowser, cx| system::make_default_browser(cx));
    cx.on_action(|_: &BringAllToFront, cx| cx.activate(true));
    cx.on_action(|_: &Hide, cx| cx.hide());
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(updates::check_for_updates);
    feedback::init(cx);
    // Deferred: the window the shortcut went to is out of reach until the
    // action has been handled, and its tabs have to be saved too.
    // While something is downloading, quitting asks first: quitting would
    // cut the download off.
    cx.on_action(|_: &Quit, cx| cx.defer(quit_unless_downloading));
    // Quitting from the Dock or by logging out gets here without the Quit
    // action, after CEF has closed its browsers, so it can't ask about
    // downloads: gpui gives no way to say no to it. The webviews are still
    // there and still know their URLs and titles.
    cx.on_app_quit(|cx| {
        browser::finish_session(cx);
        async {}
    })
    .detach();
    // Closing the last window does not quit on macOS, as on any Mac app that
    // can have several: the browser stays in the Dock, downloads go on, and the
    // window comes back as it was (`browser::open_or_bring_back`).
    // On Windows and Linux there is no macOS Dock keeping windowless apps
    // alive, so closing the last window quits the app cleanly (saving the
    // session via `on_app_quit`).
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.on_action(|_: &ToggleFullscreen, cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, _| window.toggle_fullscreen());
            }
        });
    }

    startup_mark("set up, opening windows");
    #[cfg(target_os = "windows")]
    if windows_smoke::enabled() {
        windows_smoke::start(cx);
        if activate {
            cx.activate(true);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if linux_smoke::enabled() {
        linux_smoke::start(cx);
        if activate {
            cx.activate(true);
        }
        return;
    }
    let first = first.unwrap_or_else(plan_first_windows);
    open_first_windows(first, arrivals, cx);
    startup_mark("windows opened");
    updates::start();
    move_to_applications::offer(cx);
    telemetry::start(cx);
    if activate {
        cx.activate(true);
    }
}

/// Opens a window if the browser has none of its own open, the one that was
/// closed last if it was left running since.
fn bring_a_window_back(cx: &mut App) {
    if cx.has_global::<Engine>() && !browser::onboarding_under_way() && !browser::has_window(cx) {
        browser::open_or_bring_back(Vec::new(), cx);
        cx.activate(true);
    }
}

/// Asks whether to quit while downloads are still going. None when there is
/// nothing to ask: no downloads, or no window would open to ask in. Quit is
/// answer 1, as in [`ask_about_downloads`].
fn ask_to_quit(cx: &mut App) -> Option<futures::channel::oneshot::Receiver<usize>> {
    let running = downloads::Downloads::global(cx).read(cx).list().running();
    if running == 0 {
        return None;
    }
    // Downloads go on with every window closed, and then one comes back to
    // ask in.
    let window = cx
        .active_window()
        .or_else(|| cx.windows().first().copied())
        .or_else(|| browser::open_or_bring_back(Vec::new(), cx).map(Into::into));
    window.and_then(|window| {
        window
            .update(cx, |_, window, cx| ask_about_downloads(window, running, cx))
            .ok()
    })
}

/// Saves the session and quits, with nothing asked.
fn quit_now(cx: &mut App) {
    browser::finish_session(cx);
    cx.quit();
}

/// Quits, after asking if downloads are still going.
fn quit_unless_downloading(cx: &mut App) {
    let Some(answer) = ask_to_quit(cx) else {
        quit_now(cx);
        return;
    };
    cx.spawn(async move |cx| {
        if answer.await == Ok(1) {
            cx.update(quit_now);
        }
    })
    .detach();
}

fn windows_smoke_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows_smoke::enabled()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn windows_smoke_exit_code() -> i32 {
    #[cfg(target_os = "windows")]
    {
        windows_smoke::exit_code()
    }
    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

fn windows_smoke_cef_log_path() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows_smoke::cef_log_path()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

fn linux_smoke_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_smoke::enabled()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn linux_smoke_exit_code() -> i32 {
    #[cfg(target_os = "linux")]
    {
        linux_smoke::exit_code()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn linux_smoke_cef_log_path() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        linux_smoke::cef_log_path()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Bounded CI smoke mode for Linux (Strategy B1 CPU OSR under Xvfb): opens one
/// GPUI X11/Wayland window with one tab on `ORBIT_DEV_LINUX_SMOKE_URL`,
/// verifies GPUI painted a frame (`window.on_next_frame`), CEF loaded the page
/// in a sandboxed renderer subprocess (`no_sandbox = 0`), JS executed with the
/// expected title and non-zero viewport, and `RenderHandler::on_paint` produced
/// a `gpui::RenderImage` containing the solid magenta (`#ff00ff`) beacon pixels
/// (saved as PNG); then exercises GPUI -> `EntityInputHandler` -> CEF keyboard
/// and text forwarding (`"orbt"` + `ArrowLeft` + `"i"` -> `"orbit"`) and tab
/// open/close survival before logging `LINUX_SMOKE_OK` and quitting cleanly.
#[cfg(target_os = "linux")]
mod linux_smoke {
    use std::{
        io::Write as _,
        path::PathBuf,
        process::Command,
        sync::{
            atomic::{AtomicBool, AtomicI32, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };

    use gpui::{App, AppContext, Focusable as _, KeyUpEvent, Keystroke, PlatformInput};

    use crate::browser::WindowStart;

    const DEFAULT_TIMEOUT_SECS: u64 = 60;
    const SMOKE_PREFIX: &str = "linux-smoke:";
    const SMOKE_TYPED_PREFIX: &str = "linux-smoke-typed:";
    const SMOKE_TITLE: &str = "orbit-linux-smoke";
    const FALLBACK_SMOKE_URL: &str = "data:text/html;charset=utf-8,<title>orbit-linux-smoke</title><style>html,body{margin:0;width:100%;height:100%;background:%23ff00ff}</style><body><input id=smoke-input autofocus style='position:fixed;top:4px;left:4px;background:%23ff00ff;border:0;outline:0'></body>";
    const CEF_LOG_TAIL_LINES: usize = 120;
    const BEACON_INSET_PX: u32 = 16;
    const MIN_BEACON_PIXELS: usize = 1000;
    const SMOKE_KEYS: &[&str] = &["o", "r", "b", "t", "left", "i"];

    static EXIT_CODE: AtomicI32 = AtomicI32::new(0);

    pub fn enabled() -> bool {
        if !crate::dev::hooks_allowed() {
            return false;
        }
        let env_set = crate::dev::var("ORBIT_DEV_LINUX_SMOKE")
            .ok()
            .is_some_and(|v| !v.is_empty() && v != "0");
        env_set || std::env::args().any(|arg| arg == "--linux-smoke")
    }

    pub fn exit_code() -> i32 {
        EXIT_CODE.load(Ordering::Acquire)
    }

    pub fn cef_log_path() -> Option<PathBuf> {
        if !enabled() {
            return None;
        }
        crate::dev::var_os("GPUI_CEF_LOG")
            .map(PathBuf::from)
            .or_else(|| crate::brand::logs_dir().map(|dir| dir.join("cef-smoke.log")))
    }

    fn smoke_url() -> String {
        crate::dev::var("ORBIT_DEV_LINUX_SMOKE_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
            .unwrap_or_else(|| FALLBACK_SMOKE_URL.to_string())
    }

    fn screenshot_path() -> Option<PathBuf> {
        crate::dev::var_os("ORBIT_DEV_LINUX_SMOKE_SCREENSHOT")
            .map(PathBuf::from)
            .or_else(|| crate::brand::logs_dir().map(|dir| dir.join("linux-smoke.png")))
    }

    fn timeout() -> Duration {
        let secs = crate::dev::var("ORBIT_DEV_LINUX_SMOKE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&s| s > 0 && s <= 300)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        Duration::from_secs(secs)
    }

    fn url_matches_target(loaded_url: &str, target_url: &str) -> bool {
        if target_url.starts_with("data:") {
            loaded_url.starts_with("data:text/html")
        } else {
            let expected = target_url.trim_end_matches('/');
            loaded_url.trim_end_matches('/') == expected || loaded_url.starts_with(target_url)
        }
    }

    fn count_beacon_pixels(rgba: &[u8], width: u32, height: u32) -> (usize, usize) {
        if width == 0 || height == 0 {
            return (0, 0);
        }
        let inset_x = if width > BEACON_INSET_PX * 4 {
            BEACON_INSET_PX
        } else {
            0
        };
        let inset_y = if height > BEACON_INSET_PX * 4 {
            BEACON_INSET_PX
        } else {
            0
        };
        let x0 = inset_x as usize;
        let y0 = inset_y as usize;
        let x1 = (width - inset_x) as usize;
        let y1 = (height - inset_y) as usize;
        if x1 <= x0 || y1 <= y0 {
            return (0, 0);
        }
        let stride = width as usize;
        let mut matched = 0usize;
        let mut total = 0usize;
        for y in y0..y1 {
            let row = y * stride;
            for x in x0..x1 {
                let idx = (row + x) * 4;
                if idx + 3 >= rgba.len() {
                    continue;
                }
                let (r, g, b) = (rgba[idx], rgba[idx + 1], rgba[idx + 2]);
                total += 1;
                if r >= 220 && g <= 35 && b >= 220 {
                    matched += 1;
                }
            }
        }
        (matched, total)
    }

    fn save_capture_png(capture: &gpui_cef::LinuxFrameCapture) -> Result<PathBuf, String> {
        let Some(path) = screenshot_path() else {
            return Err("no screenshot path configured".into());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("create_dir_all({}) failed: {err}", parent.display()))?;
        }
        let image = image::RgbaImage::from_raw(capture.width, capture.height, capture.rgba.clone())
            .ok_or_else(|| {
                format!(
                    "RGBA buffer size mismatch for {}x{} capture",
                    capture.width, capture.height
                )
            })?;
        image
            .save_with_format(&path, image::ImageFormat::Png)
            .map_err(|err| format!("saving PNG {} failed: {err}", path.display()))?;
        Ok(path)
    }

    fn parse_js_viewport(payload: &str) -> Option<(u32, u32)> {
        let rest = payload.strip_prefix(SMOKE_PREFIX)?;
        let (state, rest) = rest.split_once(':')?;
        if state != "complete" {
            return None;
        }
        let (title, dims) = rest.split_once(':')?;
        if title != SMOKE_TITLE {
            return None;
        }
        let (w, h) = dims.split_once('x')?;
        let width = w.parse::<u32>().ok()?;
        let height = h.parse::<u32>().ok()?;
        (width > 0 && height > 0).then_some((width, height))
    }

    fn parse_typed_ack(payload: &str) -> Option<(String, bool, String)> {
        let rest = payload.strip_prefix(SMOKE_TYPED_PREFIX)?;
        let mut parts = rest.splitn(3, ':');
        let value = parts.next()?.to_string();
        let arrow_left = parts.next()? == "true";
        let post_status = parts.next()?.to_string();
        Some((value, arrow_left, post_status))
    }

    fn probe_script() -> String {
        gpui_cef::post_message_script(
            r#"'linux-smoke:' + document.readyState + ':' + document.title + ':' + window.innerWidth + 'x' + window.innerHeight"#,
        )
    }

    fn dump_process_snapshot() {
        let output = Command::new("ps").args(["-ef"]).output();
        match output {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let matching: Vec<&str> = text
                    .lines()
                    .filter(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower.contains("orbit") || lower.contains("chrome-sandbox")
                    })
                    .collect();
                eprintln!(
                    "=== Linux smoke process snapshot ({} matching) ===",
                    matching.len()
                );
                for line in matching {
                    eprintln!("{line}");
                }
            }
            Err(err) => {
                eprintln!("Linux smoke ps snapshot failed: {err}");
            }
        }
    }

    fn dump_cef_log_tail() {
        let Some(path) = cef_log_path() else {
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                let lines: Vec<&str> = content.lines().collect();
                let start = lines.len().saturating_sub(CEF_LOG_TAIL_LINES);
                eprintln!(
                    "=== CEF log tail ({}, showing {}/{} lines) ===",
                    path.display(),
                    lines.len() - start,
                    lines.len()
                );
                for line in &lines[start..] {
                    eprintln!("{line}");
                }
            }
            Err(err) => {
                eprintln!("could not read CEF smoke log {}: {err}", path.display());
            }
        }
    }

    struct BeaconSummary {
        viewport: (u32, u32),
        view_size_dip: (i32, i32),
        frame_size: (u32, u32),
        paint_count: u64,
        pump_ticks: u64,
        subprocess: Option<String>,
        matched: usize,
        total: usize,
        pct: f64,
        screenshot: String,
    }

    enum SmokeStage {
        WaitBeacon,
        WaitFocusFrame {
            beacon: BeaconSummary,
            focused_painted: Arc<AtomicBool>,
            requested_at: Instant,
        },
        SendKeys {
            beacon: BeaconSummary,
            next_key: usize,
        },
        WaitTypedAck {
            beacon: BeaconSummary,
        },
        WaitSecondTabReady {
            beacon: BeaconSummary,
            tab1_id: u64,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
        },
        WaitSecondTabClosed {
            beacon: BeaconSummary,
            tab1_id: u64,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
            settled_since: Option<Instant>,
        },
        WaitLastTabClosed {
            beacon: BeaconSummary,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
            settled_since: Option<Instant>,
        },
    }

    impl SmokeStage {
        fn name(&self) -> &'static str {
            match self {
                Self::WaitBeacon => "wait-beacon",
                Self::WaitFocusFrame { .. } => "wait-focus-frame",
                Self::SendKeys { .. } => "send-keys",
                Self::WaitTypedAck { .. } => "wait-typed-ack",
                Self::WaitSecondTabReady { .. } => "wait-second-tab-ready",
                Self::WaitSecondTabClosed { .. } => "wait-second-tab-closed",
                Self::WaitLastTabClosed { .. } => "wait-last-tab-closed",
            }
        }
    }

    fn dump_timeout_diagnostics(
        reason: &str,
        stage: &str,
        state: &gpui_cef::LinuxSmokeState,
        frame_ok: bool,
        viewport: Option<(u32, u32)>,
        typed_ack: Option<&(String, bool, String)>,
        tab_count: usize,
        active_tab: Option<u64>,
        capture_note: &str,
    ) {
        let line = format!(
            "{reason} stage={stage} gpui_frame={frame_ok} view_size_dip={:?} scale_factor={} \
             paint_count={} last_paint_size={:?} loaded_url={:?} load_started_url={:?} \
             main_frame_url={:?} current_url={:?} is_loading={} browser_is_loading={:?} \
             document_available={} loading_state_changes={} address_changes={} console_messages={} \
             last_load_error={:?} render_process_terminated={:?} \
             pump_ticks={} schedule_calls={} open_browsers={} \
             has_browser={} subprocess={:?} viewport={:?} typed_ack={typed_ack:?} \
             tab_count={tab_count} active_tab={active_tab:?} capture=({capture_note})",
            state.view_size_dip,
            state.scale_factor,
            state.paint_count,
            state.last_paint_size,
            state.loaded_url,
            state.load_started_url,
            state.main_frame_url,
            state.current_url,
            state.is_loading,
            state.browser_is_loading,
            state.document_available,
            state.loading_state_changes,
            state.address_changes,
            state.console_messages,
            state.last_load_error,
            state.render_process_terminated,
            state.pump_ticks,
            state.schedule_calls,
            gpui_cef::linux_open_browsers(),
            state.has_browser,
            state.browser_subprocess_path,
            viewport,
        );
        log::error!("{line}");
        eprintln!("{line}");
        dump_process_snapshot();
        dump_cef_log_tail();
        let _ = std::io::stderr().flush();
    }

    pub fn start(cx: &mut App) {
        EXIT_CODE.store(2, Ordering::Release);
        let target_url = smoke_url();
        log::info!("linux_smoke: starting target_url={target_url:?}");
        let Some(window_handle) =
            crate::open_window(WindowStart::urls(vec![target_url.clone()]), cx)
        else {
            log::error!("LINUX_SMOKE_FAIL could not open GPUI window");
            eprintln!("LINUX_SMOKE_FAIL could not open GPUI window");
            dump_cef_log_tail();
            let _ = std::io::stderr().flush();
            cx.quit();
            return;
        };

        let finished = Arc::new(AtomicBool::new(false));
        let gpui_frame = Arc::new(AtomicBool::new(false));
        let js_viewport = Arc::new(Mutex::new(None::<(u32, u32)>));
        let typed_ack = Arc::new(Mutex::new(None::<(String, bool, String)>));

        let gpui_frame_cb = gpui_frame.clone();
        let js_viewport_cb = js_viewport.clone();
        let typed_ack_cb = typed_ack.clone();
        let webview_weak = window_handle
            .update(cx, |this, window, cx| {
                window.on_next_frame(move |_, _| {
                    gpui_frame_cb.store(true, Ordering::Release);
                });
                let webview = this.active_webview_for_smoke();
                if let Some(ref view) = webview {
                    let viewport_slot = js_viewport_cb.clone();
                    let typed_slot = typed_ack_cb.clone();
                    cx.subscribe(view, move |_, _, event: &gpui_cef::WebviewEvent, _| {
                        if let gpui_cef::WebviewEvent::Message(payload) = event {
                            if let Some(dims) = parse_js_viewport(payload) {
                                if let Ok(mut guard) = viewport_slot.lock() {
                                    *guard = Some(dims);
                                }
                            } else if let Some(ack) = parse_typed_ack(payload) {
                                if let Ok(mut guard) = typed_slot.lock() {
                                    *guard = Some(ack);
                                }
                            }
                        }
                    })
                    .detach();
                }
                webview.map(|view| view.downgrade())
            })
            .ok()
            .flatten();

        let Some(webview_weak) = webview_weak else {
            log::error!("LINUX_SMOKE_FAIL active tab has no webview");
            eprintln!("LINUX_SMOKE_FAIL active tab has no webview");
            dump_cef_log_tail();
            let _ = std::io::stderr().flush();
            cx.quit();
            return;
        };

        let deadline = Instant::now() + timeout();
        let script = probe_script();
        cx.spawn(async move |cx| {
            let mut stage = SmokeStage::WaitBeacon;
            let mut last_probe: Option<Instant> = None;
            let mut last_capture_try: Option<Instant> = None;
            let mut last_capture_note = String::from("not-attempted");
            let mut render_died_at: Option<Instant> = None;

            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(80))
                    .await;
                if finished.load(Ordering::Acquire) {
                    return;
                }
                let done = cx.update(|cx| {
                    let frame_ok = gpui_frame.load(Ordering::Acquire);
                    let window_state = window_handle.read(cx).ok().map(|this| {
                        (
                            this.tab_count_for_smoke(),
                            this.active_tab_id_for_smoke(),
                            this.active_webview_for_smoke(),
                        )
                    });
                    let Some((tab_count, active_tab, active_webview)) = window_state else {
                        let line = format!(
                            "LINUX_SMOKE_FAIL window closed unexpectedly during stage={} open_browsers={}",
                            stage.name(),
                            gpui_cef::linux_open_browsers()
                        );
                        log::error!("{line}");
                        eprintln!("{line}");
                        dump_cef_log_tail();
                        let _ = std::io::stderr().flush();
                        EXIT_CODE.store(2, Ordering::Release);
                        finished.store(true, Ordering::Release);
                        cx.quit();
                        return true;
                    };

                    let fallback_webview = active_webview
                        .clone()
                        .or_else(|| webview_weak.upgrade());
                    let state = fallback_webview
                        .as_ref()
                        .map(|view| view.read(cx).linux_smoke_state())
                        .unwrap_or_default();

                    match &mut stage {
                        SmokeStage::WaitBeacon => {
                            let loaded_ok = state
                                .loaded_url
                                .as_deref()
                                .is_some_and(|url| url_matches_target(url, &target_url))
                                && !state.is_loading;
                            if frame_ok && state.has_browser && state.paint_count > 0 && loaded_ok {
                                let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                                if let Some((vw, vh)) = viewport {
                                    if last_capture_try.is_none_or(|at| {
                                        at.elapsed() >= Duration::from_millis(200)
                                    }) {
                                        last_capture_try = Some(Instant::now());
                                        let capture_res = fallback_webview
                                            .as_ref()
                                            .ok_or_else(|| "missing webview".to_string())
                                            .and_then(|view| {
                                                view.read(cx).capture_linux_frame_rgba()
                                            });
                                        match capture_res {
                                            Ok(capture) => {
                                                let (matched, total) = count_beacon_pixels(
                                                    &capture.rgba,
                                                    capture.width,
                                                    capture.height,
                                                );
                                                let pct = if total > 0 {
                                                    (matched as f64 * 100.0) / (total as f64)
                                                } else {
                                                    0.0
                                                };
                                                last_capture_note = format!(
                                                    "osr_on_paint size={}x{} beacon={}/{} ({:.1}%)",
                                                    capture.width,
                                                    capture.height,
                                                    matched,
                                                    total,
                                                    pct
                                                );
                                                if matched >= MIN_BEACON_PIXELS
                                                    && matched * 4 >= total
                                                {
                                                    match save_capture_png(&capture) {
                                                        Ok(path) => {
                                                            let focused_painted =
                                                                Arc::new(AtomicBool::new(false));
                                                            if let Some(view) =
                                                                webview_weak.upgrade()
                                                            {
                                                                let flag = focused_painted.clone();
                                                                let _ = AppContext::update_window(
                                                                    cx,
                                                                    window_handle.into(),
                                                                    |_, window, cx| {
                                                                        let focus =
                                                                            view.focus_handle(cx);
                                                                        window.focus(&focus, cx);
                                                                        window.on_next_frame(
                                                                            move |_, _| {
                                                                                flag.store(
                                                                                    true,
                                                                                    Ordering::Release,
                                                                                );
                                                                            },
                                                                        );
                                                                        window.refresh();
                                                                    },
                                                                );
                                                                view.read(cx).eval(
                                                                    "document.getElementById('smoke-input')?.focus()",
                                                                );
                                                            }
                                                            stage = SmokeStage::WaitFocusFrame {
                                                                beacon: BeaconSummary {
                                                                    viewport: (vw, vh),
                                                                    view_size_dip: state
                                                                        .view_size_dip,
                                                                    frame_size: (
                                                                        capture.width,
                                                                        capture.height,
                                                                    ),
                                                                    paint_count: state.paint_count,
                                                                    pump_ticks: state.pump_ticks,
                                                                    subprocess: state
                                                                        .browser_subprocess_path
                                                                        .clone(),
                                                                    matched,
                                                                    total,
                                                                    pct,
                                                                    screenshot: path
                                                                        .display()
                                                                        .to_string(),
                                                                },
                                                                focused_painted,
                                                                requested_at: Instant::now(),
                                                            };
                                                        }
                                                        Err(err) => {
                                                            let line = format!(
                                                                "LINUX_SMOKE_FAIL save_capture_png: {err}"
                                                            );
                                                            log::error!("{line}");
                                                            eprintln!("{line}");
                                                            let _ = std::io::stderr().flush();
                                                            EXIT_CODE.store(2, Ordering::Release);
                                                            finished.store(true, Ordering::Release);
                                                            cx.quit();
                                                            return true;
                                                        }
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                last_capture_note = format!("capture-error:{err}");
                                            }
                                        }
                                    }
                                } else if last_probe
                                    .is_none_or(|at| at.elapsed() >= Duration::from_millis(400))
                                {
                                    if let Some(view) = webview_weak.upgrade() {
                                        view.read(cx).eval(&script);
                                    }
                                    last_probe = Some(Instant::now());
                                }
                            }
                        }
                        SmokeStage::WaitFocusFrame {
                            focused_painted,
                            requested_at,
                            ..
                        } => {
                            if focused_painted.load(Ordering::Acquire)
                                || requested_at.elapsed() >= Duration::from_secs(2)
                            {
                                if let Some(view) = webview_weak.upgrade() {
                                    view.read(cx)
                                        .eval("document.getElementById('smoke-input')?.focus()");
                                }
                                let prev = std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                if let SmokeStage::WaitFocusFrame { beacon, .. } = prev {
                                    stage = SmokeStage::SendKeys {
                                        beacon,
                                        next_key: 0,
                                    };
                                }
                            }
                        }
                        SmokeStage::SendKeys { next_key, .. } => {
                            if let Some(&key_spec) = SMOKE_KEYS.get(*next_key) {
                                if let Ok(keystroke) = Keystroke::parse(key_spec) {
                                    // Not `WindowHandle::update`: that leases the root
                                    // `BrowserWindow`, and synchronous key dispatch runs its
                                    // listeners, which update it again (double-lease panic).
                                    let _ = AppContext::update_window(cx, window_handle.into(), |_, window, cx| {
                                        if let Some(view) = webview_weak.upgrade() {
                                            let focus = view.focus_handle(cx);
                                            if !focus.is_focused(window) {
                                                window.focus(&focus, cx);
                                            }
                                        }
                                        window.dispatch_keystroke(keystroke.clone(), cx);
                                        // Queue KeyUp behind `ime.rs`'s `cx.defer_in` so CEF
                                        // always receives RAWKEYDOWN -> CHAR -> KEYUP in order.
                                        window.defer(cx, move |window, cx| {
                                            window.dispatch_event(
                                                PlatformInput::KeyUp(KeyUpEvent { keystroke }),
                                                cx,
                                            );
                                        });
                                    });
                                }
                                *next_key += 1;
                                if *next_key >= SMOKE_KEYS.len() {
                                    let prev =
                                        std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::SendKeys { beacon, .. } = prev {
                                        stage = SmokeStage::WaitTypedAck { beacon };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitTypedAck { .. } => {
                            let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                            if let Some((value, arrow_left, post_status)) = ack {
                                if value == "orbit"
                                    && arrow_left
                                    && (post_status == "200" || post_status == "local")
                                {
                                    let Some(tab1_id) = active_tab else {
                                        let line = "LINUX_SMOKE_FAIL missing active tab id";
                                        log::error!("{line}");
                                        eprintln!("{line}");
                                        let _ = std::io::stderr().flush();
                                        EXIT_CODE.store(2, Ordering::Release);
                                        finished.store(true, Ordering::Release);
                                        cx.quit();
                                        return true;
                                    };
                                    let _ = window_handle.update(cx, |this, window, cx| {
                                        this.open_tab_for_smoke(target_url.clone(), window, cx);
                                    });
                                    let prev =
                                        std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::WaitTypedAck { beacon } = prev {
                                        stage = SmokeStage::WaitSecondTabReady {
                                            beacon,
                                            tab1_id,
                                            typed_value: value,
                                            arrow_left,
                                            post_status,
                                        };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitSecondTabReady { tab1_id, .. } => {
                            let tab1 = *tab1_id;
                            let second_ready = tab_count == 2
                                && active_tab.is_some_and(|id| id != tab1)
                                && state.has_browser
                                && gpui_cef::linux_open_browsers() >= 2;
                            if second_ready {
                                let _ = window_handle.update(cx, |_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(crate::actions::CloseTab), cx);
                                });
                                let prev = std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                if let SmokeStage::WaitSecondTabReady {
                                    beacon,
                                    tab1_id,
                                    typed_value,
                                    arrow_left,
                                    post_status,
                                } = prev
                                {
                                    stage = SmokeStage::WaitSecondTabClosed {
                                        beacon,
                                        tab1_id,
                                        typed_value,
                                        arrow_left,
                                        post_status,
                                        settled_since: None,
                                    };
                                }
                            }
                        }
                        SmokeStage::WaitSecondTabClosed {
                            tab1_id,
                            settled_since,
                            ..
                        } => {
                            let closed_ok = tab_count == 1
                                && active_tab == Some(*tab1_id)
                                && gpui_cef::linux_open_browsers() == 1;
                            if closed_ok {
                                let since = *settled_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_millis(400) {
                                    let _ = window_handle.update(cx, |_, window, cx| {
                                        window.dispatch_action(
                                            Box::new(crate::actions::CloseTab),
                                            cx,
                                        );
                                    });
                                    let prev =
                                        std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::WaitSecondTabClosed {
                                        beacon,
                                        typed_value,
                                        arrow_left,
                                        post_status,
                                        ..
                                    } = prev
                                    {
                                        stage = SmokeStage::WaitLastTabClosed {
                                            beacon,
                                            typed_value,
                                            arrow_left,
                                            post_status,
                                            settled_since: None,
                                        };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitLastTabClosed {
                            beacon,
                            typed_value,
                            arrow_left,
                            post_status,
                            settled_since,
                        } => {
                            let last_closed_ok = tab_count == 0
                                && active_tab.is_none()
                                && gpui_cef::linux_open_browsers() == 0;
                            if last_closed_ok {
                                let since = *settled_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_millis(400) {
                                    let (vw, vh) = beacon.viewport;
                                    let (dw, dh) = beacon.view_size_dip;
                                    let (fw, fh) = beacon.frame_size;
                                    let line = format!(
                                        "LINUX_SMOKE_OK title={SMOKE_TITLE} url={target_url} \
                                         viewport={vw}x{vh} view_dip={dw}x{dh} osr_frame={fw}x{fh} \
                                         paint_count={} pump_ticks={} \
                                         typed={typed_value:?} arrow_left={arrow_left} post_status={post_status} \
                                         tab_close_survived=true last_tab_close_survived=true \
                                         open_browsers={} subprocess={:?} \
                                         beacon_pixels={}/{} ({:.1}%) screenshot={:?}",
                                        beacon.paint_count,
                                        beacon.pump_ticks,
                                        gpui_cef::linux_open_browsers(),
                                        beacon.subprocess,
                                        beacon.matched,
                                        beacon.total,
                                        beacon.pct,
                                        beacon.screenshot,
                                    );
                                    log::info!("{line}");
                                    println!("{line}");
                                    eprintln!("{line}");
                                    let _ = std::io::stdout().flush();
                                    let _ = std::io::stderr().flush();
                                    EXIT_CODE.store(0, Ordering::Release);
                                    finished.store(true, Ordering::Release);
                                    cx.quit();
                                    return true;
                                }
                            }
                        }
                    }

                    if state.render_process_terminated.is_some() {
                        let died = *render_died_at.get_or_insert_with(Instant::now);
                        if died.elapsed() >= Duration::from_secs(1) {
                            let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                            let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                            dump_timeout_diagnostics(
                                "LINUX_SMOKE_RENDERER_TERMINATED",
                                stage.name(),
                                &state,
                                frame_ok,
                                viewport,
                                ack.as_ref(),
                                tab_count,
                                active_tab,
                                &last_capture_note,
                            );
                            EXIT_CODE.store(2, Ordering::Release);
                            finished.store(true, Ordering::Release);
                            cx.quit();
                            return true;
                        }
                    }

                    if Instant::now() >= deadline {
                        if let Some(ref view) = fallback_webview {
                            if let Ok(capture) = view.read(cx).capture_linux_frame_rgba() {
                                let saved = save_capture_png(&capture);
                                let (matched, total) =
                                    count_beacon_pixels(&capture.rgba, capture.width, capture.height);
                                last_capture_note = format!(
                                    "osr_on_paint size={}x{} beacon={}/{} saved={:?}",
                                    capture.width,
                                    capture.height,
                                    matched,
                                    total,
                                    saved.as_ref().map(|p| p.display().to_string())
                                );
                            }
                        }
                        let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                        let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                        dump_timeout_diagnostics(
                            "LINUX_SMOKE_TIMEOUT",
                            stage.name(),
                            &state,
                            frame_ok,
                            viewport,
                            ack.as_ref(),
                            tab_count,
                            active_tab,
                            &last_capture_note,
                        );
                        EXIT_CODE.store(2, Ordering::Release);
                        finished.store(true, Ordering::Release);
                        cx.quit();
                        return true;
                    }
                    false
                });
                if done {
                    return;
                }
            }
        })
        .detach();
    }
}

/// Bounded CI smoke mode for Windows: opens one GPUI window with one tab on
/// `ORBIT_DEV_WINDOWS_SMOKE_URL` (local HTTP server in CI, or an inline
/// `data:text/html` magenta beacon fallback), verifies GPUI painted a frame,
/// CEF created a non-empty child `HWND` and finished loading the page, JS ran
/// inside the sandboxed renderer with the expected title and a non-zero
/// viewport, and captures the top-level window via `PrintWindow`/`BitBlt` to
/// assert the solid magenta (`#ff00ff`) beacon pixels actually appear inside
/// the child `HWND` region and writes the PNG artifact; logs `WINDOWS_SMOKE_OK`
/// and quits cleanly.
#[cfg(target_os = "windows")]
mod windows_smoke {
    use std::{
        io::Write as _,
        path::PathBuf,
        process::Command,
        sync::{
            atomic::{AtomicBool, AtomicI32, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };

    use gpui::{App, Focusable as _};

    use crate::browser::WindowStart;

    const DEFAULT_TIMEOUT_SECS: u64 = 45;
    const SMOKE_PREFIX: &str = "windows-smoke:";
    const SMOKE_TYPED_PREFIX: &str = "windows-smoke-typed:";
    const SMOKE_TITLE: &str = "orbit-win-smoke";
    const FALLBACK_SMOKE_URL: &str = "data:text/html;charset=utf-8,<title>orbit-win-smoke</title><style>html,body{margin:0;width:100%;height:100%;background:%23ff00ff}</style><body><input id=smoke-input autofocus style='position:fixed;top:4px;left:4px;background:%23ff00ff;border:0;outline:0'></body>";
    const CEF_LOG_TAIL_LINES: usize = 120;
    // Inset past the 12-DIP rounded corners (24px at 200% DPI) when sampling
    // the solid magenta beacon interior.
    const BEACON_INSET_PX: i32 = 24;
    const MIN_BEACON_PIXELS: usize = 1000;
    /// Synthetic Win32 keystrokes ("orbt", ArrowLeft, "i" -> "orbit") sent via
    /// `PostMessageW(WM_KEYDOWN/WM_KEYUP)` through GPUI's real message loop.
    const SMOKE_KEYS: &[(u16, bool)] = &[
        (0x4F, false), // 'o'
        (0x52, false), // 'r'
        (0x42, false), // 'b'
        (0x54, false), // 't'
        (0x25, true),  // VK_LEFT (extended)
        (0x49, false), // 'i'
    ];
    const CAPTION_GLYPH_DELTA: i32 = 40;
    const MIN_CAPTION_GLYPH_PIXELS: usize = 6;

    static EXIT_CODE: AtomicI32 = AtomicI32::new(0);

    pub fn enabled() -> bool {
        if !crate::dev::hooks_allowed() {
            return false;
        }
        let env_set = crate::dev::var("ORBIT_DEV_WINDOWS_SMOKE")
            .ok()
            .is_some_and(|v| !v.is_empty() && v != "0");
        env_set || std::env::args().any(|arg| arg == "--windows-smoke")
    }

    pub fn exit_code() -> i32 {
        EXIT_CODE.load(Ordering::Acquire)
    }

    pub fn cef_log_path() -> Option<PathBuf> {
        if !enabled() {
            return None;
        }
        crate::dev::var_os("GPUI_CEF_LOG")
            .map(PathBuf::from)
            .or_else(|| crate::brand::logs_dir().map(|dir| dir.join("cef-smoke.log")))
    }

    fn smoke_url() -> String {
        crate::dev::var("ORBIT_DEV_WINDOWS_SMOKE_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
            .unwrap_or_else(|| FALLBACK_SMOKE_URL.to_string())
    }

    fn screenshot_path() -> Option<PathBuf> {
        crate::dev::var_os("ORBIT_DEV_WINDOWS_SMOKE_SCREENSHOT")
            .map(PathBuf::from)
            .or_else(|| crate::brand::logs_dir().map(|dir| dir.join("windows-smoke.png")))
    }

    fn timeout() -> Duration {
        let secs = crate::dev::var("ORBIT_DEV_WINDOWS_SMOKE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&s| s > 0 && s <= 300)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        Duration::from_secs(secs)
    }

    fn url_matches_target(loaded_url: &str, target_url: &str) -> bool {
        if target_url.starts_with("data:") {
            loaded_url.starts_with("data:text/html")
        } else {
            let expected = target_url.trim_end_matches('/');
            loaded_url.trim_end_matches('/') == expected || loaded_url.starts_with(target_url)
        }
    }

    /// Counts solid magenta (`#ff00ff`) beacon pixels inside `child_rect` in a
    /// top-down RGBA capture of the top-level window client area.
    fn count_beacon_pixels(
        rgba: &[u8],
        width: u32,
        height: u32,
        child_rect: (i32, i32, i32, i32),
    ) -> (usize, usize) {
        let (rx, ry, rw, rh) = child_rect;
        if rw <= 0 || rh <= 0 || width == 0 || height == 0 {
            return (0, 0);
        }
        let inset_x = if rw > BEACON_INSET_PX * 4 {
            BEACON_INSET_PX
        } else {
            0
        };
        let inset_y = if rh > BEACON_INSET_PX * 4 {
            BEACON_INSET_PX
        } else {
            0
        };
        let x0 = (rx + inset_x).clamp(0, width as i32) as usize;
        let y0 = (ry + inset_y).clamp(0, height as i32) as usize;
        let x1 = (rx + rw - inset_x).clamp(0, width as i32) as usize;
        let y1 = (ry + rh - inset_y).clamp(0, height as i32) as usize;
        if x1 <= x0 || y1 <= y0 {
            return (0, 0);
        }
        let stride = width as usize;
        let mut matched = 0usize;
        let mut total = 0usize;
        for y in y0..y1 {
            let row = y * stride;
            for x in x0..x1 {
                let idx = (row + x) * 4;
                if idx + 3 >= rgba.len() {
                    continue;
                }
                let r = rgba[idx];
                let g = rgba[idx + 1];
                let b = rgba[idx + 2];
                total += 1;
                if r >= 220 && g <= 35 && b >= 220 {
                    matched += 1;
                }
            }
        }
        (matched, total)
    }

    fn is_magenta(r: u8, g: u8, b: u8) -> bool {
        r >= 220 && g <= 35 && b >= 220
    }

    /// Checks that the very top-left corner pixel of `child_rect` is NOT
    /// magenta, confirming `SetWindowRgn` clipped the rounded corner to the
    /// GPUI backdrop underneath.
    fn is_top_left_corner_clipped(
        rgba: &[u8],
        width: u32,
        height: u32,
        child_rect: (i32, i32, i32, i32),
    ) -> bool {
        let (rx, ry, rw, rh) = child_rect;
        if rw <= 0 || rh <= 0 || width == 0 || height == 0 {
            return false;
        }
        let x = rx.clamp(0, width as i32 - 1) as usize;
        let y = ry.clamp(0, height as i32 - 1) as usize;
        let idx = (y * width as usize + x) * 4;
        if idx + 3 >= rgba.len() {
            return false;
        }
        !is_magenta(rgba[idx], rgba[idx + 1], rgba[idx + 2])
    }

    /// Counts non-background foreground glyph pixels inside each of the three
    /// top-right Windows caption buttons (Minimize, Maximize/Restore, Close).
    fn count_caption_button_pixels(
        rgba: &[u8],
        width: u32,
        height: u32,
        scale_factor: f32,
    ) -> (usize, usize, usize) {
        let scale = if scale_factor.is_finite() && scale_factor > 0. {
            scale_factor
        } else {
            1.
        };
        let btn_w = (crate::window_chrome::WINDOWS_CAPTION_BUTTON_WIDTH * scale)
            .round()
            .max(1.) as i32;
        let btn_h = (crate::window_chrome::WINDOWS_TITLEBAR_HEIGHT * scale)
            .round()
            .max(1.) as i32;
        let w = width as i32;
        let h = height as i32;
        if w < btn_w * 3 || h < btn_h {
            return (0, 0, 0);
        }
        let stride = width as usize;
        let count_rect = |bx: i32| -> usize {
            let bg_x = (bx + 3).clamp(0, w - 1) as usize;
            let bg_y = 3_i32.clamp(0, h - 1) as usize;
            let bg_idx = (bg_y * stride + bg_x) * 4;
            if bg_idx + 3 >= rgba.len() {
                return 0;
            }
            let (bg_r, bg_g, bg_b) = (
                rgba[bg_idx] as i32,
                rgba[bg_idx + 1] as i32,
                rgba[bg_idx + 2] as i32,
            );
            let x0 = (bx + 4).clamp(0, w) as usize;
            let x1 = (bx + btn_w - 4).clamp(0, w) as usize;
            let y0 = 4_i32.clamp(0, h) as usize;
            let y1 = (btn_h - 4).clamp(0, h) as usize;
            let mut fg_pixels = 0usize;
            for y in y0..y1 {
                let row = y * stride;
                for x in x0..x1 {
                    let idx = (row + x) * 4;
                    if idx + 3 >= rgba.len() {
                        continue;
                    }
                    let delta = (rgba[idx] as i32 - bg_r).abs()
                        + (rgba[idx + 1] as i32 - bg_g).abs()
                        + (rgba[idx + 2] as i32 - bg_b).abs();
                    if delta >= CAPTION_GLYPH_DELTA {
                        fg_pixels += 1;
                    }
                }
            }
            fg_pixels
        };
        let min_px = count_rect(w - btn_w * 3);
        let max_px = count_rect(w - btn_w * 2);
        let close_px = count_rect(w - btn_w);
        (min_px, max_px, close_px)
    }

    fn save_capture_png(capture: &gpui_cef::WindowsWindowCapture) -> Result<PathBuf, String> {
        let Some(path) = screenshot_path() else {
            return Err("no screenshot path configured".into());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("create_dir_all({}) failed: {err}", parent.display()))?;
        }
        let image = image::RgbaImage::from_raw(capture.width, capture.height, capture.rgba.clone())
            .ok_or_else(|| {
                format!(
                    "RGBA buffer size mismatch for {}x{} capture",
                    capture.width, capture.height
                )
            })?;
        image
            .save_with_format(&path, image::ImageFormat::Png)
            .map_err(|err| format!("saving PNG {} failed: {err}", path.display()))?;
        Ok(path)
    }

    fn parse_js_viewport(payload: &str) -> Option<(u32, u32)> {
        let rest = payload.strip_prefix(SMOKE_PREFIX)?;
        let (state, rest) = rest.split_once(':')?;
        if state != "complete" {
            return None;
        }
        let (title, dims) = rest.split_once(':')?;
        if title != SMOKE_TITLE {
            return None;
        }
        let (w, h) = dims.split_once('x')?;
        let width = w.parse::<u32>().ok()?;
        let height = h.parse::<u32>().ok()?;
        (width > 0 && height > 0).then_some((width, height))
    }

    fn probe_script() -> String {
        gpui_cef::post_message_script(
            r#"'windows-smoke:' + document.readyState + ':' + document.title + ':' + window.innerWidth + 'x' + window.innerHeight"#,
        )
    }

    fn dump_process_snapshot() {
        let needle = crate::brand::NAME.to_ascii_lowercase();
        let output = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output();
        match output {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let matching: Vec<&str> = text
                    .lines()
                    .filter(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower.contains(&needle) || lower.contains("bootstrap")
                    })
                    .collect();
                eprintln!(
                    "=== Windows smoke process snapshot ({} matching) ===",
                    matching.len()
                );
                log::error!(
                    "Windows smoke process snapshot ({} matching): {}",
                    matching.len(),
                    matching.join(" | ")
                );
                for line in matching {
                    eprintln!("{line}");
                }
            }
            Err(err) => {
                log::error!("Windows smoke tasklist snapshot failed: {err}");
                eprintln!("Windows smoke tasklist snapshot failed: {err}");
            }
        }
    }

    fn dump_cef_log_tail() {
        let Some(path) = cef_log_path() else {
            return;
        };
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                let lines: Vec<&str> = content.lines().collect();
                let start = lines.len().saturating_sub(CEF_LOG_TAIL_LINES);
                eprintln!(
                    "=== CEF log tail ({}, showing {}/{} lines) ===",
                    path.display(),
                    lines.len() - start,
                    lines.len()
                );
                log::error!(
                    "CEF log tail ({}, showing {}/{} lines):",
                    path.display(),
                    lines.len() - start,
                    lines.len()
                );
                for line in &lines[start..] {
                    eprintln!("{line}");
                    log::error!("CEF: {line}");
                }
            }
            Err(err) => {
                log::error!("could not read CEF smoke log {}: {err}", path.display());
                eprintln!("could not read CEF smoke log {}: {err}", path.display());
            }
        }
    }

    fn parse_typed_ack(payload: &str) -> Option<(String, bool, String)> {
        let rest = payload.strip_prefix(SMOKE_TYPED_PREFIX)?;
        let mut parts = rest.splitn(3, ':');
        let value = parts.next()?.to_string();
        let arrow_left = parts.next()? == "true";
        let post_status = parts.next()?.to_string();
        Some((value, arrow_left, post_status))
    }

    struct BeaconSummary {
        viewport: (u32, u32),
        bounds: (i32, i32),
        child_rect: (i32, i32, i32, i32),
        corner_radius_px: i32,
        corner_clipped: bool,
        caption_buttons: (usize, usize, usize),
        parent_hwnd: isize,
        child_hwnd: isize,
        pump_ticks: u64,
        subprocess: Option<String>,
        capture_method: &'static str,
        matched: usize,
        total: usize,
        pct: f64,
        screenshot: String,
    }

    enum SmokeStage {
        WaitBeacon,
        SendKeys {
            beacon: BeaconSummary,
            started_at: Instant,
            next_key: usize,
            last_focus_try: Option<Instant>,
            key_target_hwnd: isize,
            focus_matched: bool,
        },
        WaitTypedAck {
            beacon: BeaconSummary,
            key_target_hwnd: isize,
            focus_matched: bool,
        },
        WaitSecondTabReady {
            beacon: BeaconSummary,
            tab1_id: u64,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
            key_target_hwnd: isize,
            focus_matched: bool,
        },
        WaitSecondTabClosed {
            beacon: BeaconSummary,
            tab1_id: u64,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
            key_target_hwnd: isize,
            focus_matched: bool,
            settled_since: Option<Instant>,
        },
        WaitLastTabClosed {
            beacon: BeaconSummary,
            typed_value: String,
            arrow_left: bool,
            post_status: String,
            key_target_hwnd: isize,
            focus_matched: bool,
            settled_since: Option<Instant>,
        },
    }

    impl SmokeStage {
        fn name(&self) -> &'static str {
            match self {
                Self::WaitBeacon => "wait-beacon",
                Self::SendKeys { .. } => "send-keys",
                Self::WaitTypedAck { .. } => "wait-typed-ack",
                Self::WaitSecondTabReady { .. } => "wait-second-tab-ready",
                Self::WaitSecondTabClosed { .. } => "wait-second-tab-closed",
                Self::WaitLastTabClosed { .. } => "wait-last-tab-closed",
            }
        }
    }

    fn dump_timeout_diagnostics(
        reason: &str,
        stage: &str,
        state: &gpui_cef::WindowsSmokeState,
        frame_ok: bool,
        viewport: Option<(u32, u32)>,
        typed_ack: Option<&(String, bool, String)>,
        tab_count: usize,
        active_tab: Option<u64>,
        capture_note: &str,
    ) {
        let line = format!(
            "{reason} stage={stage} gpui_frame={frame_ok} parent_hwnd=0x{:x} child_hwnd=0x{:x} \
             focused_hwnd=0x{:x} bounds={:?} child_rect={:?} loaded_url={:?} load_started_url={:?} \
             main_frame_url={:?} current_url={:?} is_loading={} browser_is_loading={:?} \
             document_available={} loading_state_changes={} address_changes={} console_messages={} \
             last_load_error={:?} render_process_terminated={:?} \
             pump_hwnd=0x{:x} pump_ticks={} schedule_calls={} open_browsers={} \
             has_browser={} subprocess={:?} viewport={:?} typed_ack={typed_ack:?} \
             tab_count={tab_count} active_tab={active_tab:?} capture=({capture_note})",
            state.parent_hwnd,
            state.child_hwnd,
            state.focused_hwnd,
            state.bounds,
            state.child_rect,
            state.loaded_url,
            state.load_started_url,
            state.main_frame_url,
            state.current_url,
            state.is_loading,
            state.browser_is_loading,
            state.document_available,
            state.loading_state_changes,
            state.address_changes,
            state.console_messages,
            state.last_load_error,
            state.render_process_terminated,
            state.pump_hwnd,
            state.pump_ticks,
            state.schedule_calls,
            gpui_cef::windows_open_browsers(),
            state.has_browser,
            state.browser_subprocess_path,
            viewport
        );
        log::error!("{line}");
        eprintln!("{line}");
        dump_process_snapshot();
        dump_cef_log_tail();
        let _ = std::io::stderr().flush();
    }

    pub fn start(cx: &mut App) {
        EXIT_CODE.store(2, Ordering::Release);
        let target_url = smoke_url();
        log::info!("windows_smoke: starting target_url={target_url:?}");
        let Some(window_handle) =
            crate::open_window(WindowStart::urls(vec![target_url.clone()]), cx)
        else {
            log::error!("WINDOWS_SMOKE_FAIL could not open GPUI window");
            eprintln!("WINDOWS_SMOKE_FAIL could not open GPUI window");
            dump_cef_log_tail();
            let _ = std::io::stderr().flush();
            cx.quit();
            return;
        };

        let finished = Arc::new(AtomicBool::new(false));
        let gpui_frame = Arc::new(AtomicBool::new(false));
        let js_viewport = Arc::new(Mutex::new(None::<(u32, u32)>));
        let typed_ack = Arc::new(Mutex::new(None::<(String, bool, String)>));

        let gpui_frame_cb = gpui_frame.clone();
        let js_viewport_cb = js_viewport.clone();
        let typed_ack_cb = typed_ack.clone();
        let webview_weak = window_handle
            .update(cx, |this, window, cx| {
                window.on_next_frame(move |_, _| {
                    gpui_frame_cb.store(true, Ordering::Release);
                });
                let webview = this.active_webview_for_smoke();
                if let Some(ref view) = webview {
                    let viewport_slot = js_viewport_cb.clone();
                    let typed_slot = typed_ack_cb.clone();
                    cx.subscribe(view, move |_, _, event: &gpui_cef::WebviewEvent, _| {
                        if let gpui_cef::WebviewEvent::Message(payload) = event {
                            if let Some(dims) = parse_js_viewport(payload) {
                                if let Ok(mut guard) = viewport_slot.lock() {
                                    *guard = Some(dims);
                                }
                            } else if let Some(ack) = parse_typed_ack(payload) {
                                if let Ok(mut guard) = typed_slot.lock() {
                                    *guard = Some(ack);
                                }
                            }
                        }
                    })
                    .detach();
                }
                webview.map(|view| view.downgrade())
            })
            .ok()
            .flatten();

        let Some(webview_weak) = webview_weak else {
            log::error!("WINDOWS_SMOKE_FAIL active tab has no webview");
            eprintln!("WINDOWS_SMOKE_FAIL active tab has no webview");
            dump_cef_log_tail();
            let _ = std::io::stderr().flush();
            cx.quit();
            return;
        };

        let deadline = Instant::now() + timeout();
        let script = probe_script();
        cx.spawn(async move |cx| {
            let mut stage = SmokeStage::WaitBeacon;
            let mut last_probe: Option<Instant> = None;
            let mut last_capture_try: Option<Instant> = None;
            let mut last_capture_note = String::from("not-attempted");
            let mut render_died_at: Option<Instant> = None;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                if finished.load(Ordering::Acquire) {
                    return;
                }
                let done = cx.update(|cx| {
                    let frame_ok = gpui_frame.load(Ordering::Acquire);
                    let window_state = window_handle.read(cx).ok().map(|this| {
                        (
                            this.tab_count_for_smoke(),
                            this.active_tab_id_for_smoke(),
                            this.active_webview_for_smoke(),
                        )
                    });
                    let Some((tab_count, active_tab, active_webview)) = window_state else {
                        let line = format!(
                            "WINDOWS_SMOKE_FAIL window closed unexpectedly during stage={} open_browsers={}",
                            stage.name(),
                            gpui_cef::windows_open_browsers()
                        );
                        log::error!("{line}");
                        eprintln!("{line}");
                        dump_cef_log_tail();
                        let _ = std::io::stderr().flush();
                        EXIT_CODE.store(2, Ordering::Release);
                        finished.store(true, Ordering::Release);
                        cx.quit();
                        return true;
                    };

                    let fallback_webview = active_webview
                        .clone()
                        .or_else(|| webview_weak.upgrade());
                    let state = fallback_webview
                        .as_ref()
                        .map(|view| view.read(cx).windows_smoke_state())
                        .unwrap_or_default();

                    match &mut stage {
                        SmokeStage::WaitBeacon => {
                            let bounds_ok = state.bounds.is_some_and(|(w, h)| w > 0 && h > 0);
                            let loaded_ok = state
                                .loaded_url
                                .as_deref()
                                .is_some_and(|url| url_matches_target(url, &target_url))
                                && !state.is_loading;
                            let hwnd_ok = state.parent_hwnd != 0 && state.child_hwnd != 0;

                            if frame_ok && hwnd_ok && bounds_ok && loaded_ok {
                                let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                                if let Some((vw, vh)) = viewport {
                                    if last_capture_try.is_none_or(|at| {
                                        at.elapsed() >= Duration::from_millis(200)
                                    }) {
                                        last_capture_try = Some(Instant::now());
                                        match gpui_cef::capture_windows_client_rgba(
                                            state.parent_hwnd,
                                        ) {
                                            Ok(capture) => {
                                                let child_rect = state.child_rect.unwrap_or((
                                                    0,
                                                    0,
                                                    capture.width as i32,
                                                    capture.height as i32,
                                                ));
                                                let (matched, total) = count_beacon_pixels(
                                                    &capture.rgba,
                                                    capture.width,
                                                    capture.height,
                                                    child_rect,
                                                );
                                                let pct = if total > 0 {
                                                    (matched as f64 * 100.0) / (total as f64)
                                                } else {
                                                    0.0
                                                };
                                                let (min_px, max_px, close_px) =
                                                    count_caption_button_pixels(
                                                        &capture.rgba,
                                                        capture.width,
                                                        capture.height,
                                                        state.scale_factor,
                                                    );
                                                let buttons_ok = min_px >= MIN_CAPTION_GLYPH_PIXELS
                                                    && max_px >= MIN_CAPTION_GLYPH_PIXELS
                                                    && close_px >= MIN_CAPTION_GLYPH_PIXELS;
                                                let corner_clipped = state.corner_radius_px > 0
                                                    && is_top_left_corner_clipped(
                                                        &capture.rgba,
                                                        capture.width,
                                                        capture.height,
                                                        child_rect,
                                                    );
                                                last_capture_note = format!(
                                                    "method={} size={}x{} child_rect={:?} beacon={}/{} ({:.1}%) \
                                                     corner_radius_px={} corner_clipped={} \
                                                     caption_buttons=min:{min_px}/max:{max_px}/close:{close_px}",
                                                    capture.method,
                                                    capture.width,
                                                    capture.height,
                                                    child_rect,
                                                    matched,
                                                    total,
                                                    pct,
                                                    state.corner_radius_px,
                                                    corner_clipped,
                                                );
                                                if matched >= MIN_BEACON_PIXELS
                                                    && matched * 4 >= total
                                                    && buttons_ok
                                                    && corner_clipped
                                                {
                                                    match save_capture_png(&capture) {
                                                        Ok(path) => {
                                                            if let Some(view) =
                                                                webview_weak.upgrade()
                                                            {
                                                                let _ = window_handle.update(
                                                                    cx,
                                                                    |_, window, cx| {
                                                                        let focus =
                                                                            view.focus_handle(cx);
                                                                        window.focus(&focus, cx);
                                                                    },
                                                                );
                                                                view.read(cx).eval(
                                                                    "document.getElementById('smoke-input')?.focus()",
                                                                );
                                                            }
                                                            stage = SmokeStage::SendKeys {
                                                                beacon: BeaconSummary {
                                                                    viewport: (vw, vh),
                                                                    bounds: state
                                                                        .bounds
                                                                        .unwrap_or((0, 0)),
                                                                    child_rect,
                                                                    corner_radius_px: state
                                                                        .corner_radius_px,
                                                                    corner_clipped,
                                                                    caption_buttons: (
                                                                        min_px, max_px, close_px,
                                                                    ),
                                                                    parent_hwnd: state.parent_hwnd,
                                                                    child_hwnd: state.child_hwnd,
                                                                    pump_ticks: state.pump_ticks,
                                                                    subprocess: state
                                                                        .browser_subprocess_path
                                                                        .clone(),
                                                                    capture_method: capture.method,
                                                                    matched,
                                                                    total,
                                                                    pct,
                                                                    screenshot: path
                                                                        .display()
                                                                        .to_string(),
                                                                },
                                                                started_at: Instant::now(),
                                                                next_key: 0,
                                                                last_focus_try: Some(
                                                                    Instant::now(),
                                                                ),
                                                                key_target_hwnd: 0,
                                                                focus_matched: false,
                                                            };
                                                        }
                                                        Err(err) => {
                                                            let line = format!(
                                                                "WINDOWS_SMOKE_FAIL save_capture_png: {err}"
                                                            );
                                                            log::error!("{line}");
                                                            eprintln!("{line}");
                                                            let _ = std::io::stderr().flush();
                                                            EXIT_CODE.store(2, Ordering::Release);
                                                            finished.store(true, Ordering::Release);
                                                            cx.quit();
                                                            return true;
                                                        }
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                last_capture_note = format!("capture-error:{err}");
                                            }
                                        }
                                    }
                                } else if last_probe
                                    .is_none_or(|at| at.elapsed() >= Duration::from_millis(500))
                                {
                                    if let Some(view) = webview_weak.upgrade() {
                                        view.read(cx).eval(&script);
                                    }
                                    last_probe = Some(Instant::now());
                                }
                            }
                        }
                        SmokeStage::SendKeys {
                            started_at,
                            next_key,
                            last_focus_try,
                            key_target_hwnd,
                            focus_matched,
                            ..
                        } => {
                            let focused_in_child = gpui_cef::is_windows_descendant(
                                state.child_hwnd,
                                state.focused_hwnd,
                            );
                            if focused_in_child {
                                *focus_matched = true;
                            }
                            if !focused_in_child && started_at.elapsed() < Duration::from_secs(2) {
                                if last_focus_try
                                    .is_none_or(|at| at.elapsed() >= Duration::from_millis(300))
                                {
                                    *last_focus_try = Some(Instant::now());
                                    if let Some(view) = webview_weak.upgrade() {
                                        let _ = window_handle.update(cx, |_, window, cx| {
                                            let focus = view.focus_handle(cx);
                                            window.focus(&focus, cx);
                                        });
                                        view.read(cx).eval(
                                            "document.getElementById('smoke-input')?.focus()",
                                        );
                                    }
                                }
                            } else if let Some(&(vk, extended)) = SMOKE_KEYS.get(*next_key) {
                                match gpui_cef::post_windows_key_to_webview(
                                    state.child_hwnd,
                                    vk,
                                    extended,
                                ) {
                                    Ok(target) => {
                                        *key_target_hwnd = target;
                                        *next_key += 1;
                                    }
                                    Err(err) => {
                                        let line = format!(
                                            "WINDOWS_SMOKE_FAIL post_windows_key_to_webview: {err}"
                                        );
                                        log::error!("{line}");
                                        eprintln!("{line}");
                                        let _ = std::io::stderr().flush();
                                        EXIT_CODE.store(2, Ordering::Release);
                                        finished.store(true, Ordering::Release);
                                        cx.quit();
                                        return true;
                                    }
                                }
                                if *next_key >= SMOKE_KEYS.len() {
                                    let prev = std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::SendKeys {
                                        beacon,
                                        key_target_hwnd,
                                        focus_matched,
                                        ..
                                    } = prev
                                    {
                                        stage = SmokeStage::WaitTypedAck {
                                            beacon,
                                            key_target_hwnd,
                                            focus_matched,
                                        };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitTypedAck { .. } => {
                            let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                            if let Some((value, arrow_left, post_status)) = ack {
                                if value == "orbit"
                                    && arrow_left
                                    && (post_status == "200" || post_status == "local")
                                {
                                    let Some(tab1_id) = active_tab else {
                                        let line =
                                            "WINDOWS_SMOKE_FAIL missing active tab id before tab-close check";
                                        log::error!("{line}");
                                        eprintln!("{line}");
                                        let _ = std::io::stderr().flush();
                                        EXIT_CODE.store(2, Ordering::Release);
                                        finished.store(true, Ordering::Release);
                                        cx.quit();
                                        return true;
                                    };
                                    let _ = window_handle.update(cx, |this, window, cx| {
                                        this.open_tab_for_smoke(target_url.clone(), window, cx);
                                    });
                                    let prev = std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::WaitTypedAck {
                                        beacon,
                                        key_target_hwnd,
                                        focus_matched,
                                    } = prev
                                    {
                                        stage = SmokeStage::WaitSecondTabReady {
                                            beacon,
                                            tab1_id,
                                            typed_value: value,
                                            arrow_left,
                                            post_status,
                                            key_target_hwnd,
                                            focus_matched,
                                        };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitSecondTabReady { tab1_id, .. } => {
                            let tab1 = *tab1_id;
                            let second_ready = tab_count == 2
                                && active_tab.is_some_and(|id| id != tab1)
                                && state.has_browser
                                && state.child_hwnd != 0
                                && gpui_cef::windows_open_browsers() >= 2;
                            if second_ready {
                                let _ = window_handle.update(cx, |_, window, cx| {
                                    window.dispatch_action(
                                        Box::new(crate::actions::CloseTab),
                                        cx,
                                    );
                                });
                                let prev = std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                if let SmokeStage::WaitSecondTabReady {
                                    beacon,
                                    tab1_id,
                                    typed_value,
                                    arrow_left,
                                    post_status,
                                    key_target_hwnd,
                                    focus_matched,
                                } = prev
                                {
                                    stage = SmokeStage::WaitSecondTabClosed {
                                        beacon,
                                        tab1_id,
                                        typed_value,
                                        arrow_left,
                                        post_status,
                                        key_target_hwnd,
                                        focus_matched,
                                        settled_since: None,
                                    };
                                }
                            }
                        }
                        SmokeStage::WaitSecondTabClosed {
                            tab1_id,
                            settled_since,
                            ..
                        } => {
                            let closed_ok = tab_count == 1
                                && active_tab == Some(*tab1_id)
                                && gpui_cef::windows_open_browsers() == 1;
                            if closed_ok {
                                let since = *settled_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_millis(500) {
                                    let _ = window_handle.update(cx, |_, window, cx| {
                                        window.dispatch_action(
                                            Box::new(crate::actions::CloseTab),
                                            cx,
                                        );
                                    });
                                    let prev =
                                        std::mem::replace(&mut stage, SmokeStage::WaitBeacon);
                                    if let SmokeStage::WaitSecondTabClosed {
                                        beacon,
                                        typed_value,
                                        arrow_left,
                                        post_status,
                                        key_target_hwnd,
                                        focus_matched,
                                        ..
                                    } = prev
                                    {
                                        stage = SmokeStage::WaitLastTabClosed {
                                            beacon,
                                            typed_value,
                                            arrow_left,
                                            post_status,
                                            key_target_hwnd,
                                            focus_matched,
                                            settled_since: None,
                                        };
                                    }
                                }
                            }
                        }
                        SmokeStage::WaitLastTabClosed {
                            beacon,
                            typed_value,
                            arrow_left,
                            post_status,
                            key_target_hwnd,
                            focus_matched,
                            settled_since,
                        } => {
                            let last_closed_ok = tab_count == 0
                                && active_tab.is_none()
                                && gpui_cef::windows_open_browsers() == 0;
                            if last_closed_ok {
                                let since = *settled_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_millis(500) {
                                    let (vw, vh) = beacon.viewport;
                                    let (bw, bh) = beacon.bounds;
                                    let (min_px, max_px, close_px) = beacon.caption_buttons;
                                    let line = format!(
                                        "WINDOWS_SMOKE_OK title={SMOKE_TITLE} url={target_url} \
                                         viewport={vw}x{vh} bounds={bw}x{bh} child_rect={:?} \
                                         corner_radius_px={} corner_clipped={} \
                                         caption_buttons=min:{min_px}/max:{max_px}/close:{close_px} \
                                         parent_hwnd=0x{:x} child_hwnd=0x{:x} pump_ticks={} \
                                         key_target_hwnd=0x{:x} focus_matched={} \
                                         typed={typed_value:?} arrow_left={arrow_left} post_status={post_status} \
                                         tab_close_survived=true last_tab_close_survived=true \
                                         open_browsers={} subprocess={:?} capture_method={} \
                                         beacon_pixels={}/{} ({:.1}%) screenshot={:?}",
                                        beacon.child_rect,
                                        beacon.corner_radius_px,
                                        beacon.corner_clipped,
                                        beacon.parent_hwnd,
                                        beacon.child_hwnd,
                                        beacon.pump_ticks,
                                        key_target_hwnd,
                                        focus_matched,
                                        gpui_cef::windows_open_browsers(),
                                        beacon.subprocess,
                                        beacon.capture_method,
                                        beacon.matched,
                                        beacon.total,
                                        beacon.pct,
                                        beacon.screenshot,
                                    );
                                    log::info!("{line}");
                                    println!("{line}");
                                    eprintln!("{line}");
                                    let _ = std::io::stdout().flush();
                                    let _ = std::io::stderr().flush();
                                    EXIT_CODE.store(0, Ordering::Release);
                                    finished.store(true, Ordering::Release);
                                    cx.quit();
                                    return true;
                                }
                            }
                        }
                    }

                    if state.render_process_terminated.is_some() {
                        let died = *render_died_at.get_or_insert_with(Instant::now);
                        if died.elapsed() >= Duration::from_secs(1) {
                            if state.parent_hwnd != 0 {
                                if let Ok(capture) =
                                    gpui_cef::capture_windows_client_rgba(state.parent_hwnd)
                                {
                                    let _ = save_capture_png(&capture);
                                }
                            }
                            let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                            let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                            dump_timeout_diagnostics(
                                "WINDOWS_SMOKE_RENDERER_TERMINATED",
                                stage.name(),
                                &state,
                                frame_ok,
                                viewport,
                                ack.as_ref(),
                                tab_count,
                                active_tab,
                                &last_capture_note,
                            );
                            EXIT_CODE.store(2, Ordering::Release);
                            finished.store(true, Ordering::Release);
                            cx.quit();
                            return true;
                        }
                    }

                    if Instant::now() >= deadline {
                        if state.parent_hwnd != 0 {
                            if let Ok(capture) =
                                gpui_cef::capture_windows_client_rgba(state.parent_hwnd)
                            {
                                let saved = save_capture_png(&capture);
                                let child_rect = state.child_rect.unwrap_or((
                                    0,
                                    0,
                                    capture.width as i32,
                                    capture.height as i32,
                                ));
                                let (matched, total) = count_beacon_pixels(
                                    &capture.rgba,
                                    capture.width,
                                    capture.height,
                                    child_rect,
                                );
                                let (min_px, max_px, close_px) = count_caption_button_pixels(
                                    &capture.rgba,
                                    capture.width,
                                    capture.height,
                                    state.scale_factor,
                                );
                                let corner_clipped = state.corner_radius_px > 0
                                    && is_top_left_corner_clipped(
                                        &capture.rgba,
                                        capture.width,
                                        capture.height,
                                        child_rect,
                                    );
                                last_capture_note = format!(
                                    "method={} size={}x{} child_rect={:?} beacon={}/{} \
                                     corner_radius_px={} corner_clipped={} \
                                     caption_buttons=min:{min_px}/max:{max_px}/close:{close_px} saved={:?}",
                                    capture.method,
                                    capture.width,
                                    capture.height,
                                    child_rect,
                                    matched,
                                    total,
                                    state.corner_radius_px,
                                    corner_clipped,
                                    saved.as_ref().map(|p| p.display().to_string())
                                );
                            }
                        }
                        let viewport = js_viewport.lock().ok().and_then(|guard| *guard);
                        let ack = typed_ack.lock().ok().and_then(|guard| guard.clone());
                        dump_timeout_diagnostics(
                            "WINDOWS_SMOKE_TIMEOUT",
                            stage.name(),
                            &state,
                            frame_ok,
                            viewport,
                            ack.as_ref(),
                            tab_count,
                            active_tab,
                            &last_capture_note,
                        );
                        EXIT_CODE.store(2, Ordering::Release);
                        finished.store(true, Ordering::Release);
                        cx.quit();
                        return true;
                    }
                    false
                });
                if done {
                    return;
                }
            }
        })
        .detach();
    }
}

/// Entry point called by CEF's Windows `bootstrap.exe` sandbox loader
/// (`CEF_BOOTSTRAP_EXPORT int RunWinMain(HINSTANCE, LPWSTR, int, void*, cef_version_info_t*)`),
/// which supplies the Win32 `HINSTANCE` and `windows_sandbox_info` for both
/// the browser process and all sandboxed CEF subprocesses.
#[cfg(target_os = "windows")]
#[no_mangle]
pub unsafe extern "C" fn RunWinMain(
    instance: *mut std::ffi::c_void,
    _cmd_line: *mut u16,
    _show_cmd: i32,
    sandbox_info: *mut std::ffi::c_void,
    _version_info: *mut std::ffi::c_void,
) -> i32 {
    if sandbox_info.is_null() {
        eprintln!("CEF Windows sandbox bootstrap info is missing");
        return 1;
    }
    gpui_cef::set_windows_bootstrap(instance, sandbox_info);
    // Run sandboxed CEF child processes (renderer, GPU, utility, network)
    // immediately before any browser-process disk I/O (logging, prefs,
    // extensions) so AppContainer subprocesses never touch %LOCALAPPDATA%.
    if let Some(exit_code) = gpui_cef::execute_windows_subprocess() {
        return exit_code;
    }
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(code) => code,
        Err(_) => {
            eprintln!("orbit-browser panicked in RunWinMain");
            1
        }
    }
}

pub fn run() -> i32 {
    // Run sandboxed CEF child processes immediately when using self-reexec
    // fallback on Linux, before any browser-process disk or logging I/O runs.
    #[cfg(target_os = "linux")]
    if let Some(exit_code) = gpui_cef::execute_linux_subprocess() {
        return exit_code;
    }

    crash::install();

    // Before the log opens: opening it makes the new name's logs folder, and
    // a folder is only moved to where nothing is yet. What the move has to
    // say is logged once the log is open (`logging::early`). While the old
    // app is running nothing has moved, and nothing of the new name's is
    // made, the logs folder included, or it would be in the way next time.
    match brand::move_folders_from_old_name() {
        brand::Moved::Done => {}
        brand::Moved::OldIsRunning => brand::ask_to_quit_the_old_app(),
        brand::Moved::Failed(left) => {
            NOT_MOVED.set(left).ok();
        }
    }

    logging::init();
    dev::warn_if_ignored();
    startup_mark("main");
    prefs::keep_main_profile_default();

    if let Err(error) = extensions::write_core() {
        log::error!("could not set up extensions: {error}");
    }
    extensions::copy_native_hosts();

    let chosen = settings::current();
    startup_mark("files in place");

    // Only a signed macOS release has a stable identity for the Keychain to
    // trust. On Windows Chromium uses DPAPI / App-Bound Encryption natively.
    // See docs/release.md before changing who gets this.
    let use_keychain = cfg!(target_os = "macos") && option_env!("ORBIT_SIGNED_RELEASE").is_some();
    if use_keychain {
        // Before the engine looks for its key and, finding none, makes one.
        if let Some(profile) = brand::profile_dir() {
            keychain::bring_key_over(&profile);
        }
    }

    // 1. At the top of main: load CEF into the process. The real initialization
    //    happens inside run().
    let cef_log_file = dev::var_os("GPUI_CEF_LOG")
        .map(std::path::PathBuf::from)
        .or_else(windows_smoke_cef_log_path)
        .or_else(linux_smoke_cef_log_path);
    if let Some(parent) = cef_log_file.as_ref().and_then(|path| path.parent()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let runtime = match gpui_cef::init(RuntimeOptions {
        // Off by default: an open DevTools port lets any local process drive the
        // browser. ORBIT_DEBUG_PORT=9229 turns it on for development, and a
        // signed release never: see dev.rs.
        remote_debugging_port: dev::var("ORBIT_DEBUG_PORT")
            .ok()
            .and_then(|port| port.parse().ok()),
        // Where CEF writes its log is the launcher's to choose only where
        // development hooks are: see dev.rs. Windows smoke mode captures a
        // dedicated CEF log file so timeout diagnostics include Chromium logs.
        log_file: cef_log_file,
        // Our own profile: cookies, logins and history persist here. Without
        // it CEF falls back to a directory every CEF app on the Mac shares.
        cache_path: brand::profile_dir(),
        extensions_enabled: true,
        extensions: extensions::enabled_dirs(),
        use_keychain,
        keychain_item: use_keychain.then(keychain::item),
        // Chromium ignores a fake HOME for Downloads, and the smoke test needs
        // a scratch folder.
        download_dir: dev::var_os("ORBIT_DOWNLOAD_DIR")
            .map(Into::into)
            .or_else(|| chosen.downloads_dir.clone()),
        spellcheck_languages: if chosen.languages.is_empty() {
            spelling::languages()
        } else {
            chosen.languages.clone()
        },
        accept_languages: chosen.languages.clone(),
        // `open -a … --args --remote-debugging-port=…` or `--load-extension`
        // would otherwise reach Chromium, and with it every session in the
        // profile. The engine's own switches still go through.
        ignore_command_line: !dev::hooks_allowed(),
        dev_switches: dev::hooks_allowed(),
        ..Default::default()
    }) {
        Ok(runtime) => runtime,
        Err(err) => crash::fail_to_start(&format!("the browser runtime would not load: {err}")),
    };

    startup_mark("the engine is loaded");

    // Hand the closure a clone. Moving the value in would run cef_shutdown() the
    // moment the closure returns, taking the process with it.
    let cef = runtime.clone();
    let arrivals = Arrivals::default();
    let application = listening_for_urls(gpui_platform::application(), arrivals.clone());
    // A click on the Dock icon with no window showing.
    application.on_reopen(bring_a_window_back);
    application.with_assets(Assets).run(move |cx| {
        // 2. Inside gpui's run loop: the windows, and then the engine.
        guarded(|| launch(&cef, &arrivals, cx));
    });

    // 3. run() returned, so the message loop is done: shut CEF down.
    runtime.shutdown();
    if cfg!(target_os = "linux") {
        linux_smoke_exit_code()
    } else {
        windows_smoke_exit_code()
    }
}
