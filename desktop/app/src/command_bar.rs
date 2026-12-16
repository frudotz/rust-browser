//! The command bar, as Arc has it: one place to type an address or a search.
//! Cmd-T opens it centered, for a new tab; Cmd-L or a click on the address
//! opens it in place, grown out of the sidebar's URL field, for this tab.
//! Nothing behind it is dimmed, and a click anywhere else closes it.
//!
//! In place it is meant to read as the address field itself coming loose:
//! it starts as a likeness of the field, solid over it, and turns into the
//! bar as it leaves, on springs, and goes back the same way when it closes.
//! It is never see-through there: the field's edge would show through it.
//!
//! It opens in a borderless, see-through window of its own laid over the
//! browser window, so it can float above the page: a windowed page is a
//! native view that the browser window's own drawing cannot cover.
//!
//! Each keystroke ranks a copy of the history kept in memory (see
//! `history.rs`), so nothing here waits. Looking further back and asking the
//! search engine for suggestions happen after a pause in typing, and change
//! the list when they answer.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use gpui::{
    actions, div, img, prelude::*, px, rgba, Action, App, Context, Entity, EventEmitter,
    FocusHandle, Focusable, ImageSource, KeyBinding, MouseButton, Pixels, Point, RenderImage, Role,
    ScrollHandle, SharedString, Subscription, Task, Window,
};

use crate::{
    actions::{matching_commands, Command},
    history::{self, History},
    settings,
    style::*,
    text_input::{self, TextInput},
    url::{
        display_host, fill_template, is_address, keyword_search, normalize_url, own_page,
        parse_suggestions,
    },
};

actions!(
    command_bar,
    [
        Confirm,
        Dismiss,
        SelectNext,
        SelectPrevious,
        AcceptCompletion,
        ForgetSuggestion
    ]
);

const CONTEXT: &str = "CommandBar";
/// How many rows each kind of suggestion gets.
const MAX_HISTORY: usize = 5;
const MAX_COMMANDS: usize = 4;
/// How long typing has to pause before anything is looked up.
const LOOKUP_DELAY: Duration = Duration::from_millis(80);

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("enter", Confirm, Some(CONTEXT)),
        KeyBinding::new("escape", Dismiss, Some(CONTEXT)),
        KeyBinding::new("down", SelectNext, Some(CONTEXT)),
        KeyBinding::new("ctrl-n", SelectNext, Some(CONTEXT)),
        KeyBinding::new("up", SelectPrevious, Some(CONTEXT)),
        KeyBinding::new("ctrl-p", SelectPrevious, Some(CONTEXT)),
        KeyBinding::new("tab", AcceptCompletion, Some(CONTEXT)),
        // Chrome's key for it. On a Mac keyboard that is Shift-Fn-Backspace.
        KeyBinding::new("shift-delete", ForgetSuggestion, Some(CONTEXT)),
    ]);
}

/// What the browser should do once the bar closes.
pub enum CommandBarEvent {
    Open {
        url: String,
        new_tab: bool,
    },
    SwitchToTab(u64),
    /// Put this answer to a sum on the clipboard.
    CopyAnswer(String),
    /// A browser action, from the table in `actions.rs`.
    Run(Box<dyn Action>),
    Dismissed,
    /// The bar has finished going away, after any of the above: its window
    /// can close.
    Closed,
}

/// An open tab, as the bar offers it.
#[derive(Clone)]
pub struct TabEntry {
    pub id: u64,
    /// What the sidebar calls it, which is what the bar shows.
    pub title: String,
    /// What its page is titled. A renamed tab is found by either.
    pub page_title: String,
    pub url: String,
    pub icon: &'static str,
    pub favicon: Option<Arc<RenderImage>>,
}

#[derive(Clone)]
enum Suggestion {
    /// The answer to a sum that was typed.
    Answer(String),
    /// Go to what was typed, as an address.
    Go(String),
    /// Search for what was typed.
    Search(String),
    /// Search somewhere else, by keyword.
    Keyword {
        name: String,
        url: String,
        query: String,
    },
    /// A query the search engine suggests.
    Suggested(String),
    /// A page from history.
    Visited {
        title: String,
        url: String,
    },
    Tab(TabEntry),
    /// A tab that was archived.
    Archived(crate::archive::Archived),
    /// Something to do rather than somewhere to go.
    Command(&'static Command),
}

pub struct CommandBar {
    input: Entity<TextInput>,
    new_tab: bool,
    tabs: Vec<TabEntry>,
    suggestions: Vec<Suggestion>,
    selected: usize,
    /// Where the suggestions are scrolled to, when there are more than the
    /// window has room for under the field.
    list_scroll: ScrollHandle,
    /// The search engine's suggestions, and the query they are for.
    suggested: (String, Vec<String>),
    /// The pending lookups. Replacing them cancels the old ones, which is
    /// what debounces typing.
    fetch: Option<Task<()>>,
    history_lookup: Option<Task<()>>,
    /// What the query was last time, to tell typing from deleting.
    last_query: String,
    /// The text has changed since the bar opened: an address it opened with
    /// is not something being typed.
    typed: bool,
    /// The last change only took text away.
    deleting: bool,
    /// Where the query finishes, while it is showing after the cursor.
    completion: Option<history::Completion>,
    /// The key of the profile whose history this bar completes from: that of
    /// the space it opened in.
    profile: String,
    /// It opened in a private window: nothing typed goes to the search engine.
    private: bool,
    /// Set once the bar has acted, so closing its window does not report a
    /// second outcome.
    done: bool,
    /// How far out of the address field the bar is: 0 is the field, 1 the
    /// bar. A centered bar comes up and goes away by it.
    open: Spring,
    /// How tall the suggestions are, which follows how many there are.
    list: Spring,
    /// When the bar was first drawn, which is when it starts to show.
    shown: Option<Instant>,
    /// What the address field shows, which the bar starts and ends as: the
    /// address as the field has it, and whether in the field's bold. `None`
    /// is the field of an empty page, with its prompt.
    likeness: Option<(String, bool)>,
    /// When the bar began to go away, and whether it has said it is gone.
    closing: Option<Instant>,
    closed: bool,
    /// Where the sidebar's address field is, and how wide: the bar opens
    /// over it and grows out of it. None centers the bar.
    anchor: Option<(Point<Pixels>, f32)>,
    /// The space's theme: the bar is a card of the space it opens in, as
    /// the hover sidebar is.
    theme: SpaceTheme,
    _subscriptions: Vec<Subscription>,
}

/// How wide the bar gets over the sidebar's address field, at least.
const COMPACT_WIDTH: f32 = 460.;
/// How much of the window is left clear below the bar at its tallest, and
/// how few rows it shows however short the window is.
const BELOW: f32 = 28.;
const MIN_ROWS: f32 = 2.;
/// How long the bar takes to show over the field it starts as, so the
/// field's own text and buttons dissolve into the bar's.
const APPEAR: f32 = 0.09;
/// How far out of the field the bar is solid: nearer than this it is fading
/// back into the field on its way home.
const SOLID_FROM: f32 = 0.25;
/// The springs, as a period in seconds and a damping ratio. The bar comes
/// out with a little overshoot, which is what makes it look poured rather
/// than moved; it goes back, and follows its suggestions, without any.
const OPENING: (f32, f32) = (0.3, 0.76);
const CLOSING: (f32, f32) = (0.16, 1.);
/// The suggestions fold away ahead of the bar, so none are left to show
/// through as it fades into the field.
const FOLDING: (f32, f32) = (0.11, 1.);
const FOLLOWING: (f32, f32) = (0.2, 0.9);

/// A value on a damped spring. Aimed somewhere new while it is moving, it
/// keeps its speed, so nothing it drives ever jumps or stops dead.
#[derive(Clone, Copy)]
struct Spring {
    target: f32,
    /// Where it was, from the target, and how fast, when it was last aimed.
    offset: f32,
    velocity: f32,
    aimed: Instant,
    period: f32,
    damping: f32,
}

impl Spring {
    fn resting(value: f32) -> Self {
        Self {
            target: value,
            offset: 0.,
            velocity: 0.,
            aimed: Instant::now(),
            period: 1.,
            damping: 1.,
        }
    }

    /// Where it is now, and how fast it is going.
    fn state(&self) -> (f32, f32) {
        let t = self.aimed.elapsed().as_secs_f32() / time_stretch();
        let omega = std::f32::consts::TAU / self.period;
        // Just short of critical, so one formula does for both.
        let zeta = self.damping.min(0.999);
        let swing = omega * (1. - zeta * zeta).sqrt();
        let a = self.offset;
        let b = (self.velocity + zeta * omega * a) / swing;
        let decay = (-zeta * omega * t).exp();
        let (sin, cos) = (swing * t).sin_cos();
        (
            self.target + decay * (a * cos + b * sin),
            decay * ((b * swing - zeta * omega * a) * cos - (a * swing + zeta * omega * b) * sin),
        )
    }

    fn value(&self) -> f32 {
        self.state().0
    }

    fn aim(&mut self, target: f32, (period, damping): (f32, f32)) {
        let (value, velocity) = self.state();
        *self = Self {
            target,
            offset: value - target,
            velocity,
            aimed: Instant::now(),
            period,
            damping,
        };
    }

    /// Within `near` of where it is going, and as good as still.
    fn settled(&self, near: f32) -> bool {
        let (value, velocity) = self.state();
        (value - self.target).abs() < near && velocity.abs() < near * 20.
    }
}

/// Dev tool: ORBIT_DEV_SLOW_SLIDE=1 slows the bar tenfold, to watch it.
fn time_stretch() -> f32 {
    static STRETCH: std::sync::OnceLock<f32> = std::sync::OnceLock::new();
    *STRETCH.get_or_init(|| {
        if crate::dev::var_os("ORBIT_DEV_SLOW_SLIDE").is_some() {
            10.
        } else {
            1.
        }
    })
}

fn smoothstep(t: f32) -> f32 {
    let t = t.clamp(0., 1.);
    t * t * (3. - 2. * t)
}

impl EventEmitter<CommandBarEvent> for CommandBar {}

/// Whether what is typed goes to the search engine for suggestions. Addresses
/// and keyword searches stay here: they are nothing the engine needs to hear
/// about. Nothing typed in a private window leaves it either.
fn asks_engine(query: &str, chosen: &settings::Settings, private_window: bool) -> bool {
    chosen.suggestions
        && !private_window
        && !is_address(query)
        && own_page(query).is_none()
        && keyword_search(query, &chosen.keywords).is_none()
}

impl CommandBar {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        text: String,
        new_tab: bool,
        anchor: Option<(Point<Pixels>, f32)>,
        tabs: Vec<TabEntry>,
        profile: String,
        private: bool,
        theme: SpaceTheme,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_query = text.trim().to_string();
        // As `render_url` in the browser shows an address: a web page by
        // its host alone.
        let web = ["http://", "https://"]
            .iter()
            .any(|scheme| initial_query.to_ascii_lowercase().starts_with(scheme));
        let host = display_host(&initial_query);
        let likeness = if initial_query.is_empty() {
            None
        } else if web && !host.is_empty() {
            Some((host, true))
        } else {
            Some((initial_query.clone(), false))
        };
        let input = cx.new(|cx| {
            let engine = settings::current().engine();
            let mut input = TextInput::new(format!("Search {} or enter address", engine.name), cx);
            // Selected, so typing replaces the current address outright.
            input.set_text(text, true, cx);
            // The caret and the selection are the space's.
            input.set_tint(theme.glow());
            input
        });
        let changed = cx.subscribe(&input, |this, _, _: &text_input::Changed, cx| {
            this.query_changed(cx)
        });
        // Better results as they arrive, ranked again for what is typed now.
        let history = History::global(cx);
        let found = cx.observe(&history, |this, _, cx| {
            this.update_suggestions_with(&this.query(cx), cx);
            cx.notify();
        });
        history.update(cx, |history, cx| history.refresh(&profile, cx));
        let mut this = Self {
            input,
            new_tab,
            tabs,
            suggestions: Vec::new(),
            selected: 0,
            list_scroll: ScrollHandle::new(),
            suggested: (String::new(), Vec::new()),
            fetch: None,
            history_lookup: None,
            last_query: initial_query.clone(),
            typed: false,
            deleting: false,
            completion: None,
            profile,
            private,
            done: false,
            open: Spring::resting(0.),
            list: Spring::resting(0.),
            shown: None,
            likeness,
            closing: None,
            closed: false,
            anchor,
            theme,
            _subscriptions: vec![changed, found],
        };
        this.update_suggestions_with(&initial_query, cx);
        this
    }

    /// Hooks the bar to the window it is shown in: focus the field, and close
    /// when that window stops being the active one (a click elsewhere).
    pub fn attach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.input.focus_handle(cx), cx);
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.finish(CommandBarEvent::Dismissed, cx);
            }
        });
        self._subscriptions.push(activation);
    }

    /// Replaces the text as if typed. For the ORBIT_DEV_COMMAND_BAR dev tool.
    pub fn type_text(&mut self, text: &str, cx: &mut Context<Self>) {
        self.input
            .update(cx, |input, cx| input.set_text(text.to_string(), false, cx));
    }

    fn query(&self, cx: &App) -> String {
        self.input.read(cx).text().trim().to_string()
    }

    fn query_changed(&mut self, cx: &mut Context<Self>) {
        let query = self.query(cx);
        self.typed = true;
        self.deleting = self.last_query.len() > query.len() && self.last_query.starts_with(&query);
        self.update_suggestions_with(&query, cx);
        self.last_query = query;
        self.selected = 0;
        self.list_scroll.scroll_to_item(0);
        self.request_lookups(cx);
        cx.notify();
    }

    /// Finishes the address being typed, unless the last thing done was to
    /// delete: then what is left is what was meant.
    fn find_completion(&self, query: &str, cx: &App) -> Option<history::Completion> {
        if !self.typed || self.deleting {
            return None;
        }
        let history = History::global(cx);
        let entries = history.read(cx).entries(&self.profile);
        history::inline_completion(query, entries, history::now_ms())
    }

    fn update_suggestions_with(&mut self, query: &str, cx: &mut Context<Self>) {
        let mut suggestions = Vec::new();
        let chosen = settings::current();
        let keyword = keyword_search(query, &chosen.keywords);
        self.completion = self
            .find_completion(query, cx)
            .filter(|_| keyword.is_none());
        let suffix = self.completion.as_ref().map(|found| found.suffix.clone());
        self.input
            .update(cx, |input, cx| input.set_completion(suffix, cx));
        if query.is_empty() {
            suggestions.extend(self.tabs.iter().take(6).cloned().map(Suggestion::Tab));
        } else {
            // A sum's answer comes first, so Enter copies it, unless the sum
            // may be a date or a phone number; then it comes second.
            let mut answer = crate::calc::answer(query).map(Suggestion::Answer);
            if crate::calc::is_plainly_a_sum(query) {
                suggestions.extend(answer.take());
            }
            if let Some((keyword, words)) = keyword {
                suggestions.push(Suggestion::Keyword {
                    name: keyword.name.clone(),
                    url: fill_template(&keyword.template, words),
                    query: words.to_string(),
                });
            }
            let engine = chosen.engine();
            let completed = self.completion.as_ref().map(|found| found.url.clone());
            match (completed.clone(), normalize_url(query, &engine)) {
                (Some(url), _) => {
                    suggestions.push(Suggestion::Go(url));
                    suggestions.push(Suggestion::Search(query.to_string()));
                }
                (None, Some(url)) if is_address(query) => {
                    suggestions.push(Suggestion::Go(url));
                    suggestions.push(Suggestion::Search(query.to_string()));
                }
                _ => suggestions.push(Suggestion::Search(query.to_string())),
            }
            if let Some(answer) = answer {
                suggestions.insert(1, answer);
            }
            suggestions.extend(
                matching_commands(query)
                    .into_iter()
                    .take(MAX_COMMANDS)
                    .map(Suggestion::Command),
            );
            let needle = query.to_lowercase();
            let tabs: Vec<_> = self
                .tabs
                .iter()
                .filter(|tab| {
                    tab.title.to_lowercase().contains(&needle)
                        || tab.page_title.to_lowercase().contains(&needle)
                        || tab.url.to_lowercase().contains(&needle)
                })
                .take(4)
                .cloned()
                .collect();
            let history = History::global(cx);
            let visited = history::rank(
                query,
                history.read(cx).entries(&self.profile),
                history::now_ms(),
                MAX_HISTORY + tabs.len() + 1,
            );
            let visited: Vec<_> = visited
                .into_iter()
                .filter(|entry| Some(&entry.url) != completed.as_ref())
                .filter(|entry| !tabs.iter().any(|tab| tab.url == entry.url))
                .take(MAX_HISTORY)
                .map(|entry| Suggestion::Visited {
                    title: entry.title.clone(),
                    url: entry.url.clone(),
                })
                .collect();
            suggestions.extend(tabs.into_iter().map(Suggestion::Tab));
            suggestions.extend(visited);
            suggestions.extend(
                crate::archive::search(query, 3)
                    .into_iter()
                    .map(Suggestion::Archived),
            );
            if chosen.suggestions && self.suggested.0 == query {
                suggestions.extend(
                    self.suggested
                        .1
                        .iter()
                        .filter(|suggested| !suggested.eq_ignore_ascii_case(query))
                        .take(5)
                        .cloned()
                        .map(Suggestion::Suggested),
                );
            }
        }
        self.suggestions = suggestions;
        self.selected = self.selected.min(self.suggestions.len().saturating_sub(1));
    }

    /// Looks further back in history and asks the search engine for
    /// suggestions, once typing pauses. See [`asks_engine`] for what stays
    /// here.
    fn request_lookups(&mut self, cx: &mut Context<Self>) {
        let query = self.query(cx);
        self.fetch = None;
        self.history_lookup = None;
        if query.is_empty() {
            return;
        }
        self.history_lookup = Some(cx.spawn({
            let query = query.clone();
            async move |this, cx| {
                cx.background_executor().timer(LOOKUP_DELAY).await;
                this.update(cx, |this, cx| {
                    history::request_query(&this.profile, &query, cx)
                })
                .ok();
            }
        }));
        let chosen = settings::current();
        if !asks_engine(&query, &chosen, self.private) {
            return;
        }
        let Some(url) = chosen.engine().suggestions_url(&query) else {
            return;
        };
        self.fetch = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(LOOKUP_DELAY).await;
            let result = cx
                .background_executor()
                .spawn(async move { fetch_suggestions(&url) })
                .await;
            match result {
                Ok(list) => {
                    this.update(cx, |this, cx| {
                        this.suggested = (query, list);
                        let current = this.query(cx);
                        this.update_suggestions_with(&current, cx);
                        cx.notify();
                    })
                    .ok();
                }
                Err(error) => log::debug!("search suggestions unavailable: {error}"),
            }
        }));
    }

    /// Reports what the bar was used for, at once, and starts it on its way
    /// back into the field. `Closed` follows when it is there.
    fn finish(&mut self, event: CommandBarEvent, cx: &mut Context<Self>) {
        if !std::mem::replace(&mut self.done, true) {
            cx.emit(event);
            self.closing = Some(Instant::now());
            self.open.aim(0., CLOSING);
            if self.anchor.is_some() {
                self.list.aim(0., FOLDING);
            }
            cx.notify();
        }
    }

    /// Closes the bar as Escape does. For the ORBIT_DEV_COMMAND_BAR dev tool.
    pub fn dismiss_now(&mut self, cx: &mut Context<Self>) {
        self.finish(CommandBarEvent::Dismissed, cx);
    }

    fn choose(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(suggestion) = self.suggestions.get(index).cloned() else {
            // Nothing to choose (an empty bar): Enter just closes it.
            self.finish(CommandBarEvent::Dismissed, cx);
            return;
        };
        let new_tab = self.new_tab;
        let event = match suggestion {
            Suggestion::Go(url)
            | Suggestion::Keyword { url, .. }
            | Suggestion::Visited { url, .. } => CommandBarEvent::Open { url, new_tab },
            Suggestion::Search(query) | Suggestion::Suggested(query) => CommandBarEvent::Open {
                url: settings::current().engine().url(&query),
                new_tab,
            },
            Suggestion::Tab(tab) => CommandBarEvent::SwitchToTab(tab.id),
            Suggestion::Answer(answer) => CommandBarEvent::CopyAnswer(answer),
            Suggestion::Archived(tab) => CommandBarEvent::Open {
                url: tab.url,
                new_tab: true,
            },
            Suggestion::Command(command) => CommandBarEvent::Run((command.action)()),
        };
        self.finish(event, cx);
    }

    fn accept_completion(&mut self, _: &AcceptCompletion, _: &mut Window, cx: &mut Context<Self>) {
        self.input
            .update(cx, |input, cx| input.accept_completion(cx));
    }

    fn confirm(&mut self, _: &Confirm, _: &mut Window, cx: &mut Context<Self>) {
        self.choose(self.selected, cx);
    }

    fn dismiss(&mut self, _: &Dismiss, _: &mut Window, cx: &mut Context<Self>) {
        self.finish(CommandBarEvent::Dismissed, cx);
    }

    /// Takes a page out of history, from the row that suggested it.
    fn forget(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(Suggestion::Visited { url, .. }) = self.suggestions.get(index).cloned() else {
            return;
        };
        let profile = self.profile.clone();
        History::global(cx).update(cx, |history, cx| history.forget(&profile, &url, cx));
        let query = self.query(cx);
        self.update_suggestions_with(&query, cx);
        self.selected = self.selected.min(self.suggestions.len().saturating_sub(1));
        cx.notify();
    }

    fn forget_selected(&mut self, _: &ForgetSuggestion, _: &mut Window, cx: &mut Context<Self>) {
        if matches!(
            self.suggestions.get(self.selected),
            Some(Suggestion::Visited { .. })
        ) {
            self.forget(self.selected, cx);
        } else {
            // Any other row has nothing to forget: the key is the field's.
            cx.propagate();
        }
    }

    fn select_next(&mut self, _: &SelectNext, _: &mut Window, cx: &mut Context<Self>) {
        if !self.suggestions.is_empty() {
            self.selected = (self.selected + 1) % self.suggestions.len();
            self.list_scroll.scroll_to_item(self.selected);
            cx.notify();
        }
    }

    fn select_previous(&mut self, _: &SelectPrevious, _: &mut Window, cx: &mut Context<Self>) {
        if !self.suggestions.is_empty() {
            self.selected = self
                .selected
                .checked_sub(1)
                .unwrap_or(self.suggestions.len() - 1);
            self.list_scroll.scroll_to_item(self.selected);
            cx.notify();
        }
    }

    fn render_row(
        &self,
        index: usize,
        suggestion: &Suggestion,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let selected = index == self.selected;
        let forgettable = selected && matches!(suggestion, Suggestion::Visited { .. });
        // Opened in place over the sidebar's address: sized like the sidebar.
        let compact = self.anchor.is_some();
        let (leading, title, subtitle, action): (gpui::AnyElement, String, Option<String>, String) =
            match suggestion {
                Suggestion::Answer(answer) => (
                    icon("clipboard", rgba(colors().text_dim)).into_any_element(),
                    format!("= {answer}"),
                    None,
                    "Copy".to_string(),
                ),
                Suggestion::Go(url) => (
                    icon("world", rgba(colors().text_dim)).into_any_element(),
                    display_host(url),
                    Some(url.clone()),
                    if self.new_tab {
                        "Open in New Tab".to_string()
                    } else {
                        "Open".to_string()
                    },
                ),
                Suggestion::Search(query) => (
                    icon("search", rgba(colors().text_dim)).into_any_element(),
                    query.clone(),
                    None,
                    format!("Search {}", settings::current().engine().name),
                ),
                Suggestion::Keyword { name, query, .. } => (
                    icon("search", rgba(colors().text_dim)).into_any_element(),
                    query.clone(),
                    None,
                    name.clone(),
                ),
                Suggestion::Visited { title, url } => (
                    icon("history", rgba(colors().text_dim)).into_any_element(),
                    if title.is_empty() {
                        display_host(url)
                    } else {
                        title.clone()
                    },
                    Some(display_host(url)),
                    String::new(),
                ),
                Suggestion::Suggested(query) => (
                    icon("search", rgba(colors().text_faint)).into_any_element(),
                    query.clone(),
                    None,
                    String::new(),
                ),
                Suggestion::Command(command) => (
                    icon(command.icon, rgba(colors().text_dim)).into_any_element(),
                    command.name.to_string(),
                    None,
                    String::new(),
                ),
                Suggestion::Tab(tab) => (
                    match &tab.favicon {
                        Some(favicon) => img(ImageSource::Render(favicon.clone()))
                            .size(px(16.))
                            .rounded(px(3.))
                            .into_any_element(),
                        None => icon(tab.icon, rgba(colors().text_dim)).into_any_element(),
                    },
                    tab.title.clone(),
                    Some(display_host(&tab.url)),
                    "Switch to Tab".to_string(),
                ),
                Suggestion::Archived(tab) => (
                    icon("bookmark", rgba(colors().text_dim)).into_any_element(),
                    if tab.title.is_empty() {
                        display_host(&tab.url)
                    } else {
                        tab.title.clone()
                    },
                    Some(display_host(&tab.url)),
                    "Reopen from Archive".to_string(),
                ),
            };

        // Read out as one: what it is, where, and what choosing it does.
        let accessible_label = [
            Some(title.as_str()),
            subtitle.as_deref(),
            Some(action.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
        div()
            .id(("suggestion", index))
            .role(Role::ListBoxOption)
            .aria_label(SharedString::from(accessible_label))
            .aria_selected(selected)
            .flex()
            .items_center()
            .gap_3()
            .mx_1p5()
            .flex_shrink_0()
            .h(px(row_height(compact)))
            .when(compact, |row| row.px_2().rounded(px(8.)))
            .when(!compact, |row| row.px(px(14.)).rounded(px(9.)))
            // The row chosen is lit in the space's color.
            .when(selected, |row| row.bg(rgba(self.theme.glow() << 8 | 0x24)))
            .cursor_pointer()
            .on_mouse_move(cx.listener(move |this, _, _, cx| {
                if this.selected != index {
                    this.selected = index;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |this, _, _, cx| this.choose(index, cx)))
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .justify_center()
                    .size(px(20.))
                    .child(leading),
            )
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .items_baseline()
                    .gap_2()
                    .child(
                        div()
                            .flex_shrink(1.)
                            .min_w_0()
                            .truncate()
                            .text_color(rgba(colors().text))
                            .child(SharedString::from(title)),
                    )
                    .children(subtitle.map(|subtitle| {
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(rgba(colors().text_faint))
                            .child(SharedString::from(subtitle))
                    })),
            )
            .when(forgettable, |row| {
                row.child(
                    div()
                        .id(("forget", index))
                        .role(Role::Button)
                        .aria_label("Remove from History")
                        // It acts on the press, so a screen reader's click
                        // needs its own way in.
                        .on_a11y_action(gpui::AccessibleAction::Click, {
                            let this = cx.entity().downgrade();
                            move |_, _, cx| {
                                this.update(cx, |this, cx| this.forget(index, cx)).ok();
                            }
                        })
                        .flex()
                        .flex_shrink_0()
                        .items_center()
                        .justify_center()
                        .size(px(18.))
                        .rounded(px(5.))
                        .hover(|button| button.bg(rgba(colors().stroke)))
                        // On the press, and kept from the row: its click
                        // would open the page being forgotten.
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.forget(index, cx);
                            }),
                        )
                        .child(icon("x", rgba(colors().text_dim))),
                )
            })
            .when(!action.is_empty(), |row| {
                row.child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .text_color(if selected {
                            rgba(colors().text_dim)
                        } else {
                            rgba(colors().text_faint)
                        })
                        .child(SharedString::from(action)),
                )
            })
    }
}

/// How tall a suggestion is: the list's height is worked out from it.
/// How tall the suggestions may be in a window this tall, under a field
/// whose top is this far down it: the hairline, the list's padding, and as
/// many whole rows as leave [`BELOW`] clear under them.
fn tallest_list(window: f32, field_top: f32, compact: bool) -> f32 {
    let field = if compact { 34. } else { 58. };
    let room = window - field_top - field - BELOW;
    let rows = ((room - 9.) / row_height(compact)).floor().max(MIN_ROWS);
    1. + 8. + row_height(compact) * rows
}

fn row_height(compact: bool) -> f32 {
    if compact {
        32.
    } else {
        44.
    }
}

impl Focusable for CommandBar {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.input.focus_handle(cx)
    }
}

impl Render for CommandBar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let rows: Vec<_> = self
            .suggestions
            .clone()
            .iter()
            .enumerate()
            .map(|(index, suggestion)| self.render_row(index, suggestion, cx))
            .collect();

        // In place over the sidebar's address, the bar starts out as that
        // pill: same height, text and corners, just wider. Centered (Cmd-T)
        // it is the big Arc command bar.
        let compact = self.anchor.is_some();
        // Where the bar lies in the window, about: this window is laid over
        // the whole browser window, so its backdrop there is the bar's.
        let size = window.viewport_size();

        // The suggestions' height follows how many there are, on a spring:
        // the hairline above them, the list's padding, and the rows.
        let full = if rows.is_empty() {
            0.
        } else {
            1. + 8. + row_height(compact) * rows.len() as f32
        };
        // No taller than the window has room for under the field, with some
        // air below: past that the rows scroll, the chosen one kept in view.
        // Whole rows, so the last one showing is not cut through.
        let field_top = match self.anchor {
            Some((anchor, _)) => f32::from(anchor.y),
            None => f32::from(size.height) * 0.2,
        };
        let full = full.min(tallest_list(f32::from(size.height), field_top, compact));
        let first = self.shown.is_none();
        let shown = *self.shown.get_or_insert_with(|| {
            // A frame ago, so the first frame drawn is already on its way.
            Instant::now() - Duration::from_secs_f32(time_stretch() / 120.)
        });
        if first {
            self.open.aim(1., OPENING);
            if compact {
                self.list.aim(full, OPENING);
            } else {
                self.list = Spring::resting(full);
            }
        } else if self.closing.is_none() && (self.list.target - full).abs() > 0.5 {
            self.list.aim(full, FOLLOWING);
        }
        let out = self.open.value();
        let list_height = self.list.value().max(0.);
        // Showing over the field it starts as, and fading into it again at
        // the end of its way back: the one moment both can be seen is the
        // moment they are the same shape in the same place.
        let appeared = shown.elapsed().as_secs_f32() / time_stretch() / APPEAR;
        // How much the bar is itself rather than the field it came from. In
        // place it is solid throughout and changes its look; centered, with
        // nothing to come from, it fades.
        let itself = if self.closing.is_some() {
            smoothstep(out / SOLID_FROM)
        } else {
            1. - (1. - appeared.clamp(0., 1.)).powi(2)
        };
        let opacity = if compact { 1. } else { itself };
        // What is typed shows after the field's address has gone, and goes
        // before it is back: the two are never both there to read.
        let text_opacity = match (compact, self.closing) {
            (false, _) => 1.,
            (true, Some(_)) => smoothstep((out - SOLID_FROM) / SOLID_FROM),
            (true, None) => smoothstep(appeared - 0.5),
        };
        let likeness_opacity = match (compact, self.closing) {
            (false, _) => 0.,
            (true, Some(_)) => 1. - smoothstep(out / SOLID_FROM),
            (true, None) => 1. - smoothstep(appeared * 2.),
        };
        // Folding away, the suggestions fade as they go.
        let list_opacity = match self.closing {
            Some(_) if compact && full > 0. => (list_height / full).clamp(0., 1.),
            _ => 1.,
        };
        match self.closing {
            // Back in the field, or as good as: the window can go.
            Some(since) if out < 0.01 || since.elapsed().as_secs_f32() > 0.6 * time_stretch() => {
                if !std::mem::replace(&mut self.closed, true) {
                    cx.emit(CommandBarEvent::Closed);
                    // And by itself, should nobody be left to hear that: a
                    // see-through window left over the browser takes its
                    // clicks.
                    window.defer(cx, |window, _| window.remove_window());
                }
            }
            Some(_) => window.request_animation_frame(),
            None => {
                if appeared < 1.5 || !self.open.settled(0.001) || !self.list.settled(0.25) {
                    window.request_animation_frame();
                }
            }
        }

        // Over the address field it has the field's corners and grows from
        // the field's width to its own, never narrower than the field.
        let radius = if compact { 10. } else { 14. };
        let width = match self.anchor {
            Some((_, field)) => {
                let grown = field.max(COMPACT_WIDTH);
                px((field + (grown - field) * out).max(field))
            }
            None => px(600.).min(size.width * 0.9),
        };
        let origin = match self.anchor {
            Some((anchor, _)) => anchor,
            // A centered bar settles into place from a little above it.
            None => gpui::point(
                (size.width - width) / 2.,
                size.height * 0.2 - px(10. * (1. - out)),
            ),
        };
        let height = px(if compact { 34. } else { 58. } + list_height);
        let place = gpui::Bounds::new(origin, gpui::size(width, height));
        // The field's own slight shadow where it starts, deepening into a
        // floating card's as it comes away from the sidebar.
        let lift = if compact { out.clamp(0., 1.) } else { 1. };
        let shade = |color: u32| (color & 0xff) as f32;
        let (resting, floating) = (colors().raised_shadow, colors().floating_shadow);
        let shadow_alpha = shade(resting) + (shade(floating) - shade(resting)) * lift;
        let shadow = gpui::BoxShadow::new(
            px(0.),
            px(2. + 14. * lift),
            rgba(floating & 0xffffff00 | shadow_alpha as u32).into(),
        )
        .blur_radius(px(6. + 34. * lift));
        let bar = div()
            .absolute()
            .left(origin.x)
            .top(origin.y)
            .w(width)
            .opacity(opacity)
            // Room for the hairline around it, which is drawn over the
            // backdrop further down. A border of the bar's own would lie
            // outside its backdrop, see-through, and where it crossed the
            // address field's hairline the two would add up to a brighter
            // one in the field's shape.
            .p(px(1.))
            .shadow(vec![edge_highlight(), shadow])
            .child(space_card_backdrop(&self.theme, size, place, radius))
            // The field's glass, while the bar is still the field.
            .when(compact && itself < 1., |bar| {
                bar.child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .size_full()
                        .rounded(px(radius))
                        .bg(rgba(colors().glass))
                        .opacity(1. - itself),
                )
            })
            .key_context(CONTEXT)
            .on_action(cx.listener(Self::confirm))
            .on_action(cx.listener(Self::dismiss))
            .on_action(cx.listener(Self::select_next))
            .on_action(cx.listener(Self::select_previous))
            .on_action(cx.listener(Self::accept_completion))
            .on_action(cx.listener(Self::forget_selected))
            // Clicks inside the bar must not count as clicks outside it.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .rounded(px(radius))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    // The address field's own measures, and no icon, so the
                    // address stays where it was as the field becomes the bar.
                    .when(compact, |field| {
                        field
                            .h(px(32.))
                            .pl(px(12.))
                            .pr_3()
                            .text_size(px(14.))
                            .line_height(px(20.))
                    })
                    .when(!compact, |field| {
                        field
                            .gap_3()
                            .px_5()
                            .py_4()
                            .text_size(px(18.))
                            .line_height(px(24.))
                    })
                    .when(!compact, |field| {
                        field.child(icon("search", rgba(colors().text_dim)))
                    })
                    // The field's address, where the field has it.
                    .when(likeness_opacity > 0., |field| {
                        let empty = self.likeness.is_none();
                        let (text, bold) = self
                            .likeness
                            .clone()
                            .unwrap_or_else(|| ("Search or Enter URL...".to_string(), false));
                        field.relative().child(
                            div()
                                .absolute()
                                .top_0()
                                .left_0()
                                .size_full()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .pl(px(if empty { 10. } else { 12. }))
                                .opacity(likeness_opacity)
                                .when(empty, |ghost| {
                                    ghost.child(icon("search", rgba(colors().text_faint)))
                                })
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(14.))
                                        .when(bold, |text| {
                                            text.font_weight(gpui::FontWeight::MEDIUM)
                                        })
                                        .text_color(rgba(if empty {
                                            colors().text_faint
                                        } else {
                                            colors().text
                                        }))
                                        .child(SharedString::from(text)),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w_0()
                            .opacity(text_opacity)
                            .child(self.input.clone()),
                    ),
            )
            // The suggestions pour out below the field as it widens, and
            // the bar's height follows them from then on.
            .when(list_height > 0.25, |bar| {
                bar.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_shrink_0()
                        .h(px(list_height))
                        .overflow_hidden()
                        .child(div().flex_shrink_0().h(px(1.)).bg(rgba(colors().stroke)))
                        .child(
                            div()
                                .id("suggestions")
                                .role(Role::ListBox)
                                .aria_label("Suggestions")
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .track_scroll(&self.list_scroll)
                                .py_1()
                                .opacity(list_opacity)
                                .when(compact, |list| list.text_xs())
                                .when(!compact, |list| list.text_sm())
                                .children(rows),
                        ),
                )
            });

        let bar = bar.child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .rounded(px(radius))
                .border_1()
                .border_color(rgba(colors().stroke)),
        );

        // The window is see-through: nothing behind the bar is dimmed. A
        // click on it anywhere but the bar closes the bar.
        div()
            .relative()
            .size_full()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.finish(CommandBarEvent::Dismissed, cx)),
            )
            .child(bar)
    }
}

/// What the search engine suggests, from the address it gave for that.
fn fetch_suggestions(url: &str) -> Result<Vec<String>, String> {
    let body = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(2))
        .build()
        .get(url)
        .call()
        .map_err(|error| error.to_string())?
        .into_string()
        .map_err(|error| error.to_string())?;
    parse_suggestions(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suggestions_stop_short_of_the_windows_bottom() {
        // Centered, a fifth of the way down an 860 window: 172 to the
        // field, 58 of field, and 28 clear below leave room for 13 rows.
        let list = tallest_list(860., 172., false);
        assert_eq!(list, 9. + 44. * 13.);
        assert!(172. + 58. + list <= 860. - BELOW);
        // In place over the sidebar's address the rows are smaller.
        let list = tallest_list(600., 54., true);
        assert!(54. + 34. + list <= 600. - BELOW);
        assert_eq!((list - 9.) % 32., 0.);
        // A window too short for it still shows two rows.
        assert_eq!(tallest_list(200., 40., false), 9. + 44. * 2.);
    }

    #[test]
    fn nothing_typed_in_a_private_window_goes_to_the_search_engine() {
        let chosen = settings::Settings::default();
        assert!(chosen.suggestions);
        assert!(asks_engine("rust borrow checker", &chosen, false));
        assert!(!asks_engine("rust borrow checker", &chosen, true));
        // Addresses and keyword searches never go, private or not.
        assert!(!asks_engine("example.com", &chosen, false));
        assert!(!asks_engine("gh gpui", &chosen, false));
        let off = settings::Settings {
            suggestions: false,
            ..settings::Settings::default()
        };
        assert!(!asks_engine("rust borrow checker", &off, false));
    }
}
