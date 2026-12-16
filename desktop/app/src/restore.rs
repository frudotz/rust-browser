//! What a launch brings back after a run that did not quit.
//!
//! A page that takes the browser down would take it down again on every
//! launch if it loaded with the rest, and the only way out would be deleting
//! the session by hand. So after a run that ended without quitting, every
//! window and tab comes back as it was, but asleep: nothing loads until it is
//! clicked. From the second such run in a row, the person is also offered a
//! start without them, which sets the session aside rather than delete it.
//!
//! How many runs in a row ended that way is kept in a file beside the
//! session. So is where a launch that panicked put the session it set aside,
//! for the next one to say.

use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::session::{SavedLittle, SavedWindow, SpaceTabs};

/// How many runs in a row have ended without quitting.
const UNCLEAN_FILE: &str = "unclean-exits";
/// Where a launch that failed set the session aside.
const SET_ASIDE_FILE: &str = "session-set-aside";

/// What to do with what the last run left.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Plan {
    /// Bring every tab back without loading any.
    pub asleep: bool,
    /// It has gone wrong more than once in a row: offer to start without
    /// the last run's windows.
    pub offer_fresh_start: bool,
    /// Where the last launch set the session aside, after it panicked, if
    /// there was one to set aside.
    pub set_aside: Option<PathBuf>,
}

impl Plan {
    /// Whether the last run quit, as far as this launch goes.
    pub fn last_run_quit(&self) -> bool {
        !self.asleep
    }
}

/// Puts the tabs of little windows among the Today tabs of the first
/// window, in the space it showed, making a window for them if there is
/// none. A little window shows its page as soon as it opens, so asleep a tab
/// cannot come back in one.
///
/// A window made for them shows `shown`, a space there is: filed under one
/// there is not, the tabs would join whatever space the window opens on and
/// go by its profile, losing the one each was saved with.
pub fn little_into_window(
    windows: &mut Vec<SavedWindow>,
    little: Vec<SavedLittle>,
    shown: Option<u64>,
) {
    if little.is_empty() {
        return;
    }
    if windows.is_empty() {
        windows.push(SavedWindow {
            placement: None,
            current_space: shown,
            active: None,
            spaces: Vec::new(),
            closed: Vec::new(),
        });
    }
    let window = &mut windows[0];
    // No space at all joins whichever the window shows.
    let space = window.current_space.unwrap_or_default();
    let at = match window.spaces.iter().position(|tabs| tabs.space == space) {
        Some(at) => at,
        None => {
            window.spaces.push(SpaceTabs {
                space,
                splits: Vec::new(),
                today: Vec::new(),
                last_active: None,
            });
            window.spaces.len() - 1
        }
    };
    // At the end, where they move no saved place of a tab already there.
    let tabs = little.into_iter().map(|little| little.tab);
    window.spaces[at].today.extend(tabs);
}

/// From whether the last run quit, and how many before it in a row did not:
/// the plan, and the count to keep for the next launch.
fn decide(clean_exit: bool, unclean_before: u32) -> (Plan, u32) {
    if clean_exit {
        return (Plan::default(), 0);
    }
    let unclean = unclean_before.saturating_add(1);
    let plan = Plan {
        asleep: true,
        offer_fresh_start: unclean >= 2,
        set_aside: None,
    };
    (plan, unclean)
}

/// The plan for this launch. `clean_exit` is what the session file says. A
/// launch that panicked and set the session aside did not quit either,
/// whatever the file it left says.
pub fn plan(clean_exit: bool) -> Plan {
    match crate::prefs::profile_dir() {
        Some(dir) => plan_in(&dir, clean_exit),
        None => decide(clean_exit, 0).0,
    }
}

fn plan_in(dir: &Path, clean_exit: bool) -> Plan {
    let noted = take_set_aside(dir);
    let failed_launch = noted.is_some();
    let before = fs::read_to_string(dir.join(UNCLEAN_FILE))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    let (mut plan, unclean) = decide(clean_exit && !failed_launch, before);
    // Before anything is restored: if this launch dies too, the next one
    // counts it.
    if unclean != before {
        if let Err(error) = fs::write(dir.join(UNCLEAN_FILE), unclean.to_string()) {
            log::warn!("could not keep count of unclean exits: {error}");
        }
    }
    plan.set_aside = noted.filter(|at| !at.as_os_str().is_empty());
    plan
}

/// Says, for the next launch, that this one set the session aside at `at`.
pub fn note_set_aside(at: Option<&Path>) {
    if let Some(dir) = crate::prefs::profile_dir() {
        note_set_aside_in(&dir, at);
    }
}

fn note_set_aside_in(dir: &Path, at: Option<&Path>) {
    let text = at.map_or_else(String::new, |at| at.to_string_lossy().into_owned());
    if let Err(error) = fs::write(dir.join(SET_ASIDE_FILE), text) {
        log::warn!("could not note where the session went: {error}");
    }
}

/// Where a launch said it set the session aside, once. An empty path is a
/// launch that panicked with no session to set aside.
fn take_set_aside(dir: &Path) -> Option<PathBuf> {
    let note = dir.join(SET_ASIDE_FILE);
    let text = fs::read_to_string(&note).ok()?;
    fs::remove_file(&note).ok();
    Some(PathBuf::from(text.trim()))
}

/// What the first window says about the last run, until it is dismissed.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    /// A report of a crash or a panic, to send if the person wants.
    pub crash: Option<crate::crash::Notice>,
    /// The tabs came back asleep.
    pub tabs_waiting: bool,
    /// Offer Start Without Restoring.
    pub offer_fresh_start: bool,
    /// Where the last run's windows were set aside, when a launch could
    /// not start with them.
    pub set_aside: Option<PathBuf>,
    /// A folder of the browser's old name that could not be moved to the
    /// new one, and is still there (see `brand::move_folders_from_old_name`).
    pub not_moved: Option<PathBuf>,
}

impl Notice {
    /// Whether there is anything to say. `restored` is whether any window
    /// came back with something in it.
    pub fn new(
        crash: Option<crate::crash::Notice>,
        plan: &Plan,
        restored: bool,
        not_moved: Option<PathBuf>,
    ) -> Option<Self> {
        let notice = Self {
            crash,
            tabs_waiting: plan.asleep && restored,
            offer_fresh_start: plan.offer_fresh_start && restored,
            set_aside: plan.set_aside.clone(),
            not_moved,
        };
        let something = notice.crash.is_some()
            || notice.tabs_waiting
            || notice.set_aside.is_some()
            || notice.not_moved.is_some();
        something.then_some(notice)
    }

    /// Only what a report says.
    pub fn of_crash(crash: crate::crash::Notice) -> Self {
        Self {
            crash: Some(crash),
            tabs_waiting: false,
            offer_fresh_start: false,
            set_aside: None,
            not_moved: None,
        }
    }

    /// The card's heading.
    pub fn heading(&self) -> &'static str {
        match &self.crash {
            Some(crash) => crash.message,
            None if self.tabs_waiting || self.set_aside.is_some() => {
                concat!(
                    crate::brand::short_name!(),
                    " didn't quit normally last time"
                )
            }
            None => concat!(
                "Your ",
                crate::brand::old_name!(),
                " profile wasn't brought over"
            ),
        }
    }

    /// What the card says about the tabs, before anything about a report.
    pub fn about_tabs(&self) -> Option<String> {
        let mut said = Vec::new();
        if let Some(left) = &self.not_moved {
            said.push(format!(
                "Your tabs, sign-ins and settings from {} could not be moved here, and are \
                 still in {}. The log says why.",
                crate::brand::OLD_NAME,
                shown_path(left)
            ));
        }
        if let Some(at) = &self.set_aside {
            said.push(format!(
                "{} could not start with your windows from last time, so they were set \
                 aside, in {}.",
                crate::brand::SHORT_NAME,
                shown_path(at)
            ));
        }
        if self.tabs_waiting {
            said.push("Your tabs are back, but not loaded: click one to open it.".to_string());
        }
        if self.offer_fresh_start {
            said.push(
                "If a page keeps making it quit, Start Without Restoring opens a new window \
                 and keeps these aside."
                    .to_string(),
            );
        }
        (!said.is_empty()).then(|| said.join(" "))
    }
}

/// A path as it is shown to the person: from the home folder.
fn shown_path(path: &Path) -> String {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home.and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(inside) => format!("~/{}", inside.display()),
        None => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orbit-restore-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_clean_exit_loads_as_usual_and_starts_the_count_over() {
        let (plan, count) = decide(true, 3);
        assert_eq!(plan, Plan::default());
        assert_eq!(count, 0);
    }

    #[test]
    fn one_unclean_exit_brings_the_tabs_back_asleep() {
        let (plan, count) = decide(false, 0);
        assert!(plan.asleep);
        assert!(!plan.offer_fresh_start);
        assert_eq!(count, 1);
    }

    #[test]
    fn two_unclean_exits_in_a_row_offer_a_fresh_start() {
        let (plan, count) = decide(false, 1);
        assert!(plan.asleep && plan.offer_fresh_start);
        assert_eq!(count, 2);
    }

    #[test]
    fn the_count_is_kept_between_launches() {
        let dir = scratch("count");
        assert!(!plan_in(&dir, true).asleep);
        assert!(!plan_in(&dir, false).offer_fresh_start);
        assert!(plan_in(&dir, false).offer_fresh_start);
        assert!(plan_in(&dir, false).offer_fresh_start);
        // A run that quit starts it over.
        assert_eq!(plan_in(&dir, true), Plan::default());
        assert!(!plan_in(&dir, false).offer_fresh_start);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_launch_that_set_the_session_aside_counts_as_unclean_and_says_where() {
        let dir = scratch("aside");
        let at = dir.join("session.json.set-aside-1");
        note_set_aside_in(&dir, Some(&at));
        // The session that was set aside is gone, and a fresh one is clean.
        let plan = plan_in(&dir, true);
        assert!(plan.asleep);
        assert_eq!(plan.set_aside.as_deref(), Some(at.as_path()));
        // Said once.
        assert_eq!(plan_in(&dir, true).set_aside, None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_launch_that_failed_with_no_session_still_counts() {
        let dir = scratch("nothing-aside");
        note_set_aside_in(&dir, None);
        let plan = plan_in(&dir, true);
        assert!(plan.asleep);
        assert_eq!(plan.set_aside, None);
        fs::remove_dir_all(&dir).ok();
    }

    fn little(url: &str) -> SavedLittle {
        SavedLittle {
            tab: crate::session::SavedTab {
                url: url.into(),
                title: String::new(),
                name: None,
                last_used: 0,
                profile: Some(Some("Work".into())),
            },
            placement: None,
        }
    }

    #[test]
    fn little_windows_tabs_join_the_first_windows_space() {
        let mut windows = vec![SavedWindow {
            placement: None,
            current_space: Some(7),
            active: Some(crate::session::TabRef::Today(0)),
            spaces: vec![SpaceTabs {
                space: 7,
                splits: Vec::new(),
                today: vec![little("https://kept.test/").tab],
                last_active: None,
            }],
            closed: Vec::new(),
        }];
        little_into_window(&mut windows, vec![little("https://out.test/")], Some(3));
        let today = &windows[0].spaces[0].today;
        assert_eq!(today.len(), 2);
        assert_eq!(today[0].url, "https://kept.test/");
        assert_eq!(today[1].url, "https://out.test/");
        assert_eq!(today[1].profile, Some(Some("Work".into())));
    }

    #[test]
    fn little_windows_alone_get_a_window_of_their_own() {
        let mut windows = Vec::new();
        little_into_window(&mut windows, vec![little("https://out.test/")], Some(3));
        assert_eq!(windows.len(), 1);
        assert!(windows[0].has_tabs());
        // In a space there is, so each tab keeps the profile it was saved
        // with: under one there is not, it would go by the window's.
        assert_eq!(windows[0].current_space, Some(3));
        assert_eq!(windows[0].spaces[0].space, 3);
        assert_eq!(
            windows[0].spaces[0].today[0].profile,
            Some(Some("Work".into()))
        );
        let mut none = Vec::new();
        little_into_window(&mut none, Vec::new(), Some(3));
        assert!(none.is_empty());
    }

    #[test]
    fn a_clean_exit_with_nothing_to_report_says_nothing() {
        assert_eq!(Notice::new(None, &Plan::default(), true, None), None);
    }

    #[test]
    fn sleeping_tabs_are_mentioned_only_when_there_are_some() {
        let (plan, _) = decide(false, 1);
        assert_eq!(Notice::new(None, &plan, false, None), None);
        let notice = Notice::new(None, &plan, true, None).unwrap();
        let said = notice.about_tabs().unwrap();
        assert!(said.contains("not loaded"));
        assert!(said.contains("Start Without Restoring"));
        assert!(notice.heading().starts_with(crate::brand::SHORT_NAME));
    }

    #[test]
    fn a_profile_left_under_the_old_name_is_said_alone() {
        let notice = Notice::new(None, &Plan::default(), true, Some("/x/Bark Browser".into()));
        let notice = notice.unwrap();
        assert!(notice.heading().contains(crate::brand::OLD_NAME));
        assert!(notice.about_tabs().unwrap().contains("/x/Bark Browser"));
    }

    #[test]
    fn where_the_windows_went_is_said_from_the_home_folder() {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        let at = home.join("Library/x/session.json.set-aside-1");
        let plan = Plan {
            set_aside: Some(at),
            ..Plan::default()
        };
        let said = Notice::new(None, &plan, false, None)
            .unwrap()
            .about_tabs()
            .unwrap();
        assert!(
            said.contains("~/Library/x/session.json.set-aside-1"),
            "{said}"
        );
    }
}
