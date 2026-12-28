//! Tabs that have gone unused. A background tab sleeps: its page is unloaded
//! and its row stays, with its title, icon and address, ready to load again.
//! A Today tab left long enough moves to the archive, where the command bar
//! can find it.
//!
//! A tab whose site may show notifications never sleeps: they only come from
//! a page that is open (there is no push here), so a sleeping Gmail or Slack
//! would go quiet and its unread count would stop where it was.
//!
//! Sleeping loses what a page holds in memory, so a page is asked first. Sound
//! it plays and text typed into its forms keep it awake, as far as its own
//! document can tell: `<audio>` and `<video>`, and not iframes from other
//! sites. Open `WebSocket` / `WebTransport` connections and running Web Audio
//! contexts are tracked across frames with a per-tab authenticated shim and
//! keep the tab awake directly. No answer by the next look counts as nothing
//! to lose.
//!
//! What may sleep, and how soon, is the memory saver's call (see
//! `sleep_policy`, which asks the resource governor): it also keeps awake tabs
//! that play sound, download or are pinned, and shortens the limits when the
//! browser's memory runs high.

use std::{collections::HashSet, time::Duration};

use gpui::{App, Context};

use super::{
    sleep_policy::{pressure_for, Decision, Policy, Signals},
    BrowserWindow,
};
use crate::{
    downloads::Downloads, notifications::Permission, page_channel::origin_of, session::unix_now,
};

/// How often a window looks over its tabs.
const TICK: Duration = Duration::from_secs(60);
/// How many Today tabs stay loaded however recently the rest were used. Each
/// loaded page holds its own process and memory, and few people come back to
/// more than this many tabs at once, so the least recently used beyond it
/// sleep early, with the same care as any other. Pinned tabs and favorites
/// are the apps people keep open for their messages, so only the time limit
/// puts them to sleep, and not even that once their site may notify.
const MOST_AWAKE: usize = 10;
/// What a page's answer starts with, among its messages.
const ANSWER_PREFIX: &str = "orbit-idle:";
/// Whether the page has something to lose, as a JavaScript expression.
const HAS_WORK_IN_IT: &str = r#"(() => {
  const playing = m => !m.paused && !m.ended && !m.muted && m.volume > 0;
  const typed = f => f.type !== 'hidden' && f.value !== f.defaultValue;
  return [...document.querySelectorAll('audio, video')].some(playing)
    || Boolean(document.pictureInPictureElement)
    || [...document.querySelectorAll('textarea, input')].some(typed);
})()"#;

#[derive(Default)]
pub(super) struct IdleTabs {
    /// Tabs asked at the last look, and not answered yet.
    asked: HashSet<u64>,
}

/// A tab, as far as going idle goes.
#[derive(Debug, Clone, Copy)]
struct TabUse {
    id: u64,
    pinned: bool,
    /// On screen or being moved: it is in use whatever the time says.
    in_use: bool,
    loaded: bool,
    in_call: bool,
    /// Its site may show notifications, which only an open page can.
    notifies: bool,
    crashed: bool,
    /// Sound is playing from the page.
    playing_audio: bool,
    /// An `AudioContext` in the `running` state.
    web_audio: bool,
    /// An open `WebSocket` or `WebTransport` session.
    live_connection: bool,
    /// A download from the page's site is running.
    downloading: bool,
    last_used: u64,
}

impl TabUse {
    /// Whatever the time says, this page has to stay loaded.
    fn stays_awake(&self) -> bool {
        self.in_use || self.in_call || self.notifies || self.crashed
    }
}

impl TabUse {
    fn signals(&self) -> Signals {
        Signals {
            in_use: self.in_use,
            pinned: self.pinned,
            playing_audio: self.playing_audio,
            web_audio: self.web_audio,
            live_connection: self.live_connection,
            capture: self.in_call,
            downloading: self.downloading,
            // Typed text comes from the page's answer, asked before sleeping.
            unsaved_input: false,
            notifies: self.notifies,
            crashed: self.crashed,
        }
    }

    fn unused_for(&self, limit: Duration, now: u64) -> bool {
        now.saturating_sub(self.last_used) >= limit.as_secs()
    }
}

/// The Today tabs due for the archive. A loaded one is asked first, like one
/// going to sleep, and each look asks again, as it may be done by now.
fn to_archive(tabs: &[TabUse], limit: Duration, now: u64) -> Vec<u64> {
    tabs.iter()
        .filter(|tab| {
            !tab.pinned && !tab.in_use && !tab.in_call && !tab.live_connection && !tab.web_audio
        })
        .filter(|tab| tab.unused_for(limit, now))
        .map(|tab| tab.id)
        .collect()
}

/// The loaded tabs that could be unloaded. A crashed tab is left, so its row
/// keeps saying what happened to it.
fn to_sleep(tabs: &[TabUse], limit: Duration, now: u64, policy: Policy) -> Vec<u64> {
    tabs.iter()
        .filter(|tab| tab.loaded && !tab.stays_awake())
        .filter(|tab| {
            let idle = Duration::from_secs(now.saturating_sub(tab.last_used));
            policy.decide(&tab.signals(), idle, limit) == Decision::Discard
        })
        .map(|tab| tab.id)
        .collect()
}

/// The loaded Today tabs past the `MOST_AWAKE` most recently used, which may
/// sleep before their time. Tabs in use count among the most recent, as they
/// are. Pinned tabs and favorites neither count nor sleep early, and nor do
/// tabs that show notifications, which never sleep.
fn over_the_cap(tabs: &[TabUse], policy: Policy) -> Vec<u64> {
    let mut loaded: Vec<&TabUse> = tabs
        .iter()
        .filter(|tab| tab.loaded && !tab.pinned && !tab.notifies)
        .collect();
    loaded.sort_by_key(|tab| (!tab.in_use, std::cmp::Reverse(tab.last_used)));
    loaded
        .into_iter()
        .skip(policy.cap(MOST_AWAKE))
        .filter(|tab| !tab.stays_awake() && policy.may_sleep(&tab.signals()))
        .map(|tab| tab.id)
        .collect()
}

impl BrowserWindow {
    /// Starts looking over this window's tabs, for as long as it is open.
    pub(super) fn watch_idle_tabs(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(TICK).await;
            if this.update(cx, |this, cx| this.tend_idle_tabs(cx)).is_err() {
                break;
            }
        })
        .detach();
    }

    fn tab_uses(&self, cx: &App) -> Vec<TabUse> {
        let downloading: Vec<String> = Downloads::global(cx)
            .read(cx)
            .list()
            .active_urls()
            .filter_map(origin_of)
            .collect();
        self.all_tabs()
            .map(|tab| {
                let activity = tab
                    .webview
                    .as_ref()
                    .map(|webview| webview.read(cx).page_activity())
                    .unwrap_or_default();
                TabUse {
                    id: tab.id,
                    pinned: tab.pinned,
                    // A floating video is being watched, wherever its page is.
                    // So is a tab an agent works in out of sight.
                    in_use: self.shows_tab(tab.id)
                        || self.agent_works_in(tab.id)
                        || self.dragging_tab == Some(tab.id)
                        || self.keeps_floating(tab.id, cx),
                    loaded: tab.webview.is_some(),
                    in_call: tab
                        .webview
                        .as_ref()
                        .is_some_and(|webview| webview.read(cx).media_access().any()),
                    notifies: tab.webview.as_ref().is_some_and(|webview| {
                        origin_of(&webview.read(cx).url()).is_some_and(|origin| {
                            let answer = self.notifications_answer(&origin);
                            Permission::of(Some(&origin), answer) == Permission::Granted
                        })
                    }),
                    crashed: tab.crashed.is_some(),
                    playing_audio: self.page_ui.audio.is_playing(tab.id),
                    web_audio: activity.web_audio,
                    live_connection: activity.live_connection,
                    downloading: tab.webview.as_ref().is_some_and(|webview| {
                        origin_of(&webview.read(cx).url())
                            .is_some_and(|origin| downloading.contains(&origin))
                    }),
                    last_used: tab.last_used,
                }
            })
            .collect()
    }

    fn tend_idle_tabs(&mut self, cx: &mut Context<Self>) {
        let now = unix_now();
        let showing: Vec<u64> = self
            .all_tabs()
            .map(|tab| tab.id)
            .filter(|id| self.shows_tab(*id))
            .collect();
        for id in showing {
            if let Some(tab) = self.tab_mut(id) {
                tab.last_used = now;
            }
        }
        let unanswered = std::mem::take(&mut self.idle.asked);
        if let Some(limit) = self.archive_limit() {
            let uses = self.tab_uses(cx);
            let mut archived = Vec::new();
            for id in to_archive(&uses, limit, now) {
                let loaded = uses.iter().any(|tab| tab.id == id && tab.loaded);
                if !loaded || unanswered.contains(&id) {
                    archived.push(id);
                } else {
                    self.ask_if_idle(id, cx);
                }
            }
            self.archive_tabs(archived, now, cx);
        }
        let level = crate::settings::current().memory_saver;
        let policy = self.sleep_policy(level);
        let Some(minutes) = crate::settings::current().tab_sleep_minutes else {
            return;
        };
        let limit = Duration::from_secs(minutes.saturating_mul(60));
        let uses = self.tab_uses(cx);
        let mut sleepy = to_sleep(&uses, limit, now, policy);
        for id in over_the_cap(&uses, policy) {
            if !sleepy.contains(&id) {
                sleepy.push(id);
            }
        }
        for id in sleepy {
            if self.idle.asked.contains(&id) {
                continue;
            }
            if unanswered.contains(&id) {
                self.sleep_tab(id, cx);
            } else {
                self.ask_if_idle(id, cx);
            }
        }
    }

    /// The memory saver's policy for this look: its level, and the pressure the
    /// browser's whole memory footprint means at that level. With
    /// `RB_MEM_LOG=1`, also logs that footprint and how many tabs sleep.
    fn sleep_policy(&self, level: crate::settings::MemorySaver) -> Policy {
        let logging = crate::memory::logging_enabled();
        let footprint = (logging || level != crate::settings::MemorySaver::Off)
            .then(crate::memory::tree_footprint_bytes)
            .flatten();
        if logging {
            let loaded = self.all_tabs().filter(|tab| tab.webview.is_some()).count();
            let sleeping = self.all_tabs().count() - loaded;
            log::info!(target: "memory", "{} saver={}", crate::memory::log_line(footprint, sleeping, loaded), level.as_str());
        }
        let pressure = pressure_for(level, footprint.map_or(0, |bytes| bytes / 1_048_576));
        Policy { level, pressure }
    }

    /// How long a Today tab can go unused. A private window keeps its tabs:
    /// the archive is on disk, where nothing of it may go.
    fn archive_limit(&self) -> Option<Duration> {
        let hours = crate::settings::current().today_archive_hours;
        hours
            .filter(|_| !self.is_private())
            .map(|hours| Duration::from_secs(hours.saturating_mul(3600)))
    }

    /// Takes tabs out of Today and puts them in the archive. None of them is
    /// showing, so nothing else in the window moves.
    fn archive_tabs(&mut self, ids: Vec<u64>, now: u64, cx: &mut Context<Self>) {
        let mut archived = Vec::new();
        for id in ids {
            let Some((space, index)) = self.find_tab(id) else {
                continue;
            };
            let tab = self.spaces[space].tabs.remove(index);
            archived.push((tab.url(cx), tab.title(cx)));
            self.recent.retain(|recent| *recent != id);
            self.floated.remove(&id);
        }
        let count = archived.len();
        crate::archive::add(archived, now);
        if count > 0 {
            let plural = if count == 1 { "" } else { "s" };
            self.show_toast(format!("Archived {count} unused tab{plural}"), cx);
        }
    }

    fn ask_if_idle(&mut self, id: u64, cx: &App) {
        let page = self.all_tabs().find(|tab| tab.id == id);
        if let Some(webview) = page.and_then(|tab| tab.webview.as_ref()) {
            let script = format!("{ANSWER_PREFIX:?} + {HAS_WORK_IN_IT}");
            webview
                .read(cx)
                .eval(&gpui_cef::post_message_script(&script));
            self.idle.asked.insert(id);
        }
    }

    /// A page answering whether it has something to lose. Only heard from a
    /// page that was asked, and all a page can do with its answer is stay
    /// awake or go to sleep itself.
    pub(super) fn on_idle_answer(&mut self, id: u64, message: &str, cx: &mut Context<Self>) {
        let Some(answer) = message.strip_prefix(ANSWER_PREFIX) else {
            return;
        };
        if !self.idle.asked.remove(&id) {
            return;
        }
        if answer == "true" {
            return;
        }
        let now = unix_now();
        let overdue = self
            .archive_limit()
            .is_some_and(|limit| to_archive(&self.tab_uses(cx), limit, now).contains(&id));
        if overdue {
            self.archive_tabs(vec![id], now, cx);
        } else {
            self.sleep_tab(id, cx);
        }
    }

    /// Unloads a background tab, leaving it as it looked. Showing it again
    /// loads it where it was.
    fn sleep_tab(&mut self, id: u64, cx: &mut Context<Self>) {
        // Asked before the agent began on it or a live connection / Web Audio
        // pipeline started: the answer is out of date.
        if self.shows_tab(id)
            || self.agent_works_in(id)
            || self
                .page_of(id)
                .is_some_and(|webview| webview.read(cx).page_activity().any())
        {
            return;
        }
        // Its page goes, and any video floating from it with it.
        self.floated.remove(&id);
        let Some(tab) = self.tab_mut(id) else {
            return;
        };
        let (url, title) = (tab.url(cx), tab.title(cx));
        let Some(webview) = tab.webview.take() else {
            return;
        };
        webview.read(cx).set_hidden(true);
        tab.title = title;
        if tab.pinned {
            tab.resume_url = Some(url);
        } else {
            tab.url = url;
        }
        log::debug!(target: "tabs", "tab {id} went to sleep");
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const NOW: u64 = 1_800_000_000;
    /// The saver off and memory normal: Orbit's own rules alone.
    const LEGACY: Policy = Policy {
        level: crate::settings::MemorySaver::Off,
        pressure: rb_tab_governor::MemoryPressure::Normal,
    };

    /// A loaded Today tab in the background, last used `hours` ago.
    fn tab(id: u64, hours: u64) -> TabUse {
        TabUse {
            id,
            pinned: false,
            in_use: false,
            loaded: true,
            in_call: false,
            notifies: false,
            crashed: false,
            playing_audio: false,
            web_audio: false,
            live_connection: false,
            downloading: false,
            last_used: NOW - hours * 3600,
        }
    }

    #[test]
    fn a_today_tab_archives_once_it_has_gone_unused_long_enough() {
        let tabs = [tab(1, 13), tab(2, 12), tab(3, 11)];
        assert_eq!(to_archive(&tabs, 12 * HOUR, NOW), [1, 2]);
    }

    #[test]
    fn a_sleeping_tab_archives_too() {
        let tabs = [TabUse {
            loaded: false,
            ..tab(1, 13)
        }];
        assert_eq!(to_archive(&tabs, 12 * HOUR, NOW), [1]);
    }

    #[test]
    fn pins_and_tabs_in_use_never_archive() {
        let tabs = [
            TabUse {
                pinned: true,
                ..tab(1, 99)
            },
            TabUse {
                in_use: true,
                ..tab(2, 99)
            },
            TabUse {
                in_call: true,
                ..tab(3, 99)
            },
        ];
        assert!(to_archive(&tabs, 12 * HOUR, NOW).is_empty());
    }

    #[test]
    fn a_clock_set_back_makes_nothing_look_old() {
        let tabs = [tab(1, 0)];
        assert!(to_archive(&tabs, HOUR, NOW - 3600).is_empty());
        assert!(to_sleep(&tabs, HOUR, NOW - 3600, LEGACY).is_empty());
    }

    #[test]
    fn a_background_tab_sleeps_whether_it_is_pinned_or_not_unless_it_notifies() {
        let tabs = [
            tab(1, 2),
            TabUse {
                pinned: true,
                ..tab(2, 2)
            },
            tab(3, 0),
            TabUse {
                pinned: true,
                notifies: true,
                ..tab(4, 2)
            },
        ];
        assert_eq!(to_sleep(&tabs, HOUR, NOW, LEGACY), [1, 2]);
    }

    #[test]
    fn a_tab_that_shows_notifications_never_sleeps() {
        let tabs = [
            TabUse {
                pinned: true,
                notifies: true,
                ..tab(1, 99)
            },
            TabUse {
                notifies: true,
                ..tab(2, 99)
            },
        ];
        assert!(to_sleep(&tabs, HOUR, NOW, LEGACY).is_empty());
    }

    #[test]
    fn tabs_that_show_notifications_are_left_out_of_the_cap() {
        let mut tabs: Vec<TabUse> = (0..13).map(|id| tab(id, id)).collect();
        for notifying in &mut tabs[10..] {
            notifying.notifies = true;
        }
        assert!(over_the_cap(&tabs, LEGACY).is_empty());
        tabs[0].notifies = true;
        tabs.push(tab(13, 13));
        assert!(over_the_cap(&tabs, LEGACY).is_empty());
    }

    #[test]
    fn the_active_tab_and_calls_never_sleep() {
        let tabs = [
            TabUse {
                in_use: true,
                ..tab(1, 99)
            },
            TabUse {
                in_call: true,
                ..tab(2, 99)
            },
        ];
        assert!(to_sleep(&tabs, HOUR, NOW, LEGACY).is_empty());
    }

    #[test]
    fn a_tab_with_no_page_has_nothing_to_unload() {
        let tabs = [TabUse {
            loaded: false,
            ..tab(1, 99)
        }];
        assert!(to_sleep(&tabs, HOUR, NOW, LEGACY).is_empty());
    }

    #[test]
    fn a_crashed_tab_stays_as_it_is() {
        let tabs = [TabUse {
            crashed: true,
            ..tab(1, 99)
        }];
        assert!(to_sleep(&tabs, HOUR, NOW, LEGACY).is_empty());
    }

    #[test]
    fn past_the_cap_the_least_recently_used_sleep_early() {
        let tabs: Vec<TabUse> = (0..13).map(|id| tab(id, id)).collect();
        assert_eq!(over_the_cap(&tabs, LEGACY), [10, 11, 12]);
        assert!(over_the_cap(&tabs[..10], LEGACY).is_empty());
    }

    #[test]
    fn sleeping_tabs_do_not_count_toward_the_cap() {
        let mut tabs: Vec<TabUse> = (0..11).map(|id| tab(id, id)).collect();
        tabs[0].loaded = false;
        assert!(over_the_cap(&tabs, LEGACY).is_empty());
    }

    #[test]
    fn pinned_tabs_are_left_out_of_the_cap() {
        let mut tabs: Vec<TabUse> = (0..13).map(|id| tab(id, id)).collect();
        for pinned in &mut tabs[10..] {
            pinned.pinned = true;
        }
        assert!(over_the_cap(&tabs, LEGACY).is_empty());
        tabs[0].pinned = true;
        tabs.push(tab(13, 13));
        assert!(over_the_cap(&tabs, LEGACY).is_empty());
        tabs.push(tab(14, 14));
        assert_eq!(over_the_cap(&tabs, LEGACY), [14]);
    }

    #[test]
    fn past_the_cap_tabs_in_use_calls_and_crashes_stay() {
        let mut tabs: Vec<TabUse> = (0..14).map(|id| tab(id, id)).collect();
        tabs[13].in_use = true;
        tabs[12].in_call = true;
        tabs[11].crashed = true;
        // The tab in use takes a place among the ten, pushing 9 out.
        assert_eq!(over_the_cap(&tabs, LEGACY), [9, 10]);
    }

    #[test]
    fn the_saver_keeps_sound_downloads_and_pins_awake_and_trims_under_pressure() {
        let moderate = Policy {
            level: crate::settings::MemorySaver::Moderate,
            pressure: rb_tab_governor::MemoryPressure::Normal,
        };
        let tabs = [
            TabUse {
                playing_audio: true,
                ..tab(1, 2)
            },
            TabUse {
                downloading: true,
                ..tab(2, 2)
            },
            TabUse {
                pinned: true,
                ..tab(3, 2)
            },
            tab(4, 2),
        ];
        assert_eq!(to_sleep(&tabs, HOUR, NOW, moderate), [4]);
        assert_eq!(to_sleep(&tabs, HOUR, NOW, LEGACY), [1, 2, 3, 4]);
        let critical = Policy {
            pressure: rb_tab_governor::MemoryPressure::Critical,
            ..moderate
        };
        let tabs: Vec<TabUse> = (0..8).map(|id| tab(id, id)).collect();
        assert!(over_the_cap(&tabs, moderate).is_empty());
        assert_eq!(over_the_cap(&tabs, critical), [5, 6, 7]);
    }

    #[test]
    fn live_connections_and_running_web_audio_protect_tabs_from_sleep_cap_and_archive() {
        let aggressive_critical = Policy {
            level: crate::settings::MemorySaver::Aggressive,
            pressure: rb_tab_governor::MemoryPressure::Critical,
        };
        let mut tabs: Vec<TabUse> = (0..13).map(|id| tab(id, 24)).collect();
        tabs[10].live_connection = true;
        tabs[11].web_audio = true;

        assert_eq!(
            to_sleep(&tabs[10..13], HOUR, NOW, aggressive_critical),
            [12]
        );
        assert_eq!(to_sleep(&tabs[10..13], HOUR, NOW, LEGACY), [12]);
        assert_eq!(over_the_cap(&tabs, LEGACY), [12]);
        assert!(!over_the_cap(&tabs, aggressive_critical).contains(&10));
        assert!(!over_the_cap(&tabs, aggressive_critical).contains(&11));
        assert_eq!(to_archive(&tabs[10..13], 12 * HOUR, NOW), [12]);
    }

    #[test]
    fn the_question_is_a_message_the_app_will_hear() {
        let script = format!("{ANSWER_PREFIX:?} + {HAS_WORK_IN_IT}");
        let script = gpui_cef::post_message_script(&script);
        assert!(script.starts_with("console.debug(\"gpui-cef:message:\""));
        assert!(script.contains("\"orbit-idle:\" + (() =>"));
    }
}
