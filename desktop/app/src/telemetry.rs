//! Counting how many people use the browser, and crash reports they choose
//! to send. That is all that is ever sent, and only to PostHog.
//!
//! What goes out, and when:
//!
//! - `installed`, once, after the user agreed to usage counts.
//! - `active_day`, at most once per UTC day while the browser runs, after the
//!   same agreement.
//! - `crash_report`, only when the user presses Send on the card after a
//!   crash. That card asks each time, whatever the usage counts setting says.
//!
//! Each event carries the browser's version, macOS's version and the CPU
//! type, and a crash report what [`crate::crash::Summary`] holds. None
//! carries an id: `distinct_id` is new and random for every event, and
//! events are sent as anonymous, so PostHog makes no person of them.
//! `$geoip_disable` stops it working out a place from the IP address, and the
//! PostHog project is set to discard addresses. No addresses of pages, no
//! searches, nothing about tabs.
//!
//! Only an official release can send at all. The project key goes in through
//! `ORBIT_POSTHOG_KEY` when xtask builds a signed release (see
//! `xtask/telemetry.json`), so dev builds, builds from source and forks have
//! none and send nothing. `DO_NOT_TRACK=1`, or `defaults write <bundle id>
//! TelemetryDisabled -bool true`, turns it all off before anything is asked.

use std::{path::PathBuf, time::Duration};

use gpui::{App, AsyncApp};
use serde_json::{json, Map, Value};

use crate::{prefs, settings};

/// What the card asking about usage counts says. It has to stay true to
/// [`base_properties`], as do the welcome page's and Settings' own words:
/// the test below fails when a property comes or goes.
pub const QUESTION: &str = concat!(
    "To see how many people use ",
    crate::brand::short_name!(),
    ", it sends an anonymous signal when it's installed and once a day it's used, with only ",
    crate::brand::short_name!(),
    "'s and macOS's versions and the kind of processor. No ID, no IP address kept, nothing ",
    "about the sites you visit. You can change this any time in Settings."
);

/// PostHog's project key. Not a secret: it can only send events.
const KEY: Option<&str> = option_env!("ORBIT_POSTHOG_KEY");
const HOST: Option<&str> = option_env!("ORBIT_POSTHOG_HOST");
const DEFAULT_HOST: &str = "https://eu.i.posthog.com";
/// How often a running browser looks at whether a new day has begun.
const DAY_CHECK: Duration = Duration::from_secs(60 * 60);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_FILE: &str = "telemetry.json";

/// The project key, when this build has one.
fn key() -> Option<&'static str> {
    KEY.map(str::trim).filter(|key| !key.is_empty())
}

/// Whether this build can send anything at all, and the person has not
/// turned it off outside the browser.
pub fn available() -> bool {
    key().is_some() && !turned_off_outside()
}

/// `DO_NOT_TRACK`, as many tools read it: set and not `0`.
fn do_not_track(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        let value = value.trim();
        !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
    })
}

fn turned_off_outside() -> bool {
    do_not_track(std::env::var("DO_NOT_TRACK").ok().as_deref()) || platform::disabled_by_default()
}

/// Whether to ask about usage counts: there is something to ask about, and
/// it has not been answered.
pub fn should_ask() -> bool {
    available() && settings::current().usage_counts.is_none()
}

/// What has been sent already, kept in the profile rather than in settings,
/// so a profile carried to another Mac counts as a new install there.
#[derive(Debug, Default, PartialEq)]
struct State {
    installed: bool,
    /// The last UTC day an `active_day` went out, as `YYYY-MM-DD`.
    last_day: Option<String>,
}

fn state_path() -> Option<PathBuf> {
    Some(prefs::profile_dir()?.join(STATE_FILE))
}

fn load_state() -> State {
    let Some(path) = state_path() else {
        return State::default();
    };
    let map = prefs::load_object(&path).into_map();
    State {
        installed: map
            .get("installed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        last_day: map
            .get("last_day")
            .and_then(Value::as_str)
            .map(str::to_string),
    }
}

fn save_state(state: &State) {
    let Some(path) = state_path() else {
        return;
    };
    let mut map = Map::new();
    map.insert("installed".into(), state.installed.into());
    if let Some(day) = &state.last_day {
        map.insert("last_day".into(), day.clone().into());
    }
    prefs::save_object(&path, map, "usage counts");
}

/// Today, in UTC, so a day is the same day for everyone.
fn utc_day(unix: u64) -> String {
    let (year, month, day) = crate::crash::civil_date((unix / 86_400) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

/// What is due to be sent, given what was sent before.
fn due(state: &State, today: &str) -> Vec<&'static str> {
    let mut events = Vec::new();
    if !state.installed {
        events.push("installed");
    }
    if state.last_day.as_deref() != Some(today) {
        events.push("active_day");
    }
    events
}

/// Starts counting, if the person agreed: now, and then each hour in case a
/// new day has begun. Run once at launch.
pub fn start(cx: &mut App) {
    if key().is_none() {
        return;
    }
    send_due(cx);
    cx.spawn(async move |cx: &mut AsyncApp| loop {
        cx.background_executor().timer(DAY_CHECK).await;
        cx.update(|cx| send_due(cx));
    })
    .detach();
}

/// The person has just answered the question about usage counts.
pub fn answer(agreed: bool, cx: &mut App) {
    let current = settings::current();
    settings::set(settings::Settings {
        usage_counts: Some(agreed),
        ..(*current).clone()
    });
    if agreed {
        send_due(cx);
    }
}

/// Sends what is due, if counting is on. Marks each event sent only once it
/// went through, so a Mac that was offline sends it later.
pub fn send_due(cx: &App) {
    if !available() || settings::current().usage_counts != Some(true) {
        return;
    }
    let today = utc_day(crate::session::unix_now());
    let events = due(&load_state(), &today);
    if events.is_empty() {
        return;
    }
    let properties = base_properties();
    cx.background_executor()
        .spawn(async move {
            for event in events {
                if let Err(error) = send(event, properties.clone()) {
                    log::info!("could not send {event}: {error}");
                    continue;
                }
                // Read again: another send may have finished meanwhile.
                let mut state = load_state();
                match event {
                    "installed" => state.installed = true,
                    _ => state.last_day = Some(today.clone()),
                }
                save_state(&state);
            }
        })
        .detach();
}

/// Sends a crash report the person chose to send. `done` hears whether it
/// went.
pub fn send_crash_report(
    summary: crate::crash::Summary,
    cx: &mut App,
    done: impl FnOnce(bool, &mut App) + 'static,
) {
    if !available() {
        done(false, cx);
        return;
    }
    let mut properties = base_properties();
    properties.extend(summary.to_properties());
    let task = cx
        .background_executor()
        .spawn(async move { send("crash_report", properties) });
    cx.spawn(async move |cx: &mut AsyncApp| {
        let sent = match task.await {
            Ok(()) => true,
            Err(error) => {
                log::warn!("could not send the crash report: {error}");
                false
            }
        };
        cx.update(|cx| done(sent, cx));
    })
    .detach();
}

/// What every event says: versions and CPU, and the flags that keep it
/// anonymous.
fn base_properties() -> Map<String, Value> {
    let mut properties = Map::new();
    properties.insert("app_version".into(), env!("CARGO_PKG_VERSION").into());
    properties.insert("os_version".into(), platform::os_version().into());
    properties.insert("arch".into(), std::env::consts::ARCH.into());
    properties.insert("$process_person_profile".into(), false.into());
    properties.insert("$geoip_disable".into(), true.into());
    properties
}

/// The body PostHog's capture endpoint takes for one event.
fn body(key: &str, event: &str, distinct_id: &str, properties: Map<String, Value>) -> Value {
    json!({
        "api_key": key,
        "event": event,
        "distinct_id": distinct_id,
        "properties": properties,
    })
}

/// A new random id, so no two events can be tied together.
fn random_id() -> String {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        // Without randomness there is still no id worth having: every event
        // gets the same one, which ties nothing together either.
        return "anonymous".into();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One event, on the calling thread. Blocks; never on the main thread.
fn send(event: &str, properties: Map<String, Value>) -> Result<(), String> {
    let key = key().ok_or("no project key in this build")?;
    let host = HOST
        .map(str::trim)
        .filter(|host| host.starts_with("https://"))
        .unwrap_or(DEFAULT_HOST)
        .trim_end_matches('/');
    let payload = body(key, event, &random_id(), properties);
    ureq::AgentBuilder::new()
        .timeout(SEND_TIMEOUT)
        .build()
        .post(&format!("{host}/i/v0/e/"))
        .set("Content-Type", "application/json")
        .send_string(&payload.to_string())
        .map_err(|error| error.to_string())?;
    log::debug!("sent {event}");
    Ok(())
}

#[cfg(target_os = "macos")]
mod platform {
    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject, Bool},
    };

    /// `defaults write <bundle id> TelemetryDisabled -bool true`.
    pub fn disabled_by_default() -> bool {
        let read = || -> Option<bool> {
            // SAFETY: Foundation class messages; the key is a static C
            // string and the string made from it is autoreleased.
            unsafe {
                let defaults: *mut AnyObject =
                    msg_send![AnyClass::get(c"NSUserDefaults")?, standardUserDefaults];
                let key: *mut AnyObject = msg_send![
                    AnyClass::get(c"NSString")?,
                    stringWithUTF8String: c"TelemetryDisabled".as_ptr()
                ];
                let on: Bool = msg_send![defaults.as_ref()?, boolForKey: key.as_ref()?];
                Some(on.as_bool())
            }
        };
        read().unwrap_or(false)
    }

    /// Like `15.1.1`.
    pub fn os_version() -> String {
        #[repr(C)]
        struct Version {
            major: isize,
            minor: isize,
            patch: isize,
        }
        // `objc2` needs to know how the struct is laid out to return it. It
        // has no name of its own: `NSOperatingSystemVersion` is a typedef of
        // a struct without one, which the runtime calls `?`, and a build
        // that checks its messages refuses any other.
        unsafe impl objc2::Encode for Version {
            const ENCODING: objc2::Encoding =
                objc2::Encoding::Struct("?", &[isize::ENCODING, isize::ENCODING, isize::ENCODING]);
        }
        let read = || -> Option<String> {
            // SAFETY: a Foundation property returning a plain struct.
            unsafe {
                let info: *mut AnyObject = msg_send![AnyClass::get(c"NSProcessInfo")?, processInfo];
                let version: Version = msg_send![info.as_ref()?, operatingSystemVersion];
                Some(format!(
                    "{}.{}.{}",
                    version.major, version.minor, version.patch
                ))
            }
        };
        read().unwrap_or_default()
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn disabled_by_default() -> bool {
        false
    }

    pub fn os_version() -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_install_owes_both_events() {
        assert_eq!(
            due(&State::default(), "2026-11-25"),
            ["installed", "active_day"]
        );
    }

    #[test]
    fn a_day_is_counted_once() {
        let state = State {
            installed: true,
            last_day: Some("2026-11-25".into()),
        };
        assert!(due(&state, "2026-11-25").is_empty());
        assert_eq!(due(&state, "2026-11-26"), ["active_day"]);
    }

    #[test]
    fn days_are_utc_dates() {
        // 2026-11-01 16:11:05 UTC.
        assert_eq!(utc_day(1_793_549_465), "2026-11-01");
        assert_eq!(utc_day(0), "1970-01-01");
    }

    #[test]
    fn do_not_track_means_any_value_but_zero() {
        assert!(do_not_track(Some("1")));
        assert!(do_not_track(Some("true")));
        assert!(!do_not_track(Some("0")));
        assert!(!do_not_track(Some("")));
        assert!(!do_not_track(None));
    }

    #[test]
    fn every_event_is_anonymous_and_says_only_versions_and_cpu() {
        let properties = base_properties();
        assert_eq!(properties["$process_person_profile"], false);
        assert_eq!(properties["$geoip_disable"], true);
        let mut keys: Vec<_> = properties.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "$geoip_disable",
                "$process_person_profile",
                "app_version",
                "arch",
                "os_version"
            ]
        );
        // What the person is told goes: versions, and `arch`.
        assert!(QUESTION.contains("versions and the kind of processor"));
        assert!(include_str!("extensions/welcome.html").contains("Apple silicon or Intel"));
        assert!(include_str!("extensions/settings.html").contains("the kind of processor"));
    }

    #[test]
    fn no_two_events_share_an_id() {
        let (a, b) = (random_id(), random_id());
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }

    #[test]
    fn the_body_is_what_posthog_takes() {
        let sent = body("phc_x", "active_day", "abc", base_properties());
        assert_eq!(sent["api_key"], "phc_x");
        assert_eq!(sent["event"], "active_day");
        assert_eq!(sent["distinct_id"], "abc");
        assert_eq!(sent["properties"]["$geoip_disable"], true);
    }

    #[test]
    fn a_build_without_a_key_sends_nothing() {
        // Tests are never built with the release's key.
        assert!(!available());
        assert!(!should_ask());
    }
}
