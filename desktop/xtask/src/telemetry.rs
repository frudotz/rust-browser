//! The PostHog project that usage counts and crash reports go to. Like the
//! update feed, it lives in `telemetry.json` beside this crate, and only goes
//! into a release signed by the team the file names: dev builds, builds from
//! source and forks signed with their own Developer ID have no key, and the
//! browser sends nothing without one (see `app/src/telemetry.rs`). The key is
//! not secret: a project key can only send events.

use anyhow::{bail, Context};

use crate::bundle::Signing;

/// What the browser reads with `option_env!`.
pub const KEY_VAR: &str = "ORBIT_POSTHOG_KEY";
pub const HOST_VAR: &str = "ORBIT_POSTHOG_HOST";

#[derive(Debug, PartialEq)]
pub struct TelemetryConfig {
    pub key: String,
    pub host: String,
    /// The Apple team whose releases the key is for.
    pub team_id: String,
}

fn parse(text: &str) -> anyhow::Result<Option<TelemetryConfig>> {
    let config: serde_json::Value = serde_json::from_str(text)?;
    let field = |name: &str| config[name].as_str().unwrap_or_default().trim().to_string();
    let (key, host) = (field("posthog_key"), field("posthog_host"));
    if key.is_empty() {
        return Ok(None);
    }
    let team_id = crate::updates::team_id(&field("team_id"))?;
    if !key.starts_with("phc_") {
        bail!("posthog_key should be a project key, starting with phc_");
    }
    if !host.starts_with("https://") {
        bail!("posthog_host must be https, not {host:?}");
    }
    Ok(Some(TelemetryConfig { key, host, team_id }))
}

pub fn configured() -> anyhow::Result<Option<TelemetryConfig>> {
    parse(include_str!("../telemetry.json")).context("xtask/telemetry.json")
}

/// The config a build signed so gets, if any, and a line saying why.
fn decide(config: Option<TelemetryConfig>, signing: &Signing) -> (Option<TelemetryConfig>, String) {
    let Some(config) = config else {
        return (
            None,
            "Usage counts: off, xtask/telemetry.json has no key".into(),
        );
    };
    match signing.refusal(&config.team_id) {
        Some(why) => (None, format!("Usage counts: off, {why}")),
        None => {
            let line = format!("Usage counts: on, to {}", config.host);
            (Some(config), line)
        }
    }
}

/// What goes into a build signed so, said out loud.
pub fn for_build(config: Option<TelemetryConfig>, signing: &Signing) -> Option<TelemetryConfig> {
    let (config, line) = decide(config, signing);
    println!("{line}");
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEAM: &str = r#""team_id": "Q2DQ63L368""#;

    fn config(key: &str, host: &str) -> String {
        format!(r#"{{"posthog_key": "{key}", "posthog_host": "{host}", {TEAM}}}"#)
    }

    #[test]
    fn no_key_turns_it_off() {
        let text = r#"{"posthog_key": "", "posthog_host": "https://eu.i.posthog.com"}"#;
        assert_eq!(parse(text).unwrap(), None);
    }

    #[test]
    fn a_key_needs_an_https_host() {
        assert!(parse(&config("phc_x", "http://x")).is_err());
        let config = parse(&config("phc_x", "https://x")).unwrap().unwrap();
        assert_eq!(config.key, "phc_x");
        assert_eq!(config.team_id, "Q2DQ63L368");
    }

    #[test]
    fn a_personal_key_is_refused() {
        // A personal API key can read the project, and must never ship.
        assert!(parse(&config("phx_x", "https://x")).is_err());
    }

    #[test]
    fn a_key_needs_the_team_it_is_for() {
        assert!(parse(r#"{"posthog_key": "phc_x", "posthog_host": "https://x"}"#).is_err());
    }

    #[test]
    fn only_a_release_signed_by_that_team_gets_the_key() {
        let ours = || parse(&config("phc_x", "https://x")).unwrap();
        let (given, line) = decide(ours(), &Signing::Team("Q2DQ63L368".into()));
        assert!(given.is_some(), "{line}");
        let (given, line) = decide(ours(), &Signing::Team("ABCDE12345".into()));
        assert!(given.is_none());
        assert!(line.contains("ABCDE12345"), "{line}");
        assert!(decide(ours(), &Signing::Unsigned).0.is_none());
        assert!(decide(ours(), &Signing::Unknown).0.is_none());
    }

    #[test]
    fn the_checked_in_config_is_usable() {
        let config = configured().unwrap().unwrap();
        assert_eq!(
            config.team_id,
            crate::updates::configured().unwrap().unwrap().team_id()
        );
    }
}
