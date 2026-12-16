//! The update feed. Its URL and public key are not secret, so they live in
//! `updates.json` beside this crate, where a release cannot forget them. With
//! both empty the updater stays out of the build. So it does in a release
//! signed by any team but the one the file names: a fork signing with its own
//! Developer ID would otherwise take our updates, signed with our key.

use anyhow::{bail, Context};
use base64::Engine;
use plist::Value;

use crate::bundle::Signing;

#[derive(Debug, PartialEq)]
pub struct UpdateConfig {
    feed_url: String,
    public_key: String,
    team_id: String,
}

/// An Apple Team ID as the config files give it: ten letters and digits.
pub fn team_id(value: &str) -> anyhow::Result<String> {
    let valid = value.len() == 10 && value.chars().all(|c| c.is_ascii_alphanumeric());
    if !valid {
        bail!("team_id must be the Apple Team ID the releases are signed by, not {value:?}");
    }
    Ok(value.to_string())
}

impl UpdateConfig {
    pub fn feed_url(&self) -> &str {
        &self.feed_url
    }

    /// The Apple team whose releases this feed is for.
    pub fn team_id(&self) -> &str {
        &self.team_id
    }

    /// What Sparkle reads from the main bundle. Requiring a signed feed and
    /// checking before extraction make it refuse anything the key did not
    /// sign, the feed included.
    pub fn info_plist_entries(&self) -> Vec<(String, Value)> {
        vec![
            ("SUFeedURL".into(), self.feed_url.clone().into()),
            ("SUPublicEDKey".into(), self.public_key.clone().into()),
            ("SUEnableAutomaticChecks".into(), true.into()),
            ("SUVerifyUpdateBeforeExtraction".into(), true.into()),
            ("SURequireSignedFeed".into(), true.into()),
        ]
    }
}

fn parse(text: &str) -> anyhow::Result<Option<UpdateConfig>> {
    let config: serde_json::Value = serde_json::from_str(text)?;
    let field = |name: &str| config[name].as_str().unwrap_or_default().trim().to_string();
    let (feed_url, public_key) = (field("feed_url"), field("public_key"));
    if feed_url.is_empty() && public_key.is_empty() {
        return Ok(None);
    }
    if feed_url.is_empty() || public_key.is_empty() {
        bail!("feed_url and public_key only work together, one of them is empty");
    }
    if !feed_url.starts_with("https://") {
        bail!("feed_url must be https, not {feed_url}");
    }
    let key = base64::engine::general_purpose::STANDARD
        .decode(&public_key)
        .context("public_key is not base64")?;
    if key.len() != 32 {
        bail!(
            "public_key is {} bytes, an EdDSA key from Sparkle's generate_keys is 32",
            key.len()
        );
    }
    Ok(Some(UpdateConfig {
        feed_url,
        public_key,
        team_id: team_id(&field("team_id"))?,
    }))
}

pub fn configured() -> anyhow::Result<Option<UpdateConfig>> {
    parse(include_str!("../updates.json")).context("xtask/updates.json")
}

/// The config a build signed so gets, if any, and a line saying why.
fn decide(config: Option<UpdateConfig>, signing: &Signing) -> (Option<UpdateConfig>, String) {
    let Some(config) = config else {
        return (None, "Updates: off, xtask/updates.json is empty".into());
    };
    match signing.refusal(&config.team_id) {
        Some(why) => (None, format!("Updates: off, {why}")),
        None => {
            let line = format!("Updates: on, from {}", config.feed_url);
            (Some(config), line)
        }
    }
}

/// What goes into a build signed so, said out loud.
pub fn for_build(config: Option<UpdateConfig>, signing: &Signing) -> Option<UpdateConfig> {
    let (config, line) = decide(config, signing);
    println!("{line}");
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "pfIShU4dEXqPd5ObYNfDBiQWcXozk7estwzTnF9BamQ=";

    fn full() -> String {
        format!(
            r#"{{"feed_url": "https://x/a.xml", "public_key": "{KEY}", "team_id": "Q2DQ63L368"}}"#
        )
    }

    #[test]
    fn empty_values_turn_the_updater_off() {
        assert_eq!(
            parse(r#"{"feed_url": "", "public_key": ""}"#).unwrap(),
            None
        );
    }

    #[test]
    fn the_checked_in_config_is_usable() {
        assert!(configured().is_ok());
    }

    #[test]
    fn one_value_without_the_other_is_a_mistake() {
        let text = format!(r#"{{"feed_url": "", "public_key": "{KEY}"}}"#);
        assert!(parse(&text).is_err());
        assert!(parse(r#"{"feed_url": "https://x/a.xml", "public_key": ""}"#).is_err());
    }

    #[test]
    fn the_feed_must_be_https() {
        let text = format!(r#"{{"feed_url": "http://x/a.xml", "public_key": "{KEY}"}}"#);
        let message = parse(&text).unwrap_err().to_string();
        assert!(message.contains("https"), "{message}");
    }

    #[test]
    fn the_key_must_be_an_eddsa_public_key() {
        let text = r#"{"feed_url": "https://x/a.xml", "public_key": "c2hvcnQ="}"#;
        assert!(parse(text).is_err());
        let text = r#"{"feed_url": "https://x/a.xml", "public_key": "not base64!"}"#;
        assert!(parse(text).is_err());
    }

    #[test]
    fn a_feed_needs_the_team_it_is_for() {
        let text = format!(r#"{{"feed_url": "https://x/a.xml", "public_key": "{KEY}"}}"#);
        assert!(parse(&text).unwrap_err().to_string().contains("team_id"));
        let text = full().replace("Q2DQ63L368", "Q2DQ");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn only_a_release_signed_by_that_team_gets_the_updater() {
        let ours = || parse(&full()).unwrap();
        assert!(decide(ours(), &Signing::Team("Q2DQ63L368".into()))
            .0
            .is_some());
        let (given, line) = decide(ours(), &Signing::Team("ABCDE12345".into()));
        assert!(given.is_none());
        assert!(line.contains("ABCDE12345"), "{line}");
        assert!(decide(ours(), &Signing::Unsigned).0.is_none());
    }

    #[test]
    fn a_full_config_makes_sparkle_strict() {
        let entries = parse(&full()).unwrap().unwrap().info_plist_entries();
        let value = |key: &str| {
            entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
                .unwrap()
        };
        assert_eq!(value("SUFeedURL").as_string(), Some("https://x/a.xml"));
        assert_eq!(value("SURequireSignedFeed").as_boolean(), Some(true));
        assert_eq!(
            value("SUVerifyUpdateBeforeExtraction").as_boolean(),
            Some(true)
        );
    }
}
