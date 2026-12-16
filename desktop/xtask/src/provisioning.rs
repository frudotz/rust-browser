//! The Developer ID provisioning profile that passkeys need, once Apple grants
//! the entitlement. docs/release.md has the background.
//!
//! The entitlement is managed: a signature that claims it is only honoured
//! with a profile that grants it, and an app claiming it without one does not
//! launch at all. So nothing here changes a build unless a profile is given,
//! and then the profile has to be the right one.

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{bail, Context};
use plist::{Dictionary, Value};

use crate::IDENTIFIER;

pub const PROFILE_VAR: &str = "ORBIT_PROVISIONING_PROFILE";
pub const PASSKEY_ENTITLEMENT: &str = "com.apple.developer.web-browser.public-key-credential";
/// macOS's names for the App ID and team entitlements. iOS calls the first
/// one `application-identifier`.
const APP_ID_ENTITLEMENT: &str = "com.apple.application-identifier";
const TEAM_ENTITLEMENT: &str = "com.apple.developer.team-identifier";

/// What matters in a decoded profile.
#[derive(Debug)]
pub struct Profile {
    /// The `.provisionprofile` file itself, which goes into the bundle as is.
    pub source: PathBuf,
    name: String,
    team: String,
    app_id: String,
    entitlements: Dictionary,
}

/// The team a signing identity belongs to, from the "(ABCDE12345)" at the end
/// of its name. An identity given as a certificate hash has none to read.
pub fn identity_team(identity: &str) -> Option<&str> {
    let team = identity.trim().strip_suffix(')')?.rsplit_once('(')?.1;
    let valid = team.len() == 10 && team.chars().all(|c| c.is_ascii_alphanumeric());
    valid.then_some(team)
}

fn string<'a>(dictionary: &'a Dictionary, key: &str) -> anyhow::Result<&'a str> {
    dictionary
        .get(key)
        .and_then(Value::as_string)
        .with_context(|| format!("the profile has no {key}"))
}

/// Reads the plist `security cms -D` prints and checks it is a Developer ID
/// profile for this app that grants passkeys and has not expired.
/// `identity` is the signing identity, whose team has to be the profile's.
pub fn parse(
    source: &Path,
    decoded: &[u8],
    identity: &str,
    now: SystemTime,
) -> anyhow::Result<Profile> {
    let value = Value::from_reader_xml(decoded).context("the profile is not a plist")?;
    let profile = value
        .as_dictionary()
        .context("the profile is not a dictionary")?;
    let name = string(profile, "Name").unwrap_or("unnamed").to_string();

    if let Some(platforms) = profile.get("Platform").and_then(Value::as_array) {
        if !platforms.iter().any(|p| p.as_string() == Some("OSX")) {
            bail!("profile \"{name}\" is not for macOS");
        }
    }
    // A development profile lists the Macs it runs on instead.
    if profile
        .get("ProvisionsAllDevices")
        .and_then(Value::as_boolean)
        != Some(true)
    {
        bail!(
            "profile \"{name}\" is not a Developer ID profile; make one of that kind for \
             {IDENTIFIER} in the developer portal"
        );
    }
    let expires = profile
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .context("the profile has no ExpirationDate")?;
    if SystemTime::from(expires) <= now {
        bail!("profile \"{name}\" has expired; download a fresh one");
    }

    let team = profile
        .get("TeamIdentifier")
        .and_then(Value::as_array)
        .and_then(|teams| teams.first())
        .and_then(Value::as_string)
        .context("the profile has no TeamIdentifier")?
        .to_string();
    let entitlements = profile
        .get("Entitlements")
        .and_then(Value::as_dictionary)
        .context("the profile has no Entitlements")?
        .clone();
    let app_id = string(&entitlements, APP_ID_ENTITLEMENT)?.to_string();
    let expected = format!("{team}.{IDENTIFIER}");
    if app_id != expected {
        bail!("profile \"{name}\" is for {app_id}, this app is {expected}");
    }
    let profile_team = string(&entitlements, TEAM_ENTITLEMENT)?;
    if profile_team != team {
        bail!("profile \"{name}\" names two teams, {team} and {profile_team}");
    }
    match identity_team(identity) {
        Some(signer) if signer != team => {
            bail!("profile \"{name}\" belongs to team {team}, the signing identity to {signer}")
        }
        Some(_) => {}
        None => eprintln!(
            "could not read a team from the signing identity; codesign will refuse a \
             profile from another team"
        ),
    }
    if entitlements
        .get(PASSKEY_ENTITLEMENT)
        .and_then(Value::as_boolean)
        != Some(true)
    {
        bail!(
            "profile \"{name}\" does not grant {PASSKEY_ENTITLEMENT}; Apple has to add it to \
             the App ID first"
        );
    }
    Ok(Profile {
        source: source.to_path_buf(),
        name,
        team,
        app_id,
        entitlements,
    })
}

impl Profile {
    /// The main app's entitlements for a build with this profile: the usual
    /// ones, plus the App ID and team the profile ties the signature to and
    /// the passkey entitlement it grants. Values come from the profile, as a
    /// signature may only claim what the profile allows.
    pub fn app_entitlements(&self, base: &Dictionary) -> Dictionary {
        let mut merged = base.clone();
        for key in [APP_ID_ENTITLEMENT, TEAM_ENTITLEMENT, PASSKEY_ENTITLEMENT] {
            if let Some(value) = self.entitlements.get(key) {
                merged.insert(key.into(), value.clone());
            }
        }
        merged
    }

    pub fn describe(&self) -> String {
        format!(
            "\"{}\" for {} (team {}), with passkeys",
            self.name, self.app_id, self.team
        )
    }

    /// Embeds the profile where macOS looks for it and writes the main app's
    /// entitlements next to the bundle. Returns that file, for codesign.
    pub fn install(&self, app: &Path) -> anyhow::Result<PathBuf> {
        std::fs::copy(&self.source, app.join("Contents/embedded.provisionprofile"))
            .context("could not embed the provisioning profile")?;
        let base = Value::from_file(crate::sign::entitlements_dir().join("app.entitlements"))?
            .into_dictionary()
            .context("app.entitlements is not a dictionary")?;
        let file = app
            .parent()
            .context("the bundle has no parent folder")?
            .join("app-provisioned.entitlements");
        Value::Dictionary(self.app_entitlements(&base)).to_file_xml(&file)?;
        Ok(file)
    }
}

/// The profile's plist, which is wrapped in a CMS signature.
#[cfg(target_os = "macos")]
fn decode(path: &Path) -> anyhow::Result<Vec<u8>> {
    let output = std::process::Command::new("security")
        .args(["cms", "-D", "-i"])
        .arg(path)
        .output()
        .context("could not run security")?;
    anyhow::ensure!(
        output.status.success(),
        "could not decode {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

#[cfg(not(target_os = "macos"))]
fn decode(_: &Path) -> anyhow::Result<Vec<u8>> {
    bail!("decoding a provisioning profile needs macOS's security tool")
}

/// The profile from the environment, checked, or `None` when none is set.
/// Checked before the long build, so a wrong profile fails fast.
pub fn configured(path: Option<String>, identity: &str) -> anyhow::Result<Option<Profile>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    let decoded = decode(&path)?;
    parse(&path, &decoded, identity, SystemTime::now())
        .with_context(|| format!("{PROFILE_VAR}={}", path.display()))
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const IDENTITY: &str = "Developer ID Application: Someone (ABCDE12345)";

    fn profile_plist(change: impl FnOnce(&mut Dictionary)) -> Vec<u8> {
        let mut entitlements = Dictionary::new();
        entitlements.insert(
            APP_ID_ENTITLEMENT.into(),
            format!("ABCDE12345.{IDENTIFIER}").into(),
        );
        entitlements.insert(TEAM_ENTITLEMENT.into(), "ABCDE12345".into());
        entitlements.insert(PASSKEY_ENTITLEMENT.into(), true.into());
        entitlements.insert(
            "keychain-access-groups".into(),
            Value::Array(vec!["ABCDE12345.*".into()]),
        );
        let mut profile = Dictionary::new();
        profile.insert("Name".into(), "Passkeys".into());
        profile.insert("Platform".into(), Value::Array(vec!["OSX".into()]));
        profile.insert("ProvisionsAllDevices".into(), true.into());
        profile.insert(
            "TeamIdentifier".into(),
            Value::Array(vec!["ABCDE12345".into()]),
        );
        let expires = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        profile.insert("ExpirationDate".into(), Value::Date(expires.into()));
        profile.insert("Entitlements".into(), Value::Dictionary(entitlements));
        change(&mut profile);
        let mut xml = Vec::new();
        Value::Dictionary(profile).to_writer_xml(&mut xml).unwrap();
        xml
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn entitlements(profile: &mut Dictionary) -> &mut Dictionary {
        profile
            .get_mut("Entitlements")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
    }

    fn error(change: impl FnOnce(&mut Dictionary)) -> String {
        parse(Path::new("p"), &profile_plist(change), IDENTITY, now())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn the_team_comes_from_the_end_of_the_identity() {
        assert_eq!(identity_team(IDENTITY), Some("ABCDE12345"));
        assert_eq!(
            identity_team("0123456789ABCDEF0123456789ABCDEF01234567"),
            None
        );
        assert_eq!(identity_team("Name (with) words"), None);
    }

    #[test]
    fn a_matching_profile_adds_exactly_the_three_entitlements() {
        let profile = parse(Path::new("p"), &profile_plist(|_| {}), IDENTITY, now()).unwrap();
        let mut base = Dictionary::new();
        base.insert("com.apple.security.device.camera".into(), true.into());
        let merged = profile.app_entitlements(&base);
        let keys: Vec<&str> = merged.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "com.apple.security.device.camera",
                APP_ID_ENTITLEMENT,
                TEAM_ENTITLEMENT,
                PASSKEY_ENTITLEMENT
            ]
        );
        assert_eq!(
            merged[APP_ID_ENTITLEMENT].as_string(),
            Some(format!("ABCDE12345.{IDENTIFIER}").as_str())
        );
        assert_eq!(merged[PASSKEY_ENTITLEMENT].as_boolean(), Some(true));
        assert!(!merged.contains_key("keychain-access-groups"));
    }

    #[test]
    fn a_profile_for_another_app_is_refused() {
        let message = error(|profile| {
            entitlements(profile).insert(
                APP_ID_ENTITLEMENT.into(),
                "ABCDE12345.com.example.other".into(),
            );
        });
        assert!(message.contains("com.example.other"), "{message}");
    }

    #[test]
    fn a_profile_from_another_team_is_refused() {
        let message = parse(
            Path::new("p"),
            &profile_plist(|_| {}),
            "Developer ID Application: Else (ZZZZZ99999)",
            now(),
        )
        .unwrap_err()
        .to_string();
        assert!(message.contains("ZZZZZ99999"), "{message}");
    }

    #[test]
    fn a_development_profile_is_refused() {
        let message = error(|profile| {
            profile.remove("ProvisionsAllDevices");
        });
        assert!(message.contains("not a Developer ID profile"), "{message}");
    }

    #[test]
    fn an_expired_profile_is_refused() {
        let message = error(|profile| {
            let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
            profile.insert("ExpirationDate".into(), Value::Date(past.into()));
        });
        assert!(message.contains("expired"), "{message}");
    }

    #[test]
    fn a_profile_without_passkeys_is_refused() {
        let message = error(|profile| {
            entitlements(profile).remove(PASSKEY_ENTITLEMENT);
        });
        assert!(message.contains(PASSKEY_ENTITLEMENT), "{message}");
    }

    #[test]
    fn an_ios_profile_is_refused() {
        let message = error(|profile| {
            profile.insert("Platform".into(), Value::Array(vec!["iOS".into()]));
        });
        assert!(message.contains("not for macOS"), "{message}");
    }

    #[test]
    fn no_profile_changes_nothing() {
        assert!(configured(None, IDENTITY).unwrap().is_none());
    }
}
