//! Sending a signed bundle to Apple and stapling the ticket to it.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};

use crate::{APP_NAME, VERSION};

const PROFILE_VAR: &str = "ORBIT_NOTARY_PROFILE";
const ACCOUNT_VARS: [&str; 3] = [
    "ORBIT_NOTARY_APPLE_ID",
    "ORBIT_NOTARY_TEAM_ID",
    "ORBIT_NOTARY_PASSWORD",
];

/// notarytool's own arguments for logging in, from the environment. A stored
/// keychain profile is preferred: it keeps the password out of `ps`.
pub fn credentials(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Vec<String>> {
    if let Some(profile) = env(PROFILE_VAR) {
        return Ok(vec!["--keychain-profile".into(), profile]);
    }
    let values = ACCOUNT_VARS.map(&env);
    if let [Some(apple_id), Some(team), Some(password)] = values.clone() {
        return Ok(vec![
            "--apple-id".into(),
            apple_id,
            "--team-id".into(),
            team,
            "--password".into(),
            password,
        ]);
    }
    let missing: Vec<&str> = ACCOUNT_VARS
        .iter()
        .zip(&values)
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| *name)
        .collect();
    bail!(
        "no notary credentials: set {PROFILE_VAR} to a profile saved with `xcrun notarytool \
         store-credentials`, or set {}. docs/release.md has the steps.",
        missing.join(", ")
    )
}

/// Asks Apple for the submission history, which needs nothing but valid
/// credentials, so a wrong profile or an expired app-specific password stops
/// the run before the long build rather than after it.
pub fn check_credentials(credentials: &[String]) -> anyhow::Result<()> {
    let output = Command::new("xcrun")
        .args(["notarytool", "history"])
        .args(credentials)
        .args(["--output-format", "json"])
        .output()
        .context("could not run notarytool")?;
    anyhow::ensure!(
        output.status.success(),
        "notarytool does not accept the notary credentials: {} {}\n\
         Save them again with `xcrun notarytool store-credentials`, see docs/release.md",
        String::from_utf8_lossy(&output.stderr).trim(),
        String::from_utf8_lossy(&output.stdout).trim()
    );
    Ok(())
}

fn accepted(notarytool_json: &str) -> anyhow::Result<()> {
    let result: serde_json::Value = serde_json::from_str(notarytool_json)
        .with_context(|| format!("notarytool said: {notarytool_json}"))?;
    let status = result["status"].as_str().unwrap_or("no status");
    if status == "Accepted" {
        return Ok(());
    }
    let id = result["id"].as_str().unwrap_or("SUBMISSION_ID");
    bail!("Apple answered {status}. `xcrun notarytool log {id}` says why.")
}

fn has_developer_id(codesign_details: &str) -> bool {
    codesign_details
        .lines()
        .any(|line| line.starts_with("Authority=Developer ID Application"))
}

pub fn run(command: &mut Command) -> anyhow::Result<()> {
    let status = command
        .status()
        .with_context(|| format!("could not run {:?}", command.get_program()))?;
    anyhow::ensure!(status.success(), "{:?} failed", command.get_program());
    Ok(())
}

fn zip(app: &Path, archive: &Path) -> anyhow::Result<()> {
    run(Command::new("ditto")
        .args(["-c", "-k", "--sequesterRsrc", "--keepParent"])
        .arg(app)
        .arg(archive))
}

/// The update archive's name, which Sparkle's `generate_appcast` reads the
/// version from no matter what it is called.
pub fn zip_name() -> String {
    format!("{APP_NAME} {VERSION}.zip")
}

/// Refuses anything without a Developer ID signature before Apple is asked.
pub fn check_developer_id(app: &Path) -> anyhow::Result<()> {
    let details = Command::new("codesign")
        .args(["--display", "--verbose=2"])
        .arg(app)
        .output()
        .context("could not run codesign")?;
    // codesign prints the details on stderr.
    if !has_developer_id(&String::from_utf8_lossy(&details.stderr)) {
        bail!(
            "{} has no Developer ID signature; run `cargo run -p xtask -- release --signed`",
            app.display()
        );
    }
    Ok(())
}

/// Sends a zip, disk image or package to Apple and waits for the verdict.
pub fn submit(file: &Path, credentials: &[String]) -> anyhow::Result<()> {
    let output = Command::new("xcrun")
        .args(["notarytool", "submit"])
        .arg(file)
        .args(credentials)
        .args(["--wait", "--output-format", "json"])
        .output()
        .context("could not run notarytool")?;
    let answer = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() && answer.trim().is_empty() {
        bail!(
            "notarytool failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    accepted(&answer)
}

/// Attaches the ticket, so Gatekeeper need not ask Apple on first launch.
pub fn staple(path: &Path) -> anyhow::Result<()> {
    run(Command::new("xcrun").args(["stapler", "staple"]).arg(path))?;
    run(Command::new("xcrun")
        .args(["stapler", "validate"])
        .arg(path))
}

/// Leaves a stapled bundle and returns a fresh zip of it in `out`, which is
/// what Sparkle publishes: a zip cannot be stapled itself. `scratch` holds
/// the zip that goes to Apple.
pub fn notarize(
    app: &Path,
    credentials: &[String],
    scratch: &Path,
    out: &Path,
) -> anyhow::Result<PathBuf> {
    check_developer_id(app)?;
    fs::create_dir_all(scratch)?;
    fs::create_dir_all(out)?;
    let submission = scratch.join("notarize.zip");
    zip(app, &submission)?;
    submit(&submission, credentials)?;
    let _ = fs::remove_file(&submission);

    staple(app)?;
    run(Command::new("spctl")
        .args(["--assess", "--type", "execute", "--verbose=2"])
        .arg(app))?;

    let archive = out.join(zip_name());
    let _ = fs::remove_file(&archive);
    zip(app, &archive)?;
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        }
    }

    #[test]
    fn a_stored_profile_is_all_it_takes() {
        assert_eq!(
            credentials(env(&[("ORBIT_NOTARY_PROFILE", "orbit")])).unwrap(),
            ["--keychain-profile", "orbit"]
        );
    }

    #[test]
    fn an_account_needs_all_three_values() {
        let args = credentials(env(&[
            ("ORBIT_NOTARY_APPLE_ID", "me@example.com"),
            ("ORBIT_NOTARY_TEAM_ID", "TEAM"),
            ("ORBIT_NOTARY_PASSWORD", "secret"),
        ]))
        .unwrap();
        assert_eq!(
            args,
            [
                "--apple-id",
                "me@example.com",
                "--team-id",
                "TEAM",
                "--password",
                "secret"
            ]
        );
    }

    #[test]
    fn missing_credentials_are_named() {
        let message = credentials(env(&[("ORBIT_NOTARY_APPLE_ID", "me@example.com")]))
            .unwrap_err()
            .to_string();
        assert!(message.contains("ORBIT_NOTARY_TEAM_ID"), "{message}");
        assert!(message.contains("ORBIT_NOTARY_PASSWORD"), "{message}");
        assert!(!message.contains("ORBIT_NOTARY_APPLE_ID"), "{message}");
        assert!(message.contains("ORBIT_NOTARY_PROFILE"), "{message}");
    }

    #[test]
    fn only_an_accepted_submission_passes() {
        assert!(accepted(r#"{"id": "1", "status": "Accepted"}"#).is_ok());
        let message = accepted(r#"{"id": "abc", "status": "Invalid"}"#)
            .unwrap_err()
            .to_string();
        assert!(message.contains("Invalid"), "{message}");
        assert!(message.contains("notarytool log abc"), "{message}");
        assert!(accepted("Error: not json").is_err());
    }

    #[test]
    fn an_ad_hoc_signature_is_not_a_developer_id() {
        assert!(!has_developer_id(
            "Signature=adhoc\nTeamIdentifier=not set\n"
        ));
        assert!(has_developer_id(
            "Identifier=x\nAuthority=Developer ID Application: Orbit (TEAM)\nAuthority=Apple Root CA\n"
        ));
    }
}
