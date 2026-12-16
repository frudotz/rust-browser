//! Building the binaries and laying out the `.app`.
//!
//! cef-rs's `build_bundle` only knows the dev profile, so this drives the
//! same pieces itself: `cargo build` for the chosen profile, then
//! `build_util::mac::bundle` for the layout, then what that leaves out.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Context;

use crate::{
    cef_kind, icon, info_plist, notices, provisioning, sign, sparkle, telemetry, updates,
    AGENT_CLI, APP_NAME, EXECUTABLE, HELPER,
};

pub const CEF_FRAMEWORK: &str = "Chromium Embedded Framework.framework";

/// Read by `option_env!` in the app. Set only for a build that will be
/// signed, which is what lets it use the real Keychain.
const SIGNED_BUILD_VAR: &str = "ORBIT_SIGNED_RELEASE";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Profile {
    Dev,
    Release,
}

impl Profile {
    fn cargo_args(self) -> &'static [&'static str] {
        match self {
            Profile::Dev => &[],
            // A release builds exactly what Cargo.lock says, so what was
            // checked and recorded is what ships.
            Profile::Release => &["--release", "--locked"],
        }
    }

    fn binaries(self, target: &Path) -> PathBuf {
        target.join(match self {
            Profile::Dev => "debug",
            Profile::Release => "release",
        })
    }

    fn bundle_dir(self, target: &Path) -> PathBuf {
        target.join(match self {
            Profile::Dev => "bundle",
            Profile::Release => "release-bundle",
        })
    }

    /// The dev bundle keeps the executable's name, which scripts and `just
    /// run` know it by. A release gets the name Finder shows.
    pub fn app_path(self, target: &Path) -> PathBuf {
        let name = match self {
            Profile::Dev => EXECUTABLE,
            Profile::Release => APP_NAME,
        };
        self.bundle_dir(target).join(format!("{name}.app"))
    }
}

/// Who a build is to be signed by, which decides whether it gets what only
/// official releases have: the PostHog key and the update feed. Both name
/// the team whose releases they are for, so a fork signing with its own
/// Developer ID neither reports into our project nor takes our updates.
#[derive(Debug, PartialEq)]
pub enum Signing {
    Unsigned,
    Team(String),
    /// Signed, by an identity whose team could not be read.
    Unknown,
}

impl Signing {
    /// From `ORBIT_SIGN_IDENTITY`: the team in brackets at the end of the
    /// name, or for a certificate's SHA-1, the one the Keychain lists for it.
    pub fn of(signed: bool, identity: Option<&str>) -> Self {
        let Some(identity) = identity.filter(|_| signed) else {
            return Signing::Unsigned;
        };
        let named = provisioning::identity_team(identity).map(str::to_string);
        match named.or_else(|| team_of_hash(identity, &keychain_identities())) {
            Some(team) => Signing::Team(team),
            None => Signing::Unknown,
        }
    }

    /// Why a build signed so may not have what is for `team_id`, or None
    /// when it may.
    pub fn refusal(&self, team_id: &str) -> Option<String> {
        match self {
            Signing::Unsigned => Some("only a signed release has it".into()),
            Signing::Team(team) if team == team_id => None,
            Signing::Team(team) => Some(format!(
                "this release is signed by team {team}, and it is for team {team_id}'s"
            )),
            Signing::Unknown => Some(format!(
                "could not tell the team of {}; give its full name, ending in (TEAMID)",
                sign::IDENTITY_VAR
            )),
        }
    }
}

/// What `security find-identity -v -p codesigning` lists, or nothing.
fn keychain_identities() -> String {
    Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}

/// The team of the identity whose SHA-1 is `hash`, from lines like
/// `  1) 0123…CDEF "Developer ID Application: Name (ABCDE12345)"`.
fn team_of_hash(hash: &str, listing: &str) -> Option<String> {
    let hash = hash.trim();
    if hash.len() != 40 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    listing.lines().find_map(|line| {
        let (_, rest) = line.trim().split_once(") ")?;
        let (listed, name) = rest.split_once(' ')?;
        if !listed.eq_ignore_ascii_case(hash) {
            return None;
        }
        provisioning::identity_team(name.trim().trim_matches('"')).map(str::to_string)
    })
}

/// Builds and lays out a bundle. A release is left unsigned: the caller signs
/// it, once nothing in it changes any more. `allow_stock_cef` lets a signed
/// release have stock CEF, see [`cef_kind::check_release`].
pub fn assemble(
    profile: Profile,
    signed: bool,
    allow_stock_cef: bool,
    target: &Path,
) -> anyhow::Result<PathBuf> {
    let identity = std::env::var(sign::IDENTITY_VAR).ok();
    let signing = Signing::of(signed, identity.as_deref().filter(|id| !id.is_empty()));
    build_binaries(profile, signed, &signing)?;
    let resources = match (icon::build(target), profile) {
        (Ok(resources), _) => Some(resources),
        (Err(error), Profile::Release) => {
            return Err(error.context("a release needs its icon"));
        }
        (Err(error), Profile::Dev) => {
            eprintln!("building without an icon: {error:#}");
            None
        }
    };

    let out_dir = profile.bundle_dir(target);
    for stale in [
        out_dir.join(format!("{EXECUTABLE}.app")),
        profile.app_path(target),
    ] {
        remove_dir_if_present(&stale)?;
    }
    fs::create_dir_all(&out_dir)?;
    let app = lay_out(&out_dir, &profile.binaries(target), resources)?;
    add_agent_cli(&app, &profile.binaries(target))?;

    let embedded = updates::for_build(updates::configured()?, &signing);
    info_plist::apply(&app, signed, embedded.as_ref())?;
    info_plist::name_helpers(&app)?;
    let sparkle_license = match embedded {
        Some(_) => {
            sparkle::embed(&app, target)?;
            Some(sparkle::fetch(target)?.join("LICENSE"))
        }
        None => None,
    };

    let framework = app.join("Contents/Frameworks").join(CEF_FRAMEWORK);
    notices::write(
        &app,
        &framework,
        cef_dir().as_deref(),
        sparkle_license.as_deref(),
        signed,
    )?;
    let kind = cef_kind::read(&framework)?;
    println!("CEF: {kind}");
    if profile == Profile::Dev {
        return Ok(app);
    }
    if let Some(warning) = cef_kind::check_release(&kind, signed, allow_stock_cef)? {
        eprintln!("{warning}");
    }
    version_framework(&framework)?;
    let renamed = profile.app_path(target);
    fs::rename(&app, &renamed)?;
    Ok(renamed)
}

/// Puts `orbit` beside the main executable. It is signed with the rest, as
/// plain code under the hardened runtime (see `sign.rs`).
fn add_agent_cli(app: &Path, binaries: &Path) -> anyhow::Result<()> {
    let from = binaries.join(AGENT_CLI);
    let to = app.join("Contents/MacOS").join(AGENT_CLI);
    fs::copy(&from, &to)
        .with_context(|| format!("could not copy {} into the bundle", from.display()))?;
    Ok(())
}

fn build_binaries(profile: Profile, signed: bool, signing: &Signing) -> anyhow::Result<()> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .current_dir(crate::workspace_root())
        .arg("build")
        .args(profile.cargo_args())
        .args(["--bin", EXECUTABLE, "--bin", HELPER, "--bin", AGENT_CLI]);
    if signed {
        command.env(SIGNED_BUILD_VAR, "1");
    } else {
        command.env_remove(SIGNED_BUILD_VAR);
    }
    match telemetry::for_build(telemetry::configured()?, signing) {
        Some(config) => {
            command.env(telemetry::KEY_VAR, config.key);
            command.env(telemetry::HOST_VAR, config.host);
        }
        None => {
            command.env_remove(telemetry::KEY_VAR);
            command.env_remove(telemetry::HOST_VAR);
        }
    }
    let status = command.status().context("could not start cargo")?;
    anyhow::ensure!(status.success(), "cargo build failed");
    Ok(())
}

#[cfg(target_os = "macos")]
fn lay_out(out_dir: &Path, binaries: &Path, resources: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    use cef::build_util::mac::{bundle, BundleInfo};

    let info = BundleInfo::new(
        APP_NAME,
        crate::IDENTIFIER,
        APP_NAME,
        "en",
        semver::Version::parse(crate::VERSION)?,
    );
    bundle(out_dir, binaries, EXECUTABLE, HELPER, resources, info)
        .map_err(|error| anyhow::anyhow!("failed to bundle the app: {error:?}"))
}

/// The CEF distribution the framework was copied from, which has CEF's
/// `CREDITS.html` beside it: `$CEF_PATH/<version>/<platform>`, or the
/// download cef-dll-sys made. cef-rs's `bundle` takes the framework from
/// the same place.
#[cfg(target_os = "macos")]
fn cef_dir() -> Option<PathBuf> {
    cef::sys::get_cef_dir()
}

#[cfg(not(target_os = "macos"))]
fn cef_dir() -> Option<PathBuf> {
    None
}

#[cfg(not(target_os = "macos"))]
fn lay_out(_: &Path, _: &Path, _: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    anyhow::bail!("the bundle layout comes from cef-rs, which only does this on macOS")
}

fn remove_dir_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// CEF ships a flat framework, and current Xcode's codesign wants the
/// versioned layout with relative symlinks. CEF's own CMake macro does this
/// same conversion when it builds an app.
pub fn version_framework(framework: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;

    let versions = framework.join("Versions");
    if versions.exists() {
        return Ok(());
    }
    let payload = versions.join("A");
    fs::create_dir_all(&payload)?;
    for entry in fs::read_dir(framework)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "Versions" {
            continue;
        }
        fs::rename(entry.path(), payload.join(&name))?;
        // A signature belongs inside the version, a link to it at the root
        // would be unsealed content.
        if name != "_CodeSignature" {
            symlink(Path::new("Versions/A").join(&name), framework.join(&name))?;
        }
    }
    symlink("A", versions.join("Current"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_profile_has_its_own_place() {
        let target = Path::new("/t");
        assert_eq!(
            Profile::Dev.app_path(target),
            Path::new("/t/bundle/orbit-browser.app")
        );
        assert_eq!(
            Profile::Release.app_path(target),
            Path::new("/t/release-bundle/Orbit Browser.app")
        );
        assert_eq!(Profile::Dev.binaries(target), Path::new("/t/debug"));
        assert_eq!(Profile::Release.binaries(target), Path::new("/t/release"));
    }

    #[test]
    fn only_the_official_team_gets_the_official_keys() {
        let ours = "Developer ID Application: Orbit (Q2DQ63L368)";
        let fork = "Developer ID Application: Someone Else (ABCDE12345)";
        assert_eq!(Signing::of(true, Some(ours)).refusal("Q2DQ63L368"), None);
        let refused = Signing::of(true, Some(fork)).refusal("Q2DQ63L368").unwrap();
        assert!(refused.contains("ABCDE12345"), "{refused}");
        assert_eq!(Signing::of(false, Some(ours)), Signing::Unsigned);
        assert!(Signing::Unsigned.refusal("Q2DQ63L368").is_some());
        assert!(Signing::Unknown.refusal("Q2DQ63L368").is_some());
    }

    #[test]
    fn a_certificates_hash_finds_its_team_in_the_keychain() {
        let hash = "0123456789ABCDEF0123456789ABCDEF01234567";
        let listing = format!(
            "  1) FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF \"Apple Development: Me (ZZZZZZZZZZ)\"\n  \
             2) {hash} \"Developer ID Application: Orbit (Q2DQ63L368)\"\n     \
             2 valid identities found\n"
        );
        assert_eq!(
            team_of_hash(&hash.to_lowercase(), &listing).as_deref(),
            Some("Q2DQ63L368")
        );
        assert_eq!(
            team_of_hash("Developer ID Application: Orbit", &listing),
            None
        );
        assert_eq!(team_of_hash(&"1".repeat(40), &listing), None);
    }

    #[test]
    fn a_flat_framework_gets_the_versioned_layout() {
        let dir = crate::test_dir("version_framework");
        let framework = dir.join(CEF_FRAMEWORK);
        fs::create_dir_all(framework.join("Libraries")).unwrap();
        fs::create_dir_all(framework.join("Resources")).unwrap();
        fs::create_dir_all(framework.join("_CodeSignature")).unwrap();
        fs::write(framework.join("Chromium Embedded Framework"), "binary").unwrap();
        fs::write(framework.join("Libraries/libEGL.dylib"), "library").unwrap();

        version_framework(&framework).unwrap();

        assert!(framework
            .join("Versions/A/Libraries/libEGL.dylib")
            .is_file());
        assert!(framework.join("Versions/A/_CodeSignature").is_dir());
        assert_eq!(
            fs::read_link(framework.join("Versions/Current")).unwrap(),
            Path::new("A")
        );
        assert_eq!(
            fs::read_link(framework.join("Libraries")).unwrap(),
            Path::new("Versions/A/Libraries")
        );
        assert_eq!(
            fs::read_to_string(framework.join("Chromium Embedded Framework")).unwrap(),
            "binary"
        );
        assert!(!framework.join("_CodeSignature").exists());
    }

    #[test]
    fn versioning_twice_changes_nothing() {
        let dir = crate::test_dir("version_framework_twice");
        let framework = dir.join(CEF_FRAMEWORK);
        fs::create_dir_all(framework.join("Resources")).unwrap();
        version_framework(&framework).unwrap();
        version_framework(&framework).unwrap();
        assert!(framework.join("Versions/A/Resources").is_dir());
        assert!(!framework.join("Versions/A/Versions").exists());
    }
}
