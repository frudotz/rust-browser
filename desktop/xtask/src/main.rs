//! Task runner that assembles, signs and installs the macOS `.app` bundle.
//!
//! CEF looks for `Chromium Embedded Framework.framework` under
//! `.app/Contents/Frameworks/` and launches its child processes as
//! `<name> Helper.app`. A bare executable built by `cargo run` therefore cannot
//! start. Everything here runs on a Mac; docs/release.md says how it fits
//! together.

mod bundle;
mod cef_kind;
mod dmg;
mod dsym;
mod icon;
mod info_plist;
mod install;
mod notarize;
mod notices;
mod provisioning;
mod publish;
mod releases;
mod sign;
mod sparkle;
mod telemetry;
mod updates;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context};

use bundle::Profile;
use sign::Signer;

/// The executable, which CEF also derives the helper names from.
pub const EXECUTABLE: &str = "orbit-browser";
pub const HELPER: &str = "orbit-browser_helper";
/// `orbit`, which agents run to reach the browser (`crates/orbit-agent`). It
/// sits beside the main executable, in `Contents/MacOS`.
pub const AGENT_CLI: &str = "orbit";
pub const APP_NAME: &str = "Rust Browser";
/// Distinct from the old shell's `org.rustbrowser.desktop`.
pub const IDENTIFIER: &str = "org.rustbrowser.shell";
/// The workspace version, which the app shares.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
usage: cargo run -p xtask -- [task]

  bundle               build the dev profile into target/bundle (the default)
  release [--signed] [--allow-stock-cef]
                       build the release profile into target/release-bundle;
                       a signed one refuses stock CEF unless allowed
  sign [--ad-hoc] [APP]
                       sign a bundle inside-out with ORBIT_SIGN_IDENTITY
  notarize [APP]       send a signed bundle to Apple, staple it, zip it, and
                       make a signed and notarized disk image of it
  publish [--skip-smoke] [--offline]
                       check, build, sign, smoke test, notarize, keep the
                       dSYMs and generate the feed in ORBIT_RELEASES_DIR, then
                       say what to upload. Uploads nothing itself. --offline
                       skips comparing the version with the live feed.
  install [APP]        copy a release bundle to /Applications
  sparkle              fetch the pinned Sparkle and print where its tools are

APP defaults to the release bundle. See docs/release.md.";

#[derive(Debug, PartialEq)]
enum Task {
    Bundle,
    Release { signed: bool, allow_stock_cef: bool },
    Sign { ad_hoc: bool, app: Option<PathBuf> },
    Notarize { app: Option<PathBuf> },
    Publish { skip_smoke: bool, offline: bool },
    Install { app: Option<PathBuf> },
    Sparkle,
}

fn parse(args: &[String]) -> anyhow::Result<Task> {
    let mut args = args.iter().map(String::as_str);
    let task = args.next().unwrap_or("bundle");
    let (flags, paths): (Vec<&str>, Vec<&str>) = args.partition(|arg| arg.starts_with("--"));
    let app = match paths.as_slice() {
        [] => None,
        [path] => Some(PathBuf::from(path)),
        _ => bail!("too many arguments\n\n{USAGE}"),
    };
    let allow_flags = |allowed: &[&str]| -> anyhow::Result<()> {
        match flags.iter().find(|flag| !allowed.contains(flag)) {
            Some(flag) => bail!("{task} does not take {flag}\n\n{USAGE}"),
            None => Ok(()),
        }
    };
    let no_path = || -> anyhow::Result<()> {
        match &app {
            Some(path) => bail!("{task} does not take {}\n\n{USAGE}", path.display()),
            None => Ok(()),
        }
    };
    match task {
        "bundle" => {
            allow_flags(&[])?;
            no_path()?;
            Ok(Task::Bundle)
        }
        "release" => {
            allow_flags(&["--signed", cef_kind::ALLOW_STOCK_FLAG])?;
            no_path()?;
            Ok(Task::Release {
                signed: flags.contains(&"--signed"),
                allow_stock_cef: flags.contains(&cef_kind::ALLOW_STOCK_FLAG),
            })
        }
        "sign" => {
            allow_flags(&["--ad-hoc"])?;
            Ok(Task::Sign {
                ad_hoc: flags.contains(&"--ad-hoc"),
                app,
            })
        }
        "notarize" => {
            allow_flags(&[])?;
            Ok(Task::Notarize { app })
        }
        "publish" => {
            allow_flags(&["--skip-smoke", "--offline"])?;
            no_path()?;
            Ok(Task::Publish {
                skip_smoke: flags.contains(&"--skip-smoke"),
                offline: flags.contains(&"--offline"),
            })
        }
        "install" => {
            allow_flags(&[])?;
            Ok(Task::Install { app })
        }
        "sparkle" => {
            allow_flags(&[])?;
            no_path()?;
            Ok(Task::Sparkle)
        }
        other => bail!("unknown task {other}\n\n{USAGE}"),
    }
}

/// The repository, whichever directory the task was started from.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask sits inside the workspace")
        .to_path_buf()
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target"))
}

fn existing_app(app: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let app = app.unwrap_or_else(|| Profile::Release.app_path(&target_dir()));
    if !app.join("Contents/Info.plist").is_file() {
        bail!(
            "{} is not a bundle; run `cargo run -p xtask -- release` first",
            app.display()
        );
    }
    Ok(app)
}

/// The checked provisioning profile, for a Developer ID signature when
/// `ORBIT_PROVISIONING_PROFILE` names one. Without it nothing changes.
fn provisioning_for(
    signer: &Signer,
    env: &impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<provisioning::Profile>> {
    let path = env(provisioning::PROFILE_VAR);
    let Signer::DeveloperId(identity) = signer else {
        if path.is_some() {
            eprintln!(
                "{} is ignored: an ad-hoc signature cannot carry a provisioning profile",
                provisioning::PROFILE_VAR
            );
        }
        return Ok(None);
    };
    let profile = provisioning::configured(path, identity)?;
    if let Some(profile) = &profile {
        println!("Provisioning profile: {}", profile.describe());
    }
    Ok(profile)
}

fn sign_bundle(
    app: &Path,
    signer: &Signer,
    profile: Option<&provisioning::Profile>,
) -> anyhow::Result<()> {
    let app_entitlements = profile.map(|profile| profile.install(app)).transpose()?;
    sign::sign(app, signer, app_entitlements.as_deref())
}

/// Builds and signs a release bundle, and returns where it is.
fn release(
    signed: bool,
    allow_stock_cef: bool,
    env: &impl Fn(&str) -> Option<String>,
    target: &Path,
) -> anyhow::Result<PathBuf> {
    // Fails before the long build rather than after it.
    let signer = sign::signer(!signed, env(sign::IDENTITY_VAR))?;
    let profile = provisioning_for(&signer, env)?;
    let app = bundle::assemble(Profile::Release, signed, allow_stock_cef, target)?;
    sign_bundle(&app, &signer, profile.as_ref())?;
    Ok(app)
}

fn main() -> anyhow::Result<()> {
    if !cfg!(target_os = "macos") {
        eprintln!("bundling is only needed on macOS");
        return Ok(());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let target = target_dir();
    match parse(&args)? {
        Task::Bundle => {
            let app = bundle::assemble(Profile::Dev, false, false, &target)?;
            println!("{}", app.display());
        }
        Task::Release {
            signed,
            allow_stock_cef,
        } => {
            let app = release(signed, allow_stock_cef, &env, &target)?;
            println!("{}", app.display());
        }
        Task::Sign { ad_hoc, app } => {
            let signer = sign::signer(ad_hoc, env(sign::IDENTITY_VAR))?;
            let profile = provisioning_for(&signer, &env)?;
            let app = existing_app(app)?;
            info_plist::check_signature_kind(&app, !ad_hoc)?;
            sign_bundle(&app, &signer, profile.as_ref())?;
        }
        Task::Notarize { app } => {
            let credentials = notarize::credentials(env)?;
            let Signer::DeveloperId(identity) = sign::signer(false, env(sign::IDENTITY_VAR))?
            else {
                bail!("the disk image needs a Developer ID signature");
            };
            let app = existing_app(app)?;
            info_plist::check_signature_kind(&app, true)?;
            let scratch = target.join("release-bundle");
            let out = target.join("updates");
            let archive = notarize::notarize(&app, &credentials, &scratch, &out)?;
            println!("{}", archive.display());
            let image = dmg::build(&app, &identity, &credentials, &scratch, &out)?;
            println!("{}", image.display());
        }
        Task::Publish {
            skip_smoke,
            offline,
        } => publish::publish(skip_smoke, offline, &env, &target)?,
        Task::Install { app } => {
            let installed =
                install::install(&existing_app(app)?).context("could not install the bundle")?;
            println!("{}", installed.display());
        }
        Task::Sparkle => println!("{}", sparkle::fetch(&target)?.join("bin").display()),
    }
    Ok(())
}

/// An empty folder for a test, under the target directory.
#[cfg(test)]
fn test_dir(name: &str) -> PathBuf {
    let dir = target_dir().join("xtask-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn no_arguments_bundles_as_it_always_did() {
        assert_eq!(parse(&[]).unwrap(), Task::Bundle);
    }

    #[test]
    fn release_only_builds_the_signed_kind_when_asked() {
        assert_eq!(
            parse(&args(&["release"])).unwrap(),
            Task::Release {
                signed: false,
                allow_stock_cef: false
            }
        );
        assert_eq!(
            parse(&args(&["release", "--signed"])).unwrap(),
            Task::Release {
                signed: true,
                allow_stock_cef: false
            }
        );
    }

    #[test]
    fn stock_cef_in_a_signed_release_takes_its_own_flag() {
        assert_eq!(
            parse(&args(&["release", "--signed", "--allow-stock-cef"])).unwrap(),
            Task::Release {
                signed: true,
                allow_stock_cef: true
            }
        );
        assert!(parse(&args(&["bundle", "--allow-stock-cef"])).is_err());
    }

    #[test]
    fn sign_takes_an_optional_bundle_and_the_ad_hoc_flag() {
        assert_eq!(
            parse(&args(&["sign", "--ad-hoc", "target/Some.app"])).unwrap(),
            Task::Sign {
                ad_hoc: true,
                app: Some("target/Some.app".into())
            }
        );
    }

    #[test]
    fn publish_runs_the_smoke_test_unless_told_not_to() {
        assert_eq!(
            parse(&args(&["publish"])).unwrap(),
            Task::Publish {
                skip_smoke: false,
                offline: false
            }
        );
        assert_eq!(
            parse(&args(&["publish", "--skip-smoke"])).unwrap(),
            Task::Publish {
                skip_smoke: true,
                offline: false
            }
        );
        assert_eq!(
            parse(&args(&["publish", "--offline", "--skip-smoke"])).unwrap(),
            Task::Publish {
                skip_smoke: true,
                offline: true
            }
        );
        assert!(parse(&args(&["publish", "Some.app"])).is_err());
        assert!(parse(&args(&["publish", "--signed"])).is_err());
    }

    #[test]
    fn unknown_tasks_and_flags_are_refused_with_the_usage() {
        for bad in [
            &["ship"][..],
            &["release", "--ad-hoc"],
            &["bundle", "Some.app"],
            &["install", "one.app", "two.app"],
        ] {
            let message = parse(&args(bad)).unwrap_err().to_string();
            assert!(message.contains("usage:"), "{bad:?}: {message}");
        }
    }

    #[test]
    fn the_manifest_agrees_with_these_names() {
        let manifest = include_str!("../../app/Cargo.toml");
        assert!(manifest.contains(&format!("name = \"{EXECUTABLE}\"")));
        assert!(manifest.contains(&format!("helper_name = \"{HELPER}\"")));
        assert!(manifest.contains(&format!("identifier = \"{IDENTIFIER}\"")));
        assert!(manifest.contains(&format!("display-name = \"{APP_NAME}\"")));
        // The app's own name for itself, which its menus, folders and pages
        // take from `brand.rs`.
        let brand = include_str!("../../app/src/brand.rs");
        assert!(brand.contains(&format!("\n        \"{APP_NAME}\"\n")));
    }
}
