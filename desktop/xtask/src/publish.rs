//! `xtask publish`: from a committed tree to files ready to upload, in one
//! go. It never uploads anything, it ends by saying what goes where.
//!
//! The order matters. Everything that can be checked in seconds is checked
//! before the long build. The zip only joins the other releases once the
//! notarized disk image and the dSYMs exist, so a run that stops part way
//! leaves nothing in the feed's folder. The record that marks a version as
//! released is written last.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};

use crate::{
    bundle::{self, CEF_FRAMEWORK},
    cef_kind, dmg, dsym, info_plist, notarize,
    releases::{self, Provenance, Published, Version, RELEASES_VAR, UPDATES},
    sign::{self, Signer},
    sparkle, updates, APP_NAME, VERSION,
};

fn git(root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .context("could not run git")?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The Zed revision `scripts/vendor-gpui.sh` pins.
fn pinned_zed_revision(script: &str) -> Option<&str> {
    script
        .lines()
        .find_map(|line| line.trim().strip_prefix("ZED_REV="))
        .map(|rev| rev.trim().trim_matches('"'))
        .filter(|rev| !rev.is_empty())
}

/// The files a patch changes, from its `+++ b/` lines.
fn patched_files(patch: &str) -> Vec<&str> {
    patch
        .lines()
        .filter_map(|line| line.strip_prefix("+++ b/"))
        .map(str::trim)
        .collect()
}

/// The paths `git status --porcelain` names that no patch accounts for.
fn unpatched_changes<'a>(porcelain: &'a str, patched: &[&str]) -> Vec<&'a str> {
    porcelain
        .lines()
        .filter_map(|line| line.get(3..))
        .map(|path| path.rsplit(" -> ").next().unwrap_or(path).trim_matches('"'))
        .filter(|path| !patched.contains(path))
        .collect()
}

/// The gpui patches, in the order their names sort.
fn gpui_patches(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut patches: Vec<PathBuf> = fs::read_dir(root.join("patches"))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    patches.retain(|path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        name.starts_with("gpui-") && name.ends_with(".patch")
    });
    patches.sort();
    Ok(patches)
}

/// Checks that every file the patches touch is, byte for byte, the pinned
/// revision's with the patches applied in order, as `scripts/vendor-gpui.sh`
/// applies them: an edit beside a patch's own lines would pass
/// `git apply --check -R` and be built unrecorded. The patched files are
/// made again in a scratch folder outside any checkout, and compared.
/// Returns the files that differ.
fn differing_from_patched(
    zed: &Path,
    patches: &[PathBuf],
    patched: &[&str],
    pristine: impl Fn(&str) -> Option<Vec<u8>>,
) -> anyhow::Result<Vec<String>> {
    // One each: the tests check side by side.
    static CHECKS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let check = CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let scratch =
        std::env::temp_dir().join(format!("orbit-zed-check-{}-{check}", std::process::id()));
    fs::remove_dir_all(&scratch).ok();
    let made = remake_patched(&scratch, patches, patched, pristine);
    let differing = made.map(|()| {
        let mut differing: Vec<String> = patched
            .iter()
            .filter(|path| fs::read(scratch.join(path)).ok() != fs::read(zed.join(path)).ok())
            .map(|path| path.to_string())
            .collect();
        differing.sort();
        differing.dedup();
        differing
    });
    fs::remove_dir_all(&scratch).ok();
    differing
}

/// Writes the pinned revision's copy of each of `patched` under `scratch`
/// (a file a patch adds has none) and applies `patches` there.
fn remake_patched(
    scratch: &Path,
    patches: &[PathBuf],
    patched: &[&str],
    pristine: impl Fn(&str) -> Option<Vec<u8>>,
) -> anyhow::Result<()> {
    fs::create_dir_all(scratch)?;
    for path in patched {
        let Some(bytes) = pristine(path) else {
            continue;
        };
        let file = scratch.join(path);
        if let Some(folder) = file.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(file, bytes)?;
    }
    for patch in patches {
        // Not inside a checkout, and not to be taken for part of one above
        // it: `git apply` would then skip what is outside "its" folder.
        let output = Command::new("git")
            .current_dir(scratch)
            .env(
                "GIT_CEILING_DIRECTORIES",
                scratch.parent().unwrap_or(scratch),
            )
            .arg("apply")
            .arg(patch)
            .output()
            .context("could not run git")?;
        anyhow::ensure!(
            output.status.success(),
            "{} does not apply to the pinned Zed revision: {}",
            patch.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// vendor/zed is git-ignored, so the clean-tree check cannot see it, and
/// `scripts/vendor-gpui.sh` leaves one that exists alone. This makes sure
/// what gets built is the pinned revision with every patch in and nothing
/// else changed, and returns that revision for the record. Read only:
/// `--no-optional-locks` keeps git from refreshing vendor/zed's index.
fn check_vendored_zed(root: &Path) -> anyhow::Result<String> {
    let zed = root.join("vendor/zed");
    let script = fs::read_to_string(root.join("scripts/vendor-gpui.sh"))?;
    let pinned = pinned_zed_revision(&script).context("scripts/vendor-gpui.sh has no ZED_REV")?;
    let vendor_git = |args: &[&str]| {
        let mut all = vec!["--no-optional-locks", "-C"];
        let zed = zed.to_string_lossy();
        all.push(&zed);
        all.extend(args);
        git(root, &all)
    };
    let head = vendor_git(&["rev-parse", "HEAD"])
        .context("vendor/zed is not a git checkout; run scripts/vendor-gpui.sh")?;
    let head = head.trim();
    anyhow::ensure!(
        head == pinned,
        "vendor/zed is at {head}, but scripts/vendor-gpui.sh pins {pinned}. Delete vendor/zed \
         and run scripts/vendor-gpui.sh"
    );
    let patches = gpui_patches(root)?;
    let mut patched = Vec::new();
    let mut texts = Vec::new();
    for patch in &patches {
        texts.push(fs::read_to_string(patch)?);
        let path = patch.to_string_lossy();
        vendor_git(&["apply", "--check", "-R", &path]).with_context(|| {
            format!(
                "vendor/zed does not have {} applied. Delete vendor/zed and run \
                 scripts/vendor-gpui.sh",
                patch.display()
            )
        })?;
    }
    for text in &texts {
        patched.extend(patched_files(text));
    }
    let status = vendor_git(&["status", "--porcelain", "--untracked-files=all"])?;
    let extra = unpatched_changes(&status, &patched);
    anyhow::ensure!(
        extra.is_empty(),
        "vendor/zed has changes no patch in patches/ accounts for:\n  {}",
        extra.join("\n  ")
    );
    // And in the files they do touch, nothing but what they change.
    let pristine = |path: &str| {
        let output = Command::new("git")
            .args(["--no-optional-locks", "-C"])
            .arg(&zed)
            .args(["show", &format!("HEAD:{path}")])
            .output()
            .ok()?;
        output.status.success().then_some(output.stdout)
    };
    let differing = differing_from_patched(&zed, &patches, &patched, pristine)?;
    anyhow::ensure!(
        differing.is_empty(),
        "vendor/zed has changes beyond the patches in patches/, in files they touch. Delete \
         vendor/zed and run scripts/vendor-gpui.sh:\n  {}",
        differing.join("\n  ")
    );
    Ok(head.to_string())
}

/// Fails if Cargo.lock would have to change for this build. The build
/// itself runs without `--locked`, so this is checked first, for the
/// platform being built, and Cargo.lock is checked again after it.
fn check_lock_file(root: &Path) -> anyhow::Result<()> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .current_dir(root)
        .args(["fetch", "--locked", "--target"])
        .arg(format!("{}-apple-darwin", std::env::consts::ARCH))
        .status()
        .context("could not run cargo fetch")?;
    anyhow::ensure!(
        status.success(),
        "Cargo.lock does not match the manifests; run a build, commit Cargo.lock, and try again"
    );
    Ok(())
}

/// What the bundle was built from that its commit does not pin.
fn provenance(root: &Path, app: &Path, zed_revision: String) -> anyhow::Result<Provenance> {
    let lock = fs::read_to_string(root.join("Cargo.lock"))?;
    let marker = app
        .join("Contents/Frameworks")
        .join(CEF_FRAMEWORK)
        .join("Resources")
        .join(cef_kind::MARKER);
    let cef_build = match fs::read_to_string(&marker) {
        Ok(text) => {
            Some(serde_json::from_str(&text).with_context(|| marker.display().to_string())?)
        }
        Err(_) => None,
    };
    Ok(Provenance {
        zed_revision,
        cef_crate: releases::locked_version(&lock, "cef"),
        cef_build,
    })
}

/// The release notes `generate_appcast` embeds in this version's item: a
/// Markdown file named like the zip, beside it.
fn release_notes_name() -> String {
    format!("{APP_NAME} {VERSION}.md")
}

fn step(number: u8, what: &str) {
    println!("\n==> {number}/8 {what}");
}

pub fn publish(
    skip_smoke: bool,
    offline: bool,
    env: &impl Fn(&str) -> Option<String>,
    target: &Path,
) -> anyhow::Result<()> {
    let root = crate::workspace_root();

    step(1, "Checking the tree, the version and the setup");
    releases::check_clean(&git(&root, &["status", "--porcelain"])?)?;
    let zed_revision = check_vendored_zed(&root)?;
    check_lock_file(&root)?;
    let commit = git(&root, &["rev-parse", "HEAD"])?.trim().to_string();
    let version = Version::parse(VERSION)?;
    let feed = updates::configured()?.context(
        "a release needs the updater, so its users get the next one: fill in \
         xtask/updates.json, see docs/release.md",
    )?;
    let feed_url = feed.feed_url().to_string();
    let feed_file = releases::feed_file(&feed_url).to_string();
    let releases = releases::releases_dir(env(RELEASES_VAR), env("HOME").map(Into::into), target)?;
    let last = releases::last_release(&releases, &feed_file)?;
    for unfinished in &last.unfinished {
        println!(
            "Not counting {unfinished} in the local feed: {} has no {}, so it is a run that \
             stopped part way, and publishing it again replaces it",
            releases.join(unfinished.to_string()).display(),
            releases::RECORD
        );
    }
    releases::check_newer(&version, last.newest.as_ref())?;
    if offline {
        println!("Not checking the live feed: --offline");
    } else {
        let live = releases::live_newest(&feed_url).context(
            "the live feed is what users have, and a release must be newer than it; \
             pass --offline to publish without checking",
        )?;
        releases::check_newer(&version, live.as_ref())
            .with_context(|| format!("checking against the live feed, {feed_url}"))?;
    }
    let signer = sign::signer(false, env(sign::IDENTITY_VAR))?;
    let Signer::DeveloperId(identity) = &signer else {
        bail!("a published release needs a Developer ID signature");
    };
    sign::check_identity_in_keychain(identity)?;
    // The feed and the key are this project's. A fork publishing with its own
    // Developer ID would get a release without the updater, and a feed for
    // apps that cannot read it.
    if let Some(why) = bundle::Signing::of(true, Some(identity)).refusal(feed.team_id()) {
        bail!(
            "{why}. xtask publish puts out the official releases; a fork needs its own \
             xtask/updates.json and xtask/telemetry.json, see docs/release.md"
        );
    }
    let credentials = notarize::credentials(env)?;
    notarize::check_credentials(&credentials)?;
    let sparkle_tools = sparkle::fetch(target)?.join("bin");
    let trusted_key = feed
        .info_plist_entries()
        .into_iter()
        .find(|(key, _)| key == "SUPublicEDKey")
        .and_then(|(_, value)| value.into_string())
        .context("the update config has no public key")?;
    sparkle::check_key_matches(&sparkle::keychain_public_key(&sparkle_tools)?, &trusted_key)?;
    let updates_dir = releases.join(UPDATES);
    let notes = updates_dir.join(release_notes_name());
    if notes.is_file() {
        println!("Release notes: {}", notes.display());
    } else {
        println!(
            "Release notes: none. Sparkle shows them from {} if it is there",
            notes.display()
        );
    }
    match &last.newest {
        Some(last) => println!("Releasing {version} after {last}, from {commit}"),
        None => println!("Releasing {version}, the first from {}", releases.display()),
    }

    // A signed build ignores the debugging port and the dev hooks the smoke
    // test drives the app through, so the test runs on an ad-hoc build of
    // the same commit and CEF, and the signed build follows it.
    step(2, "Smoke testing an ad-hoc build of this commit");
    if skip_smoke {
        println!("Skipped: --skip-smoke");
    } else {
        let tested = crate::release(false, false, env, target)?;
        let status = Command::new("python3")
            .current_dir(&root)
            .arg("scripts/smoke_test.py")
            .arg("--bundle")
            .arg(&tested)
            .arg("--out")
            .arg(target.join("smoke/release"))
            .status()
            .context("could not run python3")?;
        anyhow::ensure!(
            status.success(),
            "the smoke test failed, nothing was signed or notarized"
        );
    }

    step(3, "Building and signing the release");
    let app = crate::release(true, false, env, target)?;
    // The build runs without `--locked`; it must not have changed the lock.
    releases::check_clean(&git(&root, &["status", "--porcelain", "--", "Cargo.lock"])?)
        .context("the build changed Cargo.lock, so it is not what was checked")?;
    sign::check_minimum_os(&app, info_plist::MINIMUM_SYSTEM_VERSION)?;
    let provenance = provenance(&root, &app, zed_revision)?;

    step(4, "Notarizing the app and zipping it");
    let version_dir = releases.join(VERSION);
    fs::create_dir_all(&version_dir)
        .with_context(|| format!("could not create {}", version_dir.display()))?;
    let scratch = target.join("release-bundle");
    let zip = notarize::notarize(&app, &credentials, &scratch, &version_dir)?;

    step(5, "Making, signing and notarizing the disk image");
    let dmg = dmg::build(&app, identity, &credentials, &scratch, &version_dir)?;

    step(6, "Keeping the dSYMs");
    let uuids = dsym::archive(&target.join("release"), &app, &version_dir)?;
    println!("{}", uuids.display());

    step(7, "Generating the feed");
    fs::create_dir_all(&updates_dir)?;
    for stale in releases::stale_deltas(&updates_dir, APP_NAME, VERSION)? {
        println!(
            "Removing {}, left by a run that stopped part way",
            stale.display()
        );
        fs::remove_file(&stale)?;
    }
    let before = releases::listing(&updates_dir)?;
    fs::copy(&zip, updates_dir.join(notarize::zip_name()))?;
    let feed_path = updates_dir.join(&feed_file);
    notarize::run(
        Command::new(sparkle_tools.join("generate_appcast"))
            .arg("--download-url-prefix")
            .arg(releases::feed_directory(&feed_url))
            .arg("--embed-release-notes")
            .arg("-o")
            .arg(&feed_path)
            .arg(&updates_dir),
    )
    .context("generate_appcast failed; it reads the EdDSA key from the login Keychain")?;
    let written = fs::read_to_string(&feed_path)
        .with_context(|| format!("could not read {}", feed_path.display()))?;
    sparkle::check_signed_feed(&written, VERSION).with_context(|| {
        format!(
            "do not upload {}: every copy of the app would refuse it",
            feed_path.display()
        )
    })?;
    let archives = releases::new_files(&before, &releases::listing(&updates_dir)?, &feed_file);

    step(8, "Recording the release");
    releases::write_record(&version_dir, VERSION, &commit, &provenance, &[&zip, &dmg])?;
    print!(
        "{}",
        releases::instructions(&Published {
            dmg: &dmg,
            updates: &updates_dir,
            archives: &archives,
            feed_url: &feed_url,
            version_dir: &version_dir,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_zed_revision_is_read_from_the_script() {
        let script = "set -e\nZED_REV=ef075910c99ce2c8fd07da4174e7c3bb71513f35\nROOT=x\n";
        assert_eq!(
            pinned_zed_revision(script),
            Some("ef075910c99ce2c8fd07da4174e7c3bb71513f35")
        );
        assert_eq!(pinned_zed_revision("ZED_REV=\n"), None);
        let ours = include_str!("../../scripts/vendor-gpui.sh");
        assert!(pinned_zed_revision(ours).is_some_and(|rev| rev.len() == 40));
    }

    #[test]
    fn only_changes_the_patches_make_are_allowed_in_vendor_zed() {
        let patch = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n\
                     @@ -1 +1 @@\n-a\n+b\n\
                     diff --git a/crates/gpui/src/scene.rs b/crates/gpui/src/scene.rs\n\
                     --- a/crates/gpui/src/scene.rs\n+++ b/crates/gpui/src/scene.rs\n";
        let patched = patched_files(patch);
        assert_eq!(patched, ["Cargo.toml", "crates/gpui/src/scene.rs"]);
        let status = " M Cargo.toml\n M crates/gpui/src/scene.rs\n";
        assert!(unpatched_changes(status, &patched).is_empty());
        let status = " M Cargo.toml\n M crates/gpui/src/window.rs\n?? crates/gpui/src/new.rs\n";
        assert_eq!(
            unpatched_changes(status, &patched),
            ["crates/gpui/src/window.rs", "crates/gpui/src/new.rs"]
        );
    }

    #[test]
    fn an_edit_beside_a_patch_s_own_lines_is_found() {
        let dir = std::env::temp_dir().join(format!("orbit-zed-test-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        let zed = dir.join("zed");
        fs::create_dir_all(zed.join("src")).unwrap();
        let patch = dir.join("gpui-test.patch");
        fs::write(
            &patch,
            "--- a/src/window.rs\n+++ b/src/window.rs\n@@ -1,3 +1,3 @@\n one\n-two\n+2\n three\n\
             --- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1 @@\n+new\n",
        )
        .unwrap();
        let patches = [patch];
        let patched = ["src/window.rs", "src/new.rs"];
        let pristine = |path: &str| {
            (path == "src/window.rs").then(|| b"one\ntwo\nthree\nfour\nfive\nsix\n".to_vec())
        };
        let check = || differing_from_patched(&zed, &patches, &patched, pristine).unwrap();

        fs::write(
            zed.join("src/window.rs"),
            "one\n2\nthree\nfour\nfive\nsix\n",
        )
        .unwrap();
        fs::write(zed.join("src/new.rs"), "new\n").unwrap();
        assert!(check().is_empty());

        // The patch still comes out cleanly, and the file is not what the
        // patch makes of the pinned one.
        fs::write(
            zed.join("src/window.rs"),
            "one\n2\nthree\nfour\nfive\nsix\ndebugging\n",
        )
        .unwrap();
        assert_eq!(check(), ["src/window.rs"]);
        fs::write(zed.join("src/new.rs"), "new\nand more\n").unwrap();
        assert_eq!(check(), ["src/new.rs", "src/window.rs"]);
        fs::remove_dir_all(&dir).ok();
    }

    /// Against the real checkout, which every build of the workspace has.
    #[test]
    fn this_checkouts_vendor_zed_passes() {
        let root = crate::workspace_root();
        if !root.join("vendor/zed/.git").exists() {
            return;
        }
        let revision = check_vendored_zed(&root).unwrap();
        assert_eq!(
            Some(revision.as_str()),
            pinned_zed_revision(&fs::read_to_string(root.join("scripts/vendor-gpui.sh")).unwrap())
        );
        assert!(!gpui_patches(&root).unwrap().is_empty());
    }
}
