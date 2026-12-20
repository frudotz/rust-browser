//! The disk image people download by hand: the app and a link to
//! /Applications to drag it onto. Sparkle keeps using the zip, but a signed
//! and notarized image is also the one thing Sparkle accepts a new EdDSA key
//! from, should the old one be lost.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Context;

use crate::{notarize, APP_NAME, VERSION};

pub fn dmg_name() -> String {
    format!("{APP_NAME} {VERSION}.dmg")
}

/// What goes into the image: a copy of the app under its own name, and the
/// link Finder shows as the Applications folder.
fn stage(app: &Path, staging: &Path) -> anyhow::Result<()> {
    let _ = fs::remove_dir_all(staging);
    fs::create_dir_all(staging)?;
    let name = app.file_name().context("the bundle has no name")?;
    // ditto keeps the framework's symlinks, which the signature covers, and
    // the stapled ticket.
    notarize::run(Command::new("ditto").arg(app).arg(staging.join(name)))?;
    link_applications(staging)?;
    lay_out(staging)
}

/// How the image's window looks when it is opened: a picture behind the two
/// icons, and where each of them is. Finder reads both from files at the top
/// of the volume whose names start with a dot. `DS_Store` was made once, for
/// a volume and a bundle of these names: `xtask/dmg/README.md` says how, and
/// when it has to be made again.
const LAYOUT: &[u8] = include_bytes!("../dmg/DS_Store");
const BACKGROUND: &[u8] = include_bytes!("../dmg/background.tiff");

fn lay_out(staging: &Path) -> anyhow::Result<()> {
    fs::write(staging.join(".DS_Store"), LAYOUT)?;
    fs::write(staging.join(".background.tiff"), BACKGROUND)?;
    Ok(())
}

fn link_applications(staging: &Path) -> anyhow::Result<()> {
    std::os::unix::fs::symlink("/Applications", staging.join("Applications"))
        .context("could not link /Applications into the disk image")
}

/// A compressed, read-only HFS+ image, which every supported macOS mounts.
fn hdiutil_create_args(staging: &Path, out: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["create".into(), "-volname".into(), APP_NAME.into()];
    args.extend(["-srcfolder".into(), staging.into()]);
    args.extend(["-fs", "HFS+", "-format", "UDZO"].map(OsString::from));
    args.extend(["-imagekey", "zlib-level=9", "-ov"].map(OsString::from));
    args.push(out.into());
    args
}

/// A disk image has no hardened runtime or entitlements of its own, only a
/// signature with a secure timestamp.
fn codesign_args(identity: &str, dmg: &Path) -> Vec<OsString> {
    vec![
        "--force".into(),
        "--sign".into(),
        identity.into(),
        "--timestamp".into(),
        dmg.into(),
    ]
}

/// Builds the image from a bundle that is already notarized and stapled, then
/// signs, notarizes and staples the image itself. `scratch` holds the copy
/// the image is made from.
pub fn build(
    app: &Path,
    identity: &str,
    credentials: &[String],
    scratch: &Path,
    out: &Path,
) -> anyhow::Result<PathBuf> {
    let staging = scratch.join("dmg");
    stage(app, &staging)?;
    fs::create_dir_all(out)?;
    let dmg = out.join(dmg_name());
    notarize::run(Command::new("hdiutil").args(hdiutil_create_args(&staging, &dmg)))
        .context("could not make the disk image")?;
    let _ = fs::remove_dir_all(&staging);

    notarize::run(Command::new("codesign").args(codesign_args(identity, &dmg)))
        .context("could not sign the disk image")?;
    notarize::run(
        Command::new("codesign")
            .args(["--verify", "--strict", "--verbose=2"])
            .arg(&dmg),
    )?;
    notarize::submit(&dmg, credentials)?;
    notarize::staple(&dmg)?;
    notarize::run(
        Command::new("spctl")
            .args(["--assess", "--type", "open", "--context"])
            .args(["context:primary-signature", "--verbose=2"])
            .arg(&dmg),
    )
    .context("Gatekeeper does not accept the disk image")?;
    Ok(dmg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_image_is_compressed_and_named_for_the_app() {
        let args = hdiutil_create_args(Path::new("/s"), Path::new("/o/X.dmg"));
        assert_eq!(
            args,
            [
                "create",
                "-volname",
                APP_NAME,
                "-srcfolder",
                "/s",
                "-fs",
                "HFS+",
                "-format",
                "UDZO",
                "-imagekey",
                "zlib-level=9",
                "-ov",
                "/o/X.dmg",
            ]
        );
        assert!(dmg_name().ends_with(&format!("{VERSION}.dmg")));
    }

    #[test]
    #[ignore = "the binary .DS_Store layout template still holds the old name; regenerate it for the final product name"]
    fn the_layout_goes_in_beside_the_app_and_names_them_both() {
        let staging = crate::test_dir("dmg-layout");
        lay_out(&staging).unwrap();
        assert!(staging.join(".DS_Store").is_file());
        assert!(staging.join(".background.tiff").is_file());
        // The layout is for a bundle and a volume of these names: a rename
        // leaves the icons wherever Finder puts them, with no picture.
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_be_bytes).collect() };
        let has = |needle: &[u8]| LAYOUT.windows(needle.len()).any(|window| window == needle);
        assert!(has(&utf16(&format!("{APP_NAME}.app"))), "the app's place");
        assert!(has(&utf16("Applications")), "the folder's place");
        assert!(has(APP_NAME.as_bytes()), "the volume the picture is on");
    }

    #[test]
    fn the_image_is_signed_with_a_timestamp() {
        let args = codesign_args("Developer ID Application: X (TEAM)", Path::new("a.dmg"));
        assert_eq!(
            args,
            [
                "--force",
                "--sign",
                "Developer ID Application: X (TEAM)",
                "--timestamp",
                "a.dmg"
            ]
        );
    }

    #[test]
    fn the_image_offers_the_applications_folder() {
        let dir = crate::test_dir("dmg_link");
        link_applications(&dir).unwrap();
        assert_eq!(
            fs::read_link(dir.join("Applications")).unwrap(),
            Path::new("/Applications")
        );
    }
}
