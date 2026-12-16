//! Sparkle, the updater, at a pinned release. docs/release.md says why it is
//! this and not a checker of our own.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Context;
use sha2::{Digest, Sha256};

const VERSION: &str = "2.10.1";
const SHA256: &str = "1a856d2a9edb8e628de88121d7be04cf0e2167f8641650b78fca00b14244cf27";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn verify(archive: &[u8], expected: &str) -> anyhow::Result<()> {
    let actual = hex(&Sha256::digest(archive));
    anyhow::ensure!(
        actual == expected,
        "Sparkle's download has checksum {actual}, not the pinned {expected}"
    );
    Ok(())
}

/// Downloads the release once and unpacks it, checked, into its own folder.
/// Its `bin/` holds the tools docs/release.md uses. Nothing in the archive is
/// opened before the checksum passes.
pub fn fetch(target: &Path) -> anyhow::Result<PathBuf> {
    let root = target.join("sparkle");
    fs::create_dir_all(&root)?;
    let archive = root.join(format!("Sparkle-{VERSION}.tar.xz"));
    if !archive.exists() {
        let url = format!(
            "https://github.com/sparkle-project/Sparkle/releases/download/{VERSION}/Sparkle-{VERSION}.tar.xz"
        );
        let status = Command::new("curl")
            .args(["--fail", "--silent", "--show-error", "--location"])
            .args(["--retry", "3", "--output"])
            .arg(&archive)
            .arg(url)
            .status()
            .context("could not run curl")?;
        anyhow::ensure!(status.success(), "could not download Sparkle");
    }
    if let Err(error) = verify(&fs::read(&archive)?, SHA256) {
        fs::remove_file(&archive)?;
        return Err(error);
    }

    let unpacked = root.join(VERSION);
    let _ = fs::remove_dir_all(&unpacked);
    fs::create_dir_all(&unpacked)?;
    let status = Command::new("tar")
        .arg("-xJf")
        .arg(&archive)
        .arg("-C")
        .arg(&unpacked)
        .status()
        .context("could not run tar")?;
    anyhow::ensure!(status.success(), "could not unpack Sparkle");
    Ok(unpacked)
}

/// Sparkle's XPC services only serve sandboxed apps, and Orbit is not one.
/// Its documentation allows removing them, which is less code to sign.
fn remove_xpc_services(framework: &Path) -> io::Result<()> {
    fs::remove_file(framework.join("XPCServices"))?;
    fs::remove_dir_all(framework.join("Versions/Current/XPCServices"))
}

/// Copies the framework into the bundle. `ditto` keeps its symlinks, which
/// its signature depends on.
pub fn embed(app: &Path, target: &Path) -> anyhow::Result<()> {
    let unpacked = fetch(target)?;
    let framework = app.join("Contents/Frameworks/Sparkle.framework");
    let status = Command::new("ditto")
        .arg(unpacked.join("Sparkle.framework"))
        .arg(&framework)
        .status()
        .context("could not run ditto")?;
    anyhow::ensure!(status.success(), "could not copy Sparkle into the bundle");
    remove_xpc_services(&framework).context("could not trim Sparkle")
}

/// The EdDSA public key of the private key in the login Keychain, which is
/// the one `generate_appcast` signs with. `generate_keys -p` only looks it
/// up, it never makes a new one.
pub fn keychain_public_key(tools: &Path) -> anyhow::Result<String> {
    let output = Command::new(tools.join("generate_keys"))
        .arg("-p")
        .output()
        .context("could not run Sparkle's generate_keys")?;
    let printed = String::from_utf8_lossy(&output.stdout);
    anyhow::ensure!(
        output.status.success(),
        "Sparkle's generate_keys found no signing key in the login Keychain: {}{}\n\
         Import the exported key with `generate_keys -f <file>`, see docs/release.md",
        printed.trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(printed.trim().to_string())
}

/// `generate_appcast` only warns when the Keychain's key is not the one the
/// app trusts, and then leaves the archive unsigned. Every copy of the app
/// requires a signed feed, so it would refuse that feed for weeks: this is
/// checked before anything is built.
pub fn check_key_matches(keychain: &str, expected: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        keychain.trim() == expected.trim(),
        "the Sparkle key in the login Keychain is not the one the app trusts.\n  \
         Keychain:            {}\n  xtask/updates.json:  {}\n\
         generate_appcast would leave the update unsigned and every copy of the app would \
         refuse the feed. Import the right key with `generate_keys -f <file>`.",
        keychain.trim(),
        expected.trim()
    );
    Ok(())
}

/// What Sparkle 2.9 and later append to a feed it signed (`signAppcast` in
/// its `common_cli/Signing.swift`, read back by `SPUExtractAppcastContent`):
/// a comment after the closing `</rss>` with the signature and the length of
/// everything before it.
const FEED_SIGNATURE_PREFIX: &str = "<!-- sparkle-signatures:\n";

/// Fails unless the feed carries its own signature over exactly the text
/// before it, and the item for `version` has an EdDSA signature on its
/// archive and on every delta. An archive the Keychain's key could not sign
/// has no `sparkle:edSignature`. The signatures themselves are not verified
/// here, but nearly any edit after `generate_appcast` changes the length.
pub fn check_signed_feed(xml: &str, version: &str) -> anyhow::Result<()> {
    check_feed_signature(xml)?;
    let item =
        feed_item(xml, version).with_context(|| format!("the feed has no item for {version}"))?;
    let enclosures = tags(item, "<enclosure");
    anyhow::ensure!(
        !enclosures.is_empty(),
        "the feed's item for {version} has no archive"
    );
    for enclosure in enclosures {
        let signed = attribute(enclosure, "sparkle:edSignature").is_some_and(|s| !s.is_empty());
        anyhow::ensure!(
            signed,
            "{} in the feed has no sparkle:edSignature; generate_appcast could not sign it \
             with the Keychain's key",
            attribute(enclosure, "url").unwrap_or("an archive")
        );
    }
    Ok(())
}

fn check_feed_signature(xml: &str) -> anyhow::Result<()> {
    let at = xml.rfind(FEED_SIGNATURE_PREFIX).context(
        "the feed carries no signature of its own (no sparkle-signatures comment), and the \
         app requires one",
    )?;
    let block = &xml[at + FEED_SIGNATURE_PREFIX.len()..];
    let block = &block[..block
        .find("-->")
        .context("the feed's signature is cut off")?];
    let field = |name: &str| {
        block
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let signature = field("edSignature:").unwrap_or_default();
    anyhow::ensure!(!signature.is_empty(), "the feed's signature is empty");
    let length = field("length:").and_then(|length| length.parse::<usize>().ok());
    anyhow::ensure!(
        length == Some(at),
        "the feed's signature covers {} bytes but {at} come before it: it was changed after \
         generate_appcast signed it",
        length.map_or("no".to_string(), |length| length.to_string())
    );
    Ok(())
}

/// The `<item>` whose `sparkle:version` is `version`, as an element or as an
/// attribute of its enclosure.
fn feed_item<'a>(xml: &'a str, version: &str) -> Option<&'a str> {
    let element = format!("<sparkle:version>{version}</sparkle:version>");
    let attribute = format!("sparkle:version=\"{version}\"");
    xml.split("<item>")
        .skip(1)
        .map(|rest| rest.split("</item>").next().unwrap_or(rest))
        .find(|item| item.contains(&element) || item.contains(&attribute))
}

/// Every start tag named by `open`, such as `<enclosure`, up to its `>`.
fn tags<'a>(xml: &'a str, open: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(open) {
        let tag = &rest[at..];
        let end = tag.find('>').map_or(tag.len(), |end| end + 1);
        found.push(&tag[..end]);
        rest = &tag[end..];
    }
    found
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let start = format!(" {name}=\"");
    let at = tag.find(&start)? + start.len();
    tag[at..].split('"').next()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The feed as published for 0.1.1, with a delta from 0.1.0.
    const PUBLISHED: &str = include_str!("../testdata/appcast-0.1.1.xml");

    #[test]
    fn the_published_feed_is_signed_throughout() {
        check_signed_feed(PUBLISHED, "0.1.1").unwrap();
        check_signed_feed(PUBLISHED, "0.1.0").unwrap();
        let message = check_signed_feed(PUBLISHED, "0.1.2")
            .unwrap_err()
            .to_string();
        assert!(message.contains("no item for 0.1.2"), "{message}");
    }

    #[test]
    fn a_feed_changed_after_signing_is_refused() {
        let edited = PUBLISHED.replacen("<title>0.1.1</title>", "<title>0.1.1!</title>", 1);
        let message = check_signed_feed(&edited, "0.1.1").unwrap_err().to_string();
        assert!(message.contains("changed after"), "{message}");
    }

    #[test]
    fn a_feed_without_its_own_signature_is_refused() {
        let at = PUBLISHED.find(FEED_SIGNATURE_PREFIX).unwrap();
        let message = check_signed_feed(&PUBLISHED[..at], "0.1.1")
            .unwrap_err()
            .to_string();
        assert!(message.contains("no signature of its own"), "{message}");
        let empty = format!(
            "{}{FEED_SIGNATURE_PREFIX}edSignature: \nlength: {at}\n-->\n",
            &PUBLISHED[..at]
        );
        assert!(check_signed_feed(&empty, "0.1.1").is_err());
    }

    /// The feed signed, but with `item` as its only item, as generate_appcast
    /// writes it when the Keychain's key does not match.
    fn signed_feed_with(item: &str) -> String {
        let body = format!("<rss><channel><item>{item}</item></channel></rss>\n");
        format!(
            "{body}{FEED_SIGNATURE_PREFIX}edSignature: abc=\nlength: {}\n-->\n",
            body.len()
        )
    }

    #[test]
    fn an_unsigned_archive_or_delta_is_named() {
        let unsigned_archive = signed_feed_with(
            r#"<sparkle:version>0.1.2</sparkle:version>
            <enclosure url="https://u.example/A%200.1.2.zip" length="1" type="application/octet-stream"/>"#,
        );
        let message = check_signed_feed(&unsigned_archive, "0.1.2")
            .unwrap_err()
            .to_string();
        assert!(message.contains("A%200.1.2.zip"), "{message}");

        let unsigned_delta = signed_feed_with(
            r#"<sparkle:version>0.1.2</sparkle:version>
            <enclosure url="https://u.example/A%200.1.2.zip" length="1" sparkle:edSignature="x=="/>
            <sparkle:deltas>
              <enclosure url="https://u.example/A0.1.2-0.1.1.delta" sparkle:deltaFrom="0.1.1" sparkle:edSignature="y=="/>
              <enclosure url="https://u.example/A0.1.2-0.1.0.delta" sparkle:deltaFrom="0.1.0"/>
            </sparkle:deltas>"#,
        );
        let message = check_signed_feed(&unsigned_delta, "0.1.2")
            .unwrap_err()
            .to_string();
        assert!(message.contains("A0.1.2-0.1.0.delta"), "{message}");
    }

    #[test]
    fn an_item_with_no_archive_is_refused() {
        let feed = signed_feed_with("<sparkle:version>0.1.2</sparkle:version>");
        assert!(check_signed_feed(&feed, "0.1.2").is_err());
    }

    #[test]
    fn the_keychain_key_must_be_the_one_the_app_trusts() {
        let key = "ZUqS7oV4Usfvy8YulZ/vYVqDk7XLkeYqf1BlB7jKAdA=";
        assert!(check_key_matches(&format!("{key}\n"), key).is_ok());
        let message = check_key_matches("pfIShU4dEXqPd5ObYNfDBiQWcXozk7estwzTnF9BamQ=", key)
            .unwrap_err()
            .to_string();
        assert!(message.contains(key), "{message}");
    }

    #[test]
    fn a_download_that_does_not_match_the_pin_is_refused() {
        // The SHA-256 of "abc".
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify(b"abc", abc).is_ok());
        let message = verify(b"abd", abc).unwrap_err().to_string();
        assert!(message.contains("not the pinned"), "{message}");
    }

    #[test]
    fn the_xpc_services_go_and_the_rest_stays() {
        use std::os::unix::fs::symlink;

        let dir = crate::test_dir("sparkle_trim");
        let framework = dir.join("Sparkle.framework");
        let payload = framework.join("Versions/B");
        fs::create_dir_all(payload.join("XPCServices/Installer.xpc")).unwrap();
        fs::write(payload.join("Autoupdate"), "tool").unwrap();
        symlink("B", framework.join("Versions/Current")).unwrap();
        symlink(
            "Versions/Current/XPCServices",
            framework.join("XPCServices"),
        )
        .unwrap();

        remove_xpc_services(&framework).unwrap();

        assert!(!payload.join("XPCServices").exists());
        assert!(framework.join("XPCServices").symlink_metadata().is_err());
        assert!(payload.join("Autoupdate").exists());
    }
}
