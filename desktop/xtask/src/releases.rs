//! The folder every published release is kept in, outside `target/`.
//!
//! Sparkle's `generate_appcast` makes delta updates against the older zips it
//! finds next to the new one, and rewrites the feed from all of them, so they
//! have to outlive `cargo clean`. The dSYMs that make crash reports readable
//! are kept per version beside them:
//!
//! ```text
//! <releases>/updates/             generate_appcast's folder: zips, deltas, feed
//! <releases>/<version>/           the disk image, the zip as notarized,
//!                                 dSYMs/, uuids.txt and release.json
//! ```

use std::{
    cmp::Ordering,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context};
use sha2::{Digest, Sha256};

use crate::APP_NAME;

/// What the browser was called before, whose releases folder is moved to the
/// new name the first time one is needed.
const OLD_APP_NAME: &str = "Bark Browser";

pub const RELEASES_VAR: &str = "ORBIT_RELEASES_DIR";
/// Written last, once the feed has been generated. A version folder without
/// it is a run that stopped part way, and does not count as released.
pub const RECORD: &str = "release.json";
pub const UPDATES: &str = "updates";

/// Where releases are kept: `ORBIT_RELEASES_DIR`, or a folder next to the
/// profile's in Application Support. Never under the target directory.
pub fn releases_dir(
    configured: Option<String>,
    home: Option<PathBuf>,
    target: &Path,
) -> anyhow::Result<PathBuf> {
    let dir = match configured {
        Some(dir) => PathBuf::from(dir),
        None => {
            let support = home
                .context("HOME is not set; set ORBIT_RELEASES_DIR")?
                .join("Library/Application Support");
            let dir = support.join(format!("{APP_NAME} Releases"));
            move_from_old_name(&support.join(format!("{OLD_APP_NAME} Releases")), &dir)?;
            dir
        }
    };
    if !dir.is_absolute() {
        bail!(
            "{RELEASES_VAR} must be an absolute path, not {}",
            dir.display()
        );
    }
    let resolved_target = target.canonicalize().unwrap_or_else(|_| target.into());
    let resolved_dir = dir.canonicalize().unwrap_or_else(|_| dir.clone());
    if dir.starts_with(target) || resolved_dir.starts_with(&resolved_target) {
        bail!(
            "{} is inside {}, which `cargo clean` empties; the older zips there are what \
             delta updates are made from. Point {RELEASES_VAR} somewhere else.",
            dir.display(),
            target.display()
        );
    }
    Ok(dir)
}

/// A dotted version of plain numbers, the only kind the bundle and Sparkle
/// agree on ordering.
#[derive(Clone, Debug)]
pub struct Version {
    text: String,
    parts: Vec<u64>,
}

impl Version {
    pub fn parse(text: &str) -> anyhow::Result<Version> {
        let parts = text
            .split('.')
            .map(|part| part.parse::<u64>())
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("{text} is not a version of plain numbers like 1.2.3"))?;
        Ok(Version {
            text: text.to_string(),
            parts,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// 1.2 and 1.2.0 are the same release.
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let length = self.parts.len().max(other.parts.len());
        let part = |parts: &[u64], at: usize| parts.get(at).copied().unwrap_or(0);
        (0..length)
            .map(|at| part(&self.parts, at).cmp(&part(&other.parts, at)))
            .find(|order| order.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

/// Every version an appcast lists, as elements or as enclosure attributes,
/// whichever Sparkle version wrote it.
pub fn appcast_versions(xml: &str) -> Vec<String> {
    let mut versions = Vec::new();
    for tag in ["sparkle:version", "sparkle:shortVersionString"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let attribute = format!("{tag}=\"");
        for (start, end) in [(open.as_str(), close.as_str()), (attribute.as_str(), "\"")] {
            let mut rest = xml;
            while let Some(at) = rest.find(start) {
                rest = &rest[at + start.len()..];
                let Some(stop) = rest.find(end) else { break };
                versions.push(rest[..stop].trim().to_string());
                rest = &rest[stop..];
            }
        }
    }
    versions
}

/// What the releases folder says has gone out.
#[derive(Debug, Default, PartialEq)]
pub struct LastRelease {
    /// The newest version with a record, or in the feed.
    pub newest: Option<Version>,
    /// Versions in the feed whose folder has no record: a run of ours that
    /// stopped after writing the feed and before the record, which
    /// publishing the same version again replaces.
    pub unfinished: Vec<Version>,
}

/// The newest version already published from this folder, by its records and
/// by the feed. Entries that are not plain versions are ignored, and so is a
/// version in the feed whose folder exists without `release.json`.
pub fn last_release(dir: &Path, feed_file: &str) -> anyhow::Result<LastRelease> {
    let mut known = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            let entry = entry?;
            if entry.path().join(RECORD).is_file() {
                known.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    let mut unfinished = Vec::new();
    if let Ok(xml) = fs::read_to_string(dir.join(UPDATES).join(feed_file)) {
        for text in appcast_versions(&xml) {
            let folder = dir.join(&text);
            if folder.is_dir() && !folder.join(RECORD).is_file() {
                unfinished.extend(Version::parse(&text).ok());
            } else {
                known.push(text);
            }
        }
    }
    unfinished.sort();
    unfinished.dedup();
    Ok(LastRelease {
        newest: known
            .iter()
            .filter_map(|text| Version::parse(text).ok())
            .max(),
        unfinished,
    })
}

pub fn check_newer(current: &Version, last: Option<&Version>) -> anyhow::Result<()> {
    match last {
        Some(last) if current <= last => bail!(
            "version {current} is not newer than {last}, the last release; bump \
             [workspace.package] version in Cargo.toml"
        ),
        _ => Ok(()),
    }
}

/// The newest version the live feed offers, which is what users have or are
/// about to get. Redirects are followed, as the app does.
pub fn live_newest(feed_url: &str) -> anyhow::Result<Option<Version>> {
    let xml = ureq::get(feed_url)
        .timeout(std::time::Duration::from_secs(30))
        .call()
        .with_context(|| format!("could not fetch the live feed, {feed_url}"))?
        .into_string()
        .with_context(|| format!("could not read the live feed, {feed_url}"))?;
    Ok(feed_versions(&xml).into_iter().max())
}

/// The plain versions a feed lists.
fn feed_versions(xml: &str) -> Vec<Version> {
    appcast_versions(xml)
        .iter()
        .filter_map(|text| Version::parse(text).ok())
        .collect()
}

/// Deltas to `version` that an earlier, unfinished run left in the updates
/// folder. `generate_appcast` reuses a delta file it finds instead of making
/// it again, and one made against another build of this version would not
/// apply, so they go before it runs.
pub fn stale_deltas(updates: &Path, app_name: &str, version: &str) -> anyhow::Result<Vec<PathBuf>> {
    let prefix = format!("{app_name}{version}-");
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(updates) {
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && name.ends_with(".delta") {
                found.push(updates.join(name));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// `git status --porcelain` says nothing for a tree that matches its commit.
/// Untracked files count: one could be in the build.
pub fn check_clean(porcelain: &str) -> anyhow::Result<()> {
    let changes: Vec<&str> = porcelain.lines().filter(|l| !l.trim().is_empty()).collect();
    if changes.is_empty() {
        return Ok(());
    }
    let shown = changes
        .iter()
        .take(10)
        .copied()
        .collect::<Vec<_>>()
        .join("\n  ");
    let more = if changes.len() > 10 { "\n  ..." } else { "" };
    bail!("the working tree is not clean, commit or remove these first:\n  {shown}{more}")
}

/// The folder the feed sits in, which the archives' URLs are made from.
pub fn feed_directory(feed_url: &str) -> &str {
    match feed_url.rfind('/') {
        Some(at) => &feed_url[..=at],
        None => feed_url,
    }
}

/// The feed's own file name, or Sparkle's usual one.
pub fn feed_file(feed_url: &str) -> &str {
    match feed_url.rsplit('/').next() {
        Some(name) if !name.is_empty() => name,
        _ => "appcast.xml",
    }
}

fn sha256(path: &Path) -> anyhow::Result<String> {
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// What a release was built from, beyond its commit: the parts the commit
/// does not pin by itself.
pub struct Provenance {
    /// The revision of vendor/zed, which is git-ignored.
    pub zed_revision: String,
    /// The `cef` crate in Cargo.lock.
    pub cef_crate: Option<String>,
    /// The CEF build's `orbit-cef-build.json`, or nothing for stock CEF.
    pub cef_build: Option<serde_json::Value>,
}

/// What went out, for the record. The checksums let a later look tell
/// whether an uploaded file is this one.
pub fn write_record(
    version_dir: &Path,
    version: &str,
    commit: &str,
    provenance: &Provenance,
    files: &[&Path],
) -> anyhow::Result<()> {
    let mut sums = serde_json::Map::new();
    for file in files {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        sums.insert(name.into_owned(), sha256(file)?.into());
    }
    let record = serde_json::json!({
        "version": version,
        "commit": commit,
        "zed_revision": provenance.zed_revision,
        "cef_crate": provenance.cef_crate,
        "cef_build": provenance.cef_build,
        "sha256": sums,
    });
    fs::write(
        version_dir.join(RECORD),
        serde_json::to_string_pretty(&record)? + "\n",
    )?;
    Ok(())
}

/// The version of `package` in a Cargo.lock, if it is there once.
pub fn locked_version(lock: &str, package: &str) -> Option<String> {
    let name = format!("name = \"{package}\"\n");
    let mut versions = lock
        .split("[[package]]")
        .filter(|entry| entry.trim_start().starts_with(name.as_str()))
        .filter_map(|entry| {
            let line = entry.lines().find(|line| line.starts_with("version = "))?;
            Some(line["version = ".len()..].trim_matches('"').to_string())
        });
    let version = versions.next()?;
    versions.next().is_none().then_some(version)
}

/// The files `generate_appcast` added or changed, other than the feed:
/// the new zip and its deltas.
pub fn new_files(before: &[(String, u64)], after: &[(String, u64)], feed: &str) -> Vec<String> {
    after
        .iter()
        .filter(|(name, _)| name != feed && !name.starts_with('.'))
        .filter(|file| !before.contains(file))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Names and modification times, in seconds, to tell what changed.
pub fn listing(dir: &Path) -> anyhow::Result<Vec<(String, u64)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let modified = entry
            .metadata()?
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_secs())
            .unwrap_or_default();
        files.push((entry.file_name().to_string_lossy().into_owned(), modified));
    }
    files.sort();
    Ok(files)
}

pub struct Published<'a> {
    pub dmg: &'a Path,
    pub updates: &'a Path,
    /// File names in `updates`, the zip and its deltas.
    pub archives: &'a [String],
    pub feed_url: &'a str,
    pub version_dir: &'a Path,
}

/// What to upload and where, the feed last: a feed that points at files not
/// there yet would offer users an update that fails.
pub fn instructions(published: &Published) -> String {
    let feed_name = feed_file(published.feed_url);
    let mut text = String::from("\nNothing has been uploaded. Upload these, in this order:\n\n");
    text += "1. The disk image, to wherever the download link on the website points:\n";
    text += &format!("     {}\n\n", published.dmg.display());
    text += &format!(
        "2. The update archives, to {}\n",
        feed_directory(published.feed_url)
    );
    for name in published.archives {
        text += &format!("     {}\n", published.updates.join(name).display());
    }
    text += &format!("\n3. Last, the feed, to {}\n", published.feed_url);
    text += &format!("     {}\n\n", published.updates.join(feed_name).display());
    text += &format!(
        "Keep {} as it is: the next release makes its delta updates from the zips in it, \
         and its dSYMs are what crash reports are read with.\n",
        published
            .version_dir
            .parent()
            .unwrap_or(published.version_dir)
            .display()
    );
    text
}

/// Renames the releases folder of the browser's old name to `new`, once:
/// only while nothing is at `new`, so two histories are never merged.
fn move_from_old_name(old: &Path, new: &Path) -> anyhow::Result<()> {
    if old.is_dir() && new.symlink_metadata().is_err() {
        fs::rename(old, new)
            .with_context(|| format!("moving {} to {}", old.display(), new.display()))?;
        println!("moved {} to {}", old.display(), new.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn versions_compare_by_number_not_by_text() {
        assert!(v("0.1.10") > v("0.1.9"));
        assert!(v("1.0") == v("1.0.0"));
        assert!(v("2") > v("1.99.99"));
        assert!(Version::parse("1.0.0-beta.1").is_err());
        assert!(Version::parse("").is_err());
    }

    #[test]
    fn only_a_newer_version_can_be_released() {
        assert!(check_newer(&v("0.1.2"), Some(&v("0.1.1"))).is_ok());
        assert!(check_newer(&v("0.1.0"), None).is_ok());
        let message = check_newer(&v("0.1.1"), Some(&v("0.1.1")))
            .unwrap_err()
            .to_string();
        assert!(message.contains("workspace.package"), "{message}");
        assert!(check_newer(&v("0.1.0"), Some(&v("0.1.1"))).is_err());
    }

    #[test]
    fn the_appcast_lists_versions_both_ways_sparkle_writes_them() {
        let xml = r#"<rss><channel>
            <item><title>0.1.2</title>
              <sparkle:version>0.1.2</sparkle:version>
              <sparkle:shortVersionString>0.1.2</sparkle:shortVersionString>
              <enclosure url="x.zip" sparkle:edSignature="abc=" length="1"/>
            </item>
            <item><enclosure url="y.zip" sparkle:version="0.0.9" sparkle:shortVersionString="0.0.9"/></item>
        </channel></rss>"#;
        let mut versions = appcast_versions(xml);
        versions.sort();
        versions.dedup();
        assert_eq!(versions, ["0.0.9", "0.1.2"]);
    }

    fn newest(dir: &Path) -> Option<Version> {
        last_release(dir, "appcast.xml").unwrap().newest
    }

    #[test]
    fn the_last_release_comes_from_records_and_the_feed() {
        let dir = crate::test_dir("releases_last");
        assert_eq!(
            last_release(&dir, "appcast.xml").unwrap(),
            LastRelease::default()
        );

        fs::create_dir_all(dir.join("0.1.3")).unwrap();
        fs::create_dir_all(dir.join("0.1.1")).unwrap();
        fs::write(dir.join("0.1.1").join(RECORD), "{}").unwrap();
        // 0.1.3 stopped part way and was never released.
        assert_eq!(newest(&dir), Some(v("0.1.1")));

        // A version in the feed without a folder of its own still counts.
        fs::create_dir_all(dir.join(UPDATES)).unwrap();
        fs::write(
            dir.join(UPDATES).join("appcast.xml"),
            "<sparkle:version>0.1.2</sparkle:version>",
        )
        .unwrap();
        assert_eq!(newest(&dir), Some(v("0.1.2")));
    }

    #[test]
    fn a_run_that_stopped_after_the_feed_can_be_run_again() {
        let dir = crate::test_dir("releases_unfinished");
        fs::create_dir_all(dir.join("0.1.1")).unwrap();
        fs::write(dir.join("0.1.1").join(RECORD), "{}").unwrap();
        // 0.1.2 got as far as the feed, and not to its record.
        fs::create_dir_all(dir.join("0.1.2")).unwrap();
        fs::create_dir_all(dir.join(UPDATES)).unwrap();
        fs::write(
            dir.join(UPDATES).join("appcast.xml"),
            "<sparkle:version>0.1.2</sparkle:version><sparkle:version>0.1.1</sparkle:version>",
        )
        .unwrap();
        let last = last_release(&dir, "appcast.xml").unwrap();
        assert_eq!(last.newest, Some(v("0.1.1")));
        assert_eq!(last.unfinished, [v("0.1.2")]);
        assert!(check_newer(&v("0.1.2"), last.newest.as_ref()).is_ok());
    }

    #[test]
    fn the_live_feed_gives_its_newest_version() {
        let xml = include_str!("../testdata/appcast-0.1.1.xml");
        assert_eq!(feed_versions(xml).into_iter().max(), Some(v("0.1.1")));
        assert!(feed_versions("<rss></rss>").is_empty());
    }

    #[test]
    fn only_deltas_to_this_version_are_stale() {
        let dir = crate::test_dir("releases_stale_deltas");
        for name in [
            "A0.1.2-0.1.1.delta",
            "A0.1.2-0.1.0.delta",
            "A0.1.1-0.1.0.delta",
            "A0.1.20-0.1.2.delta",
            "A 0.1.2.zip",
        ] {
            fs::write(dir.join(name), "").unwrap();
        }
        let stale = stale_deltas(&dir, "A", "0.1.2").unwrap();
        assert_eq!(
            stale,
            [
                dir.join("A0.1.2-0.1.0.delta"),
                dir.join("A0.1.2-0.1.1.delta")
            ]
        );
        assert!(stale_deltas(&dir.join("missing"), "A", "0.1.2")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_lock_file_gives_a_single_packages_version() {
        let lock = "[[package]]\nname = \"cef\"\nversion = \"158.0.0+158.0.6\"\n\n\
                    [[package]]\nname = \"cef-dll-sys\"\nversion = \"158.0.0+158.0.6\"\n\n\
                    [[package]]\nname = \"two\"\nversion = \"1.0.0\"\n\n\
                    [[package]]\nname = \"two\"\nversion = \"2.0.0\"\n";
        assert_eq!(
            locked_version(lock, "cef").as_deref(),
            Some("158.0.0+158.0.6")
        );
        assert_eq!(locked_version(lock, "two"), None);
        assert_eq!(locked_version(lock, "none"), None);
        let ours = include_str!("../../Cargo.lock");
        assert!(locked_version(ours, "cef").is_some_and(|version| version.starts_with("158.")));
    }

    #[test]
    fn a_dirty_tree_is_named() {
        assert!(check_clean("").is_ok());
        assert!(check_clean("\n").is_ok());
        let message = check_clean(" M Cargo.toml\n?? notes.txt\n")
            .unwrap_err()
            .to_string();
        assert!(message.contains("Cargo.toml"), "{message}");
        assert!(message.contains("notes.txt"), "{message}");
    }

    #[test]
    fn releases_under_the_old_name_move_once_and_are_never_merged() {
        let home = crate::test_dir("releases-old-name");
        let support = home.join("Library/Application Support");
        let old = support.join(format!("{OLD_APP_NAME} Releases"));
        fs::create_dir_all(old.join("updates")).unwrap();
        let dir = releases_dir(None, Some(home.clone()), Path::new("/w/target")).unwrap();
        assert!(dir.join("updates").is_dir() && !old.exists());
        fs::create_dir_all(&old).unwrap();
        releases_dir(None, Some(home), Path::new("/w/target")).unwrap();
        assert!(old.is_dir() && dir.join("updates").is_dir());
    }

    #[test]
    fn the_releases_folder_defaults_beside_the_profile_and_never_in_target() {
        let target = Path::new("/w/target");
        let dir = releases_dir(None, Some("/Users/me".into()), target).unwrap();
        assert_eq!(
            dir,
            Path::new("/Users/me/Library/Application Support").join(format!("{APP_NAME} Releases"))
        );
        assert_eq!(
            releases_dir(Some("/Volumes/x/releases".into()), None, target).unwrap(),
            Path::new("/Volumes/x/releases")
        );
        let message = releases_dir(Some("/w/target/releases".into()), None, target)
            .unwrap_err()
            .to_string();
        assert!(message.contains("cargo clean"), "{message}");
        assert!(releases_dir(Some("releases".into()), None, target).is_err());
        assert!(releases_dir(None, None, target).is_err());
    }

    #[test]
    fn the_feed_url_gives_the_upload_folder_and_file() {
        let url = "https://updates.example.com/app/appcast.xml";
        assert_eq!(feed_directory(url), "https://updates.example.com/app/");
        assert_eq!(feed_file(url), "appcast.xml");
        assert_eq!(feed_file("https://x.example/feed.xml"), "feed.xml");
    }

    #[test]
    fn only_what_generate_appcast_wrote_is_new() {
        let before = vec![("A 0.1.1.zip".to_string(), 10), ("appcast.xml".into(), 10)];
        let after = vec![
            ("A 0.1.1.zip".to_string(), 10),
            ("A 0.1.2.zip".into(), 20),
            ("A0.1.2-0.1.1.delta".into(), 20),
            ("appcast.xml".into(), 20),
            (".DS_Store".into(), 20),
        ];
        assert_eq!(
            new_files(&before, &after, "appcast.xml"),
            ["A 0.1.2.zip", "A0.1.2-0.1.1.delta"]
        );
    }

    #[test]
    fn the_feed_is_the_last_thing_to_upload() {
        let archives = vec!["A 0.1.2.zip".to_string(), "A0.1.2-0.1.1.delta".to_string()];
        let text = instructions(&Published {
            dmg: Path::new("/r/0.1.2/A 0.1.2.dmg"),
            updates: Path::new("/r/updates"),
            archives: &archives,
            feed_url: "https://u.example/app/appcast.xml",
            version_dir: Path::new("/r/0.1.2"),
        });
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} is not in {text}"))
        };
        assert!(at("A 0.1.2.dmg") < at("/r/updates/A 0.1.2.zip"));
        assert!(at("A0.1.2-0.1.1.delta") < at("/r/updates/appcast.xml"));
        assert!(at("https://u.example/app/\n") < at("/r/updates/A 0.1.2.zip"));
        assert!(text.contains("Nothing has been uploaded"));
        assert!(text.contains("Keep /r "), "{text}");
    }

    #[test]
    fn the_record_has_each_files_checksum() {
        let dir = crate::test_dir("releases_record");
        let file = dir.join("a.zip");
        fs::write(&file, "abc").unwrap();
        let provenance = Provenance {
            zed_revision: "ef07".into(),
            cef_crate: Some("158.0.0+158.0.6".into()),
            cef_build: Some(serde_json::json!({"cef_version": "158.0.6"})),
        };
        write_record(&dir, "0.1.2", "deadbeef", &provenance, &[&file]).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join(RECORD)).unwrap()).unwrap();
        assert_eq!(record["version"], "0.1.2");
        assert_eq!(record["commit"], "deadbeef");
        assert_eq!(record["zed_revision"], "ef07");
        assert_eq!(record["cef_crate"], "158.0.0+158.0.6");
        assert_eq!(record["cef_build"]["cef_version"], "158.0.6");
        assert_eq!(
            record["sha256"]["a.zip"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
