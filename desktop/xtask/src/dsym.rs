//! Keeping each release's debug symbols. The release profile strips the
//! binaries and leaves the symbols in `.dSYM` folders in `target/release`,
//! which the next build overwrites. Without the matching one a crash report
//! from that release can never be read.
//!
//! Each kept dSYM is listed by UUID in `uuids.txt`, one line per
//! architecture: `UUID ARCH PATH`, the path relative to the version folder.
//! scripts/symbolize-crash.sh looks a report's UUID up there.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};

use crate::{AGENT_CLI, EXECUTABLE, HELPER};

pub const UUIDS: &str = "uuids.txt";

#[derive(Debug, PartialEq)]
pub struct Uuid {
    pub uuid: String,
    pub arch: String,
    pub path: PathBuf,
}

/// Reads `dwarfdump --uuid`, whose lines look like
/// `UUID: 1A2B...-... (arm64) /path/to/file`.
pub fn parse_uuids(dwarfdump: &str) -> Vec<Uuid> {
    dwarfdump
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("UUID: ")?;
            let (uuid, rest) = rest.split_once(' ')?;
            let (arch, path) = rest.strip_prefix('(')?.split_once(") ")?;
            Some(Uuid {
                uuid: uuid.to_ascii_uppercase(),
                arch: arch.to_string(),
                path: PathBuf::from(path),
            })
        })
        .collect()
}

fn uuid_set(uuids: &[Uuid]) -> BTreeSet<(&str, &str)> {
    uuids
        .iter()
        .map(|entry| (entry.uuid.as_str(), entry.arch.as_str()))
        .collect()
}

/// A dSYM only reads reports from the binary it was made with. One left over
/// from another build would look fine and give wrong names.
pub fn check_matches(name: &str, binary: &[Uuid], dsym: &[Uuid]) -> anyhow::Result<()> {
    if binary.is_empty() {
        bail!("dwarfdump found no UUID in the bundle's {name}");
    }
    if uuid_set(binary) != uuid_set(dsym) {
        bail!(
            "{name}.dSYM in target/release is not from the binary in the bundle; build the \
             release again"
        );
    }
    Ok(())
}

/// The lines for `uuids.txt`, with paths relative to the version folder.
pub fn uuid_lines(uuids: &[Uuid], version_dir: &Path) -> anyhow::Result<Vec<String>> {
    uuids
        .iter()
        .map(|entry| {
            let relative = entry.path.strip_prefix(version_dir).with_context(|| {
                format!(
                    "{} is outside {}",
                    entry.path.display(),
                    version_dir.display()
                )
            })?;
            Ok(format!(
                "{} {} {}",
                entry.uuid,
                entry.arch,
                relative.display()
            ))
        })
        .collect()
}

fn dwarfdump(path: &Path) -> anyhow::Result<Vec<Uuid>> {
    let output = Command::new("dwarfdump")
        .arg("--uuid")
        .arg(path)
        .output()
        .context("could not run dwarfdump")?;
    anyhow::ensure!(
        output.status.success(),
        "dwarfdump failed on {}",
        path.display()
    );
    Ok(parse_uuids(&String::from_utf8_lossy(&output.stdout)))
}

/// Each binary's dSYM in `binaries`, and where the same code sits in the
/// bundle. Every helper app holds a copy of the one helper binary, so one of
/// them stands for all.
fn sources(binaries: &Path, app: &Path) -> [(&'static str, PathBuf, PathBuf); 3] {
    let helper = format!("{EXECUTABLE} Helper");
    [
        (
            EXECUTABLE,
            binaries.join(format!("{EXECUTABLE}.dSYM")),
            app.join("Contents/MacOS").join(EXECUTABLE),
        ),
        (
            HELPER,
            binaries.join(format!("{HELPER}.dSYM")),
            app.join("Contents/Frameworks")
                .join(format!("{helper}.app/Contents/MacOS"))
                .join(&helper),
        ),
        (
            AGENT_CLI,
            binaries.join(format!("{AGENT_CLI}.dSYM")),
            app.join("Contents/MacOS").join(AGENT_CLI),
        ),
    ]
}

/// Copies the dSYMs of the binaries in `app` into `version_dir/dSYMs` and
/// lists their UUIDs. Returns the list's path.
pub fn archive(binaries: &Path, app: &Path, version_dir: &Path) -> anyhow::Result<PathBuf> {
    let kept = version_dir.join("dSYMs");
    let _ = fs::remove_dir_all(&kept);
    fs::create_dir_all(&kept)?;
    let mut lines = Vec::new();
    for (name, dsym, binary) in sources(binaries, app) {
        // Cargo leaves a link to the dSYM in deps/, and ditto would copy the link.
        let dsym = dsym
            .canonicalize()
            .with_context(|| format!("no {} from the release build", dsym.display()))?;
        let copy = kept.join(format!("{name}.dSYM"));
        crate::notarize::run(Command::new("ditto").arg(&dsym).arg(&copy))?;
        let copied = dwarfdump(&copy)?;
        check_matches(name, &dwarfdump(&binary)?, &copied)?;
        lines.extend(uuid_lines(&copied, version_dir)?);
    }
    let list = version_dir.join(UUIDS);
    fs::write(&list, lines.join("\n") + "\n")?;
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DSYM: &str = "\
UUID: 7f2e1e9c-8a3b-3d5c-9e0f-1a2b3c4d5e6f (arm64) /r/0.1.2/dSYMs/orbit-browser.dSYM/Contents/Resources/DWARF/orbit_browser-0a1b2c
";

    #[test]
    fn dwarfdump_lines_give_uuid_arch_and_path() {
        assert_eq!(
            parse_uuids(DSYM),
            [Uuid {
                uuid: "7F2E1E9C-8A3B-3D5C-9E0F-1A2B3C4D5E6F".into(),
                arch: "arm64".into(),
                path:
                    "/r/0.1.2/dSYMs/orbit-browser.dSYM/Contents/Resources/DWARF/orbit_browser-0a1b2c"
                        .into(),
            }]
        );
        assert!(parse_uuids("warning: nothing here\n").is_empty());
    }

    #[test]
    fn paths_in_the_list_are_relative_to_the_version() {
        let lines = uuid_lines(&parse_uuids(DSYM), Path::new("/r/0.1.2")).unwrap();
        assert_eq!(
            lines,
            ["7F2E1E9C-8A3B-3D5C-9E0F-1A2B3C4D5E6F arm64 \
              dSYMs/orbit-browser.dSYM/Contents/Resources/DWARF/orbit_browser-0a1b2c"]
        );
    }

    #[test]
    fn a_dsym_from_another_build_is_refused() {
        let binary = parse_uuids(
            "UUID: 7F2E1E9C-8A3B-3D5C-9E0F-1A2B3C4D5E6F (arm64) /a/MacOS/orbit-browser\n",
        );
        assert!(check_matches("orbit-browser", &binary, &parse_uuids(DSYM)).is_ok());
        let other = parse_uuids(
            "UUID: 00000000-8A3B-3D5C-9E0F-1A2B3C4D5E6F (arm64) /a/MacOS/orbit-browser\n",
        );
        let message = check_matches("orbit-browser", &other, &parse_uuids(DSYM))
            .unwrap_err()
            .to_string();
        assert!(message.contains("not from the binary"), "{message}");
        assert!(check_matches("orbit-browser", &[], &parse_uuids(DSYM)).is_err());
    }

    #[test]
    fn the_helper_is_found_in_its_plain_helper_app() {
        let [main, helper, cli] = sources(Path::new("/t/release"), Path::new("/b/X.app"));
        assert_eq!(cli.1, Path::new("/t/release/orbit.dSYM"));
        assert_eq!(cli.2, Path::new("/b/X.app/Contents/MacOS/orbit"));
        assert_eq!(main.1, Path::new("/t/release/orbit-browser.dSYM"));
        assert_eq!(main.2, Path::new("/b/X.app/Contents/MacOS/orbit-browser"));
        assert_eq!(helper.1, Path::new("/t/release/orbit-browser_helper.dSYM"));
        assert_eq!(
            helper.2,
            Path::new(
                "/b/X.app/Contents/Frameworks/orbit-browser Helper.app/Contents/MacOS/orbit-browser Helper"
            )
        );
    }
}
