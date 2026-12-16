//! The notices every bundle carries in `Contents/Resources`, which the About
//! page opens: `THIRD_PARTY_NOTICES.txt`, written here from what goes into
//! the build, and CEF's own `CREDITS.html`, for Chromium and everything in
//! it.
//!
//! The crates are the ones `orbit-browser` is built from for this Mac:
//! cargo's normal dependencies, followed from the app's package for this
//! platform, without our own workspace crates. Each comes with its license
//! files as its package has them, and a text many crates share is written
//! once, under the list of them.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};
use serde_json::Value;

use crate::{cef_kind, APP_NAME, EXECUTABLE, VERSION};

/// The names the browser opens them by, in `app/src/browser/pages.rs`.
pub const NOTICES: &str = "THIRD_PARTY_NOTICES.txt";
pub const CREDITS: &str = "CREDITS.html";

/// The files of a package that are its license, by how their names start.
const LICENSE_PREFIXES: &[&str] = &["LICENSE", "LICENCE", "COPYING", "NOTICE"];

/// A crate that ships, with its license files.
#[derive(Debug, Clone, PartialEq)]
struct Crate {
    name: String,
    version: String,
    /// The license expression from its manifest.
    license: String,
    /// `(file name, text)`, in file name order.
    texts: Vec<(String, String)>,
}

impl Crate {
    fn label(&self) -> String {
        format!("{} {}", self.name, self.version)
    }
}

/// A package as `cargo metadata` describes it: what [`Crate`] is read from.
#[derive(Debug, PartialEq)]
struct Package {
    name: String,
    version: String,
    license: String,
    dir: PathBuf,
    /// `license-file`, for a package that names one instead of a license.
    license_file: Option<PathBuf>,
}

/// The packages the one named `root` is built from: normal dependencies only,
/// followed through our own crates but without them. Build-only and dev
/// dependencies never get into the binary. Sorted by name and version.
fn shipped(metadata: &Value, root: &str) -> anyhow::Result<Vec<Package>> {
    let ours: HashSet<&str> = metadata["workspace_members"]
        .as_array()
        .context("no workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let packages: HashMap<&str, &Value> = metadata["packages"]
        .as_array()
        .context("no packages")?
        .iter()
        .filter_map(|package| Some((package["id"].as_str()?, package)))
        .collect();
    let nodes: HashMap<&str, &Value> = metadata["resolve"]["nodes"]
        .as_array()
        .context("no resolve graph")?
        .iter()
        .filter_map(|node| Some((node["id"].as_str()?, node)))
        .collect();
    let start = ours
        .iter()
        .find(|id| packages.get(*id).and_then(|p| p["name"].as_str()) == Some(root))
        .with_context(|| format!("no workspace package named {root}"))?;

    let mut seen = HashSet::from([*start]);
    let mut queue = VecDeque::from([*start]);
    let mut found = Vec::new();
    while let Some(id) = queue.pop_front() {
        if !ours.contains(id) {
            found.push(package(
                packages
                    .get(id)
                    .with_context(|| format!("no package {id}"))?,
            )?);
        }
        let deps = nodes.get(id).and_then(|node| node["deps"].as_array());
        for dep in deps.into_iter().flatten() {
            let normal = dep["dep_kinds"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind["kind"].is_null()));
            if let Some(dep) = dep["pkg"].as_str().filter(|_| normal) {
                if seen.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }
    found.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(found)
}

fn package(package: &Value) -> anyhow::Result<Package> {
    let text = |name: &str| package[name].as_str().unwrap_or_default().to_string();
    let manifest = PathBuf::from(text("manifest_path"));
    let dir = manifest
        .parent()
        .with_context(|| format!("{} has no folder", manifest.display()))?
        .to_path_buf();
    let license_file = package["license_file"].as_str().map(|file| dir.join(file));
    Ok(Package {
        name: text("name"),
        version: text("version"),
        license: text("license"),
        dir,
        license_file,
    })
}

fn is_license_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    LICENSE_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// A text the way it is compared and written: Unix line ends, no trailing
/// spaces, one newline at the end.
fn tidy(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines.join("\n").trim_matches('\n').to_string() + "\n"
}

/// Reads a package's license files from its folder.
fn read_crate(package: &Package) -> anyhow::Result<Crate> {
    let mut files: Vec<PathBuf> = fs::read_dir(&package.dir)
        .with_context(|| format!("could not read {}", package.dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_license_file)
        })
        .collect();
    files.extend(package.license_file.clone());
    files.sort();
    files.dedup();
    let mut texts = Vec::new();
    for file in files.into_iter().filter(|file| file.is_file()) {
        let bytes =
            fs::read(&file).with_context(|| format!("could not read {}", file.display()))?;
        let name = file
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        texts.push((name, tidy(&String::from_utf8_lossy(&bytes))));
    }
    let license = match package.license.trim() {
        "" if package.license_file.is_some() => "see its license file".to_string(),
        "" => "not stated".to_string(),
        license => license.to_string(),
    };
    Ok(Crate {
        name: package.name.clone(),
        version: package.version.clone(),
        license,
        texts,
    })
}

/// Each distinct text once, in the order first met, with the crates that
/// have it.
fn shared_texts(crates: &[Crate]) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for krate in crates {
        for (_, text) in &krate.texts {
            let at = *index.entry(text.clone()).or_insert_with(|| {
                groups.push((text.clone(), Vec::new()));
                groups.len() - 1
            });
            let label = krate.label();
            if !groups[at].1.contains(&label) {
                groups[at].1.push(label);
            }
        }
    }
    groups
}

/// A part of the notices that is not a crate's.
#[derive(Debug, PartialEq)]
struct Section {
    title: String,
    body: String,
}

const RULE: &str =
    "================================================================================";
const THIN_RULE: &str =
    "--------------------------------------------------------------------------------";

/// The whole file.
fn render(sections: &[Section], crates: &[Crate]) -> String {
    let mut out = format!(
        "Third-party notices for {APP_NAME} {VERSION}\n\n\
         {APP_NAME} is built on the open-source work below. Chromium, CEF and the\n\
         projects inside them are credited in {CREDITS}, beside this file.\n"
    );
    for section in sections {
        out.push_str(&format!(
            "\n{RULE}\n{}\n{RULE}\n\n{}",
            section.title,
            tidy(&section.body)
        ));
    }

    out.push_str(&format!(
        "\n{RULE}\nRust crates\n{RULE}\n\n\
         {} crates go into {EXECUTABLE}, listed here with their licenses. The\n\
         license texts follow, each once, with the crates it is for.\n\n",
        crates.len()
    ));
    for krate in crates {
        out.push_str(&format!(
            "{} {}: {}\n",
            krate.name, krate.version, krate.license
        ));
    }
    for (text, labels) in shared_texts(crates) {
        out.push_str(&format!(
            "\n{THIN_RULE}\nFor: {}\n{THIN_RULE}\n\n{text}",
            labels.join(", ")
        ));
    }
    let bare: Vec<String> = crates
        .iter()
        .filter(|krate| krate.texts.is_empty())
        .map(|krate| format!("{} ({})", krate.label(), krate.license))
        .collect();
    if !bare.is_empty() {
        out.push_str(&format!(
            "\n{THIN_RULE}\nThese packages come with no license file of their own. Each is under the\n\
             license its manifest names, given here and in the list above, whose\n\
             standard text is among the ones above:\n{THIN_RULE}\n\n{}\n",
            bare.join("\n")
        ));
    }
    out
}

/// What CEF's marker says it was built from, for the FFmpeg section.
fn cef_build(framework: &Path) -> String {
    let marker = framework.join("Resources").join(cef_kind::MARKER);
    let Ok(text) = fs::read_to_string(marker) else {
        return "This build has stock CEF, whose FFmpeg is the one Chromium itself ships.".into();
    };
    let build: Value = serde_json::from_str(&text).unwrap_or_default();
    let field = |name: &str| build[name].as_str().unwrap_or("unknown").to_string();
    let patches: Vec<&str> = build["patches"]
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    format!(
        "This build's CEF is {}, from CEF commit {}, built with\n\
         proprietary_codecs=true and ffmpeg_branding=\"Chrome\", with these patches:\n{}",
        field("cef_version"),
        field("cef_commit"),
        if patches.is_empty() {
            "  (none)".to_string()
        } else {
            patches.iter().map(|patch| format!("  {patch}\n")).collect()
        }
    )
}

fn read_text(path: &Path) -> anyhow::Result<String> {
    fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))
}

/// The parts that are not crates. `sparkle` is Sparkle's LICENSE when it is
/// in the bundle.
fn sections(root: &Path, framework: &Path, sparkle: Option<&Path>) -> anyhow::Result<Vec<Section>> {
    let mut sections = vec![
        Section {
            title: format!("{APP_NAME}, and gpui-cef, which it started from"),
            body: format!(
                "{APP_NAME}'s own code is under the GNU General Public License,\n\
                 version 3 (https://www.gnu.org/licenses/gpl-3.0.html). Its engine layer,\n\
                 crates/gpui-cef, started from bokuweb/gpui-cef\n\
                 (https://github.com/bokuweb/gpui-cef), which is under MIT OR Apache-2.0.\n\
                 The MIT license it came under:\n\n{}",
                read_text(&root.join("licenses/gpui-cef/LICENSE-MIT"))?
            ),
        },
        Section {
            title: "FFmpeg".into(),
            body: format!(
                "Chromium decodes audio and video with FFmpeg (https://ffmpeg.org), which is\n\
                 built into the Chromium Embedded Framework and is under the GNU Lesser\n\
                 General Public License, version 2.1 (LGPL-2.1). Its notices and the\n\
                 license's text are in {CREDITS}.\n\n{}\n\n\
                 The CEF commit, the patches and the build flags are in {APP_NAME}'s source\n\
                 repository, in scripts/build-cef-codecs.sh and patches/cef/, so the framework\n\
                 can be built again from them, and replaced.",
                cef_build(framework).trim_end()
            ),
        },
    ];
    if let Some(sparkle) = sparkle {
        sections.push(Section {
            title: "Sparkle (https://sparkle-project.org), the updater".into(),
            body: read_text(sparkle)?,
        });
    }
    sections.push(Section {
        title: "Tabler Icons (https://tabler.io/icons)".into(),
        body: read_text(&root.join("app/assets/icons/LICENSE"))?,
    });
    sections.push(Section {
        title: "Unicode emoji data, for the emoji names".into(),
        body: read_text(&root.join("app/assets/emoji-LICENSE"))?,
    });
    Ok(sections)
}

/// `cargo metadata` for the Mac this builds for.
fn metadata(root: &Path) -> anyhow::Result<Value> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target = format!("{}-apple-darwin", std::env::consts::ARCH);
    let output = Command::new(cargo)
        .current_dir(root)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            &target,
        ])
        .output()
        .context("could not run cargo metadata")?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    serde_json::from_slice(&output.stdout).context("cargo metadata wrote something else than JSON")
}

/// Writes `THIRD_PARTY_NOTICES.txt` into the bundle's Resources, and copies
/// `CREDITS.html` from `cef_dir` beside it. A signed release fails without
/// the credits; anything else says it went without.
pub fn write(
    app: &Path,
    framework: &Path,
    cef_dir: Option<&Path>,
    sparkle: Option<&Path>,
    signed: bool,
) -> anyhow::Result<()> {
    let root = crate::workspace_root();
    let resources = app.join("Contents/Resources");
    fs::create_dir_all(&resources)?;

    let crates = shipped(&metadata(&root)?, EXECUTABLE)?
        .iter()
        .map(read_crate)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let bare = crates.iter().filter(|krate| krate.texts.is_empty()).count();
    let text = render(&sections(&root, framework, sparkle)?, &crates);
    fs::write(resources.join(NOTICES), text)?;
    println!(
        "Notices: {} crates, {bare} of them without a license file of their own",
        crates.len()
    );

    let credits = cef_dir
        .map(|dir| dir.join(CREDITS))
        .filter(|path| path.is_file());
    match credits {
        Some(credits) => {
            fs::copy(&credits, resources.join(CREDITS))
                .with_context(|| format!("could not copy {}", credits.display()))?;
        }
        None if signed => bail!(
            "CEF's {CREDITS} is not beside its framework, and a signed release must carry \
             it; scripts/build-cef-codecs.sh and cef-dll-sys both put it there"
        ),
        None => eprintln!("building without CEF's {CREDITS}: it is not beside the framework"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn krate(name: &str, license: &str, texts: &[(&str, &str)]) -> Crate {
        Crate {
            name: name.into(),
            version: "1.0.0".into(),
            license: license.into(),
            texts: texts
                .iter()
                .map(|(file, text)| (file.to_string(), tidy(text)))
                .collect(),
        }
    }

    #[test]
    fn a_text_many_crates_share_is_written_once() {
        let crates = [
            krate("a", "MIT", &[("LICENSE", "MIT text\r\n")]),
            krate(
                "b",
                "MIT OR Apache-2.0",
                &[("LICENSE-APACHE", "Apache"), ("LICENSE-MIT", "MIT text  ")],
            ),
            krate("c", "Apache-2.0", &[("LICENSE", "Apache\n\n")]),
        ];
        assert_eq!(
            shared_texts(&crates),
            [
                (
                    "MIT text\n".to_string(),
                    vec!["a 1.0.0".to_string(), "b 1.0.0".to_string()]
                ),
                (
                    "Apache\n".to_string(),
                    vec!["b 1.0.0".to_string(), "c 1.0.0".to_string()]
                ),
            ]
        );
    }

    #[test]
    fn the_file_lists_every_crate_and_each_text_once() {
        let crates = [
            krate("a", "MIT", &[("LICENSE", "MIT text")]),
            krate("b", "MIT", &[("LICENSE", "MIT text")]),
            krate("c", "Zlib", &[]),
        ];
        let sections = [Section {
            title: "Tabler Icons".into(),
            body: "MIT License\nCopyright".into(),
        }];
        let text = render(&sections, &crates);
        assert!(text.starts_with(&format!("Third-party notices for {APP_NAME} {VERSION}")));
        assert!(text.contains("Tabler Icons\n"));
        assert!(text.contains("a 1.0.0: MIT\nb 1.0.0: MIT\nc 1.0.0: Zlib\n"));
        assert_eq!(text.matches("MIT text").count(), 1);
        assert!(text.contains("For: a 1.0.0, b 1.0.0\n"));
        assert!(text.contains("c 1.0.0 (Zlib)"));
        assert!(text.contains("3 crates go into"));
    }

    #[test]
    fn license_files_are_known_by_their_names() {
        for name in [
            "LICENSE",
            "LICENSE-MIT",
            "license.md",
            "LICENCE",
            "COPYING",
            "NOTICE",
        ] {
            assert!(is_license_file(name), "{name}");
        }
        for name in ["README.md", "Cargo.toml", "src"] {
            assert!(!is_license_file(name), "{name}");
        }
    }

    fn metadata_fixture() -> Value {
        let pkg = |id: &str, name: &str| {
            json!({
                "id": id, "name": name, "version": "1.0.0", "license": "MIT",
                "license_file": null, "manifest_path": format!("/r/{name}/Cargo.toml"),
            })
        };
        let dep = |pkg: &str, kind: Value| json!({ "pkg": pkg, "dep_kinds": [{ "kind": kind, "target": null }] });
        json!({
            "workspace_members": ["app", "engine"],
            "packages": [
                pkg("app", "orbit-browser"), pkg("engine", "gpui-cef"),
                pkg("serde", "serde"), pkg("cc", "cc"), pkg("tempfile", "tempfile"),
                pkg("libc", "libc"), pkg("unused", "unused"),
            ],
            "resolve": { "nodes": [
                { "id": "app", "deps": [
                    dep("engine", Value::Null), dep("serde", Value::Null),
                    dep("cc", json!("build")), dep("tempfile", json!("dev")),
                ] },
                { "id": "engine", "deps": [dep("libc", Value::Null), dep("serde", Value::Null)] },
                { "id": "cc", "deps": [dep("unused", Value::Null)] },
                { "id": "serde", "deps": [] }, { "id": "libc", "deps": [] },
            ] },
        })
    }

    #[test]
    fn only_normal_dependencies_of_the_app_ship_and_not_our_own_crates() {
        let names: Vec<String> = shipped(&metadata_fixture(), "orbit-browser")
            .unwrap()
            .into_iter()
            .map(|package| package.name)
            .collect();
        assert_eq!(names, ["libc", "serde"]);
    }

    #[test]
    fn a_package_is_read_from_its_own_folder() {
        let packages = shipped(&metadata_fixture(), "orbit-browser").unwrap();
        assert_eq!(packages[0].dir, Path::new("/r/libc"));
        assert_eq!(packages[0].license, "MIT");
    }

    #[test]
    fn a_crates_license_files_are_read_and_nothing_else() {
        let dir = crate::test_dir("notices_crate");
        fs::write(dir.join("LICENSE-MIT"), "MIT\r\n").unwrap();
        fs::write(dir.join("COPYING"), "Copying").unwrap();
        fs::write(dir.join("README.md"), "Readme").unwrap();
        fs::create_dir_all(dir.join("LICENSES")).unwrap();
        let read = read_crate(&Package {
            name: "x".into(),
            version: "0.1.0".into(),
            license: String::new(),
            dir: dir.clone(),
            license_file: Some(dir.join("COPYING")),
        })
        .unwrap();
        assert_eq!(
            read.texts,
            [
                ("COPYING".to_string(), "Copying\n".to_string()),
                ("LICENSE-MIT".to_string(), "MIT\n".to_string())
            ]
        );
        assert_eq!(read.license, "see its license file");
    }

    #[test]
    fn the_browser_opens_the_files_by_these_names() {
        let pages = include_str!("../../app/src/browser/pages.rs");
        assert!(pages.contains(&format!("\"{NOTICES}\"")));
        assert!(pages.contains(&format!("\"{CREDITS}\"")));
    }

    #[test]
    fn the_fixed_sections_are_all_there() {
        let root = crate::workspace_root();
        let dir = crate::test_dir("notices_sections");
        let sections = sections(
            &root,
            &dir,
            Some(&root.join("licenses/gpui-cef/LICENSE-MIT")),
        )
        .unwrap();
        let titles: Vec<&str> = sections
            .iter()
            .map(|section| section.title.as_str())
            .collect();
        assert_eq!(titles.len(), 5, "{titles:?}");
        assert!(sections[0].body.contains("gpui-cef contributors"));
        assert!(sections[1].body.contains("LGPL-2.1"));
        assert!(sections[1].body.contains("stock CEF"));
    }

    #[test]
    fn a_codec_builds_commit_and_patches_are_named() {
        let framework = crate::test_dir("notices_cef");
        fs::create_dir_all(framework.join("Resources")).unwrap();
        fs::write(
            framework.join("Resources").join(cef_kind::MARKER),
            r#"{"cef_version": "158.0.6", "cef_commit": "abc123", "proprietary_codecs": true, "patches": ["a.patch"]}"#,
        )
        .unwrap();
        let said = cef_build(&framework);
        assert!(said.contains("158.0.6") && said.contains("abc123") && said.contains("a.patch"));
    }
}
