//! Signing a bundle inside-out: every library and nested executable, then the
//! bundle around it, and the app last. `codesign --deep` is not used, it
//! cannot give each helper kind its own entitlements.
//!
//! The entitlements are CEF's documented starting point, see docs/release.md
//! for why they stop there.

use std::{
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};
use plist::Value;

use crate::releases::Version;

pub const IDENTITY_VAR: &str = "ORBIT_SIGN_IDENTITY";

#[derive(Debug, PartialEq)]
pub enum Signer {
    DeveloperId(String),
    /// No identity at all. Enough to run on this Mac, and the way a dev or
    /// unsigned release stays usable without an Apple account.
    AdHoc,
}

pub fn signer(ad_hoc: bool, identity: Option<String>) -> anyhow::Result<Signer> {
    if ad_hoc {
        return Ok(Signer::AdHoc);
    }
    match identity {
        Some(identity) => Ok(Signer::DeveloperId(identity)),
        None => bail!(
            "{IDENTITY_VAR} is not set. Set it to your Developer ID Application identity, \
             which `security find-identity -v -p codesigning` lists, or sign with --ad-hoc \
             to run on this Mac only. docs/release.md has the steps."
        ),
    }
}

/// Fails unless the Keychain has exactly one valid signing identity that
/// `identity` picks. codesign takes a name as a substring of the
/// certificate's name, so two certificates of the same name, as a renewal
/// leaves, make it refuse to sign; a SHA-1 hash picks one of them.
pub fn check_identity(find_identity: &str, identity: &str) -> anyhow::Result<()> {
    let is_hash = identity.len() == 40 && identity.chars().all(|c| c.is_ascii_hexdigit());
    let matches: Vec<(&str, &str)> = identities(find_identity)
        .into_iter()
        .filter(|(hash, name)| {
            if is_hash {
                hash.eq_ignore_ascii_case(identity)
            } else {
                name.contains(identity)
            }
        })
        .collect();
    match matches.as_slice() {
        [_] => Ok(()),
        [] => bail!(
            "{IDENTITY_VAR} is {identity:?}, which no valid signing identity in the Keychain \
             matches. `security find-identity -v -p codesigning` lists them; an expired or \
             revoked certificate is not listed."
        ),
        several => bail!(
            "{IDENTITY_VAR} is {identity:?}, which {} signing identities in the Keychain \
             match, and codesign refuses to choose. Delete the old certificate in Keychain \
             Access, or set {IDENTITY_VAR} to the SHA-1 of the one to use:\n  {}",
            several.len(),
            several
                .iter()
                .map(|(hash, name)| format!("{hash} {name}"))
                .collect::<Vec<_>>()
                .join("\n  ")
        ),
    }
}

/// The hash and name of each identity `security find-identity` lists, from
/// lines like `  1) 0123…CDEF "Developer ID Application: Name (TEAM)"`.
fn identities(find_identity: &str) -> Vec<(&str, &str)> {
    find_identity
        .lines()
        .filter_map(|line| {
            let (number, rest) = line.trim().split_once(") ")?;
            number.parse::<u32>().ok()?;
            let (hash, name) = rest.split_once(' ')?;
            let name = name.trim().strip_prefix('"')?;
            Some((hash, &name[..name.rfind('"')?]))
        })
        .collect()
}

/// Runs `security find-identity` and checks `identity` against it.
pub fn check_identity_in_keychain(identity: &str) -> anyhow::Result<()> {
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .context("could not run security find-identity")?;
    anyhow::ensure!(
        output.status.success(),
        "security find-identity failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    check_identity(&String::from_utf8_lossy(&output.stdout), identity)
}

/// Every Mach-O file in a bundle, main executables included, each once.
fn mach_o_files(dir: &Path, found: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            mach_o_files(&entry.path(), found)?;
        } else if is_mach_o(&entry.path())? {
            found.push(entry.path());
        }
    }
    Ok(())
}

/// The highest minimum macOS in `vtool -show-build` output, over every
/// architecture: `minos` of LC_BUILD_VERSION, or `version` of the older
/// LC_VERSION_MIN_MACOSX. None when neither is there.
pub fn minimum_os(show_build: &str) -> Option<Version> {
    let mut command = "";
    let mut found = Vec::new();
    for line in show_build.lines() {
        let Some((key, value)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let value = value.trim();
        match (key, command) {
            ("cmd", _) => command = value,
            ("minos", "LC_BUILD_VERSION") | ("version", "LC_VERSION_MIN_MACOSX") => {
                found.extend(Version::parse(value).ok());
            }
            _ => {}
        }
    }
    found.into_iter().max()
}

/// Fails, naming the file, if any code in the bundle asks for a newer macOS
/// than the Info.plist promises: macOS would start the app and then fail to
/// load that library or helper.
pub fn check_minimum_os(app: &Path, promised: &str) -> anyhow::Result<()> {
    let promised = Version::parse(promised)?;
    let mut files = Vec::new();
    mach_o_files(app, &mut files)?;
    for file in files {
        let output = Command::new("xcrun")
            .args(["vtool", "-show-build"])
            .arg(&file)
            .output()
            .context("could not run vtool")?;
        anyhow::ensure!(
            output.status.success(),
            "vtool could not read {}: {}",
            file.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        match minimum_os(&String::from_utf8_lossy(&output.stdout)) {
            Some(minimum) if minimum > promised => bail!(
                "{} needs macOS {minimum}, but the app says it runs on {promised} \
                 (MINIMUM_SYSTEM_VERSION in xtask/src/info_plist.rs)",
                file.display()
            ),
            Some(_) => {}
            None => eprintln!("warning: {} names no minimum macOS", file.display()),
        }
    }
    Ok(())
}

/// What a piece of code gets to do, which depends on the process it becomes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    /// Libraries and everything else that runs with no extra rights.
    Plain,
    App,
    Renderer,
    Gpu,
    /// The generic, Alerts and Plugin helpers.
    Helper,
}

impl Role {
    fn entitlements(self) -> Option<&'static str> {
        match self {
            Role::Plain => None,
            Role::App => Some("app.entitlements"),
            Role::Renderer => Some("renderer.entitlements"),
            Role::Gpu => Some("gpu.entitlements"),
            Role::Helper => Some("helper.entitlements"),
        }
    }

    fn of_bundle(name: &str) -> Role {
        if name.ends_with(" Helper (Renderer).app") {
            Role::Renderer
        } else if name.ends_with(" Helper (GPU).app") {
            Role::Gpu
        } else if name.contains(" Helper") && name.ends_with(".app") {
            Role::Helper
        } else {
            Role::Plain
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Step {
    pub path: PathBuf,
    pub role: Role,
}

const BUNDLE_EXTENSIONS: &[&str] = &["app", "framework", "xpc", "appex", "bundle", "plugin"];

fn is_bundle(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| BUNDLE_EXTENSIONS.contains(&extension))
}

fn is_mach_o(path: &Path) -> anyhow::Result<bool> {
    const MAGICS: [[u8; 4]; 6] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
        // A universal binary.
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
    ];
    let mut magic = [0; 4];
    let read = fs::File::open(path)?.read(&mut magic)?;
    Ok(read == 4 && MAGICS.contains(&magic))
}

/// The file a bundle's own signature already covers.
fn main_executable(bundle: &Path) -> Option<OsString> {
    let plist = bundle.join("Contents/Info.plist");
    let named = Value::from_file(plist).ok().and_then(|plist| {
        Some(OsString::from(
            plist
                .as_dictionary()?
                .get("CFBundleExecutable")?
                .as_string()?,
        ))
    });
    named.or_else(|| bundle.file_stem().map(OsString::from))
}

fn walk(
    dir: &Path,
    bundle_executable: Option<&OsString>,
    steps: &mut Vec<Step>,
) -> anyhow::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type()?;
        // Versioned frameworks link to their own contents. Those are reached
        // through the real path, once.
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            if is_bundle(&path) {
                walk(&path, main_executable(&path).as_ref(), steps)?;
                let name = entry.file_name();
                steps.push(Step {
                    role: Role::of_bundle(&name.to_string_lossy()),
                    path,
                });
            } else {
                walk(&path, bundle_executable, steps)?;
            }
        } else if Some(&entry.file_name()) != bundle_executable && is_mach_o(&path)? {
            steps.push(Step {
                path,
                role: Role::Plain,
            });
        }
    }
    Ok(())
}

/// Everything to sign, in order, the app itself last.
pub fn plan(app: &Path) -> anyhow::Result<Vec<Step>> {
    let mut steps = Vec::new();
    walk(
        &app.join("Contents"),
        main_executable(app).as_ref(),
        &mut steps,
    )?;
    steps.push(Step {
        path: app.to_path_buf(),
        role: Role::App,
    });
    Ok(steps)
}

pub fn entitlements_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("entitlements")
}

/// `app_entitlements` replaces the main app's file, for a build with a
/// provisioning profile.
fn codesign_args(
    step: &Step,
    signer: &Signer,
    entitlements: &Path,
    app_entitlements: Option<&Path>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["--force".into(), "--sign".into()];
    match signer {
        Signer::AdHoc => args.push("-".into()),
        Signer::DeveloperId(identity) => {
            args.push(identity.into());
            args.extend(["--timestamp".into(), "--options".into(), "runtime".into()]);
            let file = match (step.role, app_entitlements) {
                (Role::App, Some(file)) => Some(file.to_path_buf()),
                (role, _) => role.entitlements().map(|file| entitlements.join(file)),
            };
            if let Some(file) = file {
                args.push("--entitlements".into());
                args.push(file.into());
            }
        }
    }
    args.push(step.path.clone().into());
    args
}

pub fn sign(app: &Path, signer: &Signer, app_entitlements: Option<&Path>) -> anyhow::Result<()> {
    let entitlements = entitlements_dir();
    for step in plan(app)? {
        let status = Command::new("codesign")
            .args(codesign_args(
                &step,
                signer,
                &entitlements,
                app_entitlements,
            ))
            .status()
            .context("could not run codesign")?;
        anyhow::ensure!(status.success(), "could not sign {}", step.path.display());
    }
    let status = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=2"])
        .arg(app)
        .status()
        .context("could not run codesign")?;
    anyhow::ensure!(status.success(), "{} does not verify", app.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACH_O: [u8; 8] = [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0];

    fn file(path: PathBuf, contents: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn helper(app: &Path, name: &str) {
        let bundle = app.join(format!("Contents/Frameworks/{name}.app"));
        file(bundle.join(format!("Contents/MacOS/{name}")), &MACH_O);
        file(bundle.join("Contents/Info.plist"), b"not a plist here");
    }

    fn fake_app(name: &str) -> PathBuf {
        use std::os::unix::fs::symlink;

        let app = crate::test_dir(name).join("Orbit Browser.app");
        let mut info = plist::Dictionary::new();
        info.insert("CFBundleExecutable".into(), "orbit-browser".into());
        fs::create_dir_all(app.join("Contents")).unwrap();
        Value::Dictionary(info)
            .to_file_xml(app.join("Contents/Info.plist"))
            .unwrap();
        file(app.join("Contents/MacOS/orbit-browser"), &MACH_O);
        file(app.join("Contents/MacOS/orbit"), &MACH_O);
        file(app.join("Contents/Resources/orbit-browser.icns"), b"icon");

        let cef = app.join("Contents/Frameworks/Chromium Embedded Framework.framework");
        let payload = cef.join("Versions/A");
        file(payload.join("Chromium Embedded Framework"), &MACH_O);
        file(payload.join("Libraries/libEGL.dylib"), &MACH_O);
        file(payload.join("Libraries/vk_swiftshader_icd.json"), b"{}");
        file(payload.join("Resources/en.lproj/locale.pak"), b"strings");
        symlink("A", cef.join("Versions/Current")).unwrap();
        symlink("Versions/A/Libraries", cef.join("Libraries")).unwrap();

        let sparkle = app.join("Contents/Frameworks/Sparkle.framework");
        let payload = sparkle.join("Versions/B");
        file(payload.join("Sparkle"), &MACH_O);
        file(payload.join("Autoupdate"), &MACH_O);
        file(payload.join("Updater.app/Contents/MacOS/Updater"), &MACH_O);
        symlink("B", sparkle.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Autoupdate", sparkle.join("Autoupdate")).unwrap();

        for name in ["GPU", "Renderer", "Plugin", "Alerts"] {
            helper(&app, &format!("orbit-browser Helper ({name})"));
        }
        helper(&app, "orbit-browser Helper");
        app
    }

    fn relative(app: &Path, steps: &[Step]) -> Vec<String> {
        steps
            .iter()
            .map(|step| {
                step.path
                    .strip_prefix(app)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    #[test]
    fn nested_code_comes_before_what_contains_it() {
        let app = fake_app("sign_order");
        let steps = plan(&app).unwrap();
        let order = relative(&app, &steps);
        let position = |suffix: &str| {
            order
                .iter()
                .position(|path| path.ends_with(suffix))
                .unwrap_or_else(|| panic!("{suffix} is not in {order:?}"))
        };
        assert!(position("libEGL.dylib") < position("Chromium Embedded Framework.framework"));
        assert!(position("Versions/B/Autoupdate") < position("Sparkle.framework"));
        assert!(position("Updater.app") < position("Sparkle.framework"));
        assert_eq!(steps.last().unwrap().role, Role::App);
        assert_eq!(steps.last().unwrap().path, app);
    }

    #[test]
    fn every_piece_of_code_is_signed_once_and_nothing_else_is() {
        let app = fake_app("sign_once");
        let order = relative(&app, &plan(&app).unwrap());
        let mut unique = order.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), order.len(), "{order:?}");

        // Links, resources, and executables their bundle's signature covers.
        for path in &order {
            assert!(!path.contains("Libraries/vk_swiftshader_icd"), "{path}");
            assert!(!path.contains("Versions/Current"), "{path}");
            assert!(!path.ends_with("MacOS/orbit-browser"), "{path}");
            assert!(!path.ends_with("MacOS/Updater"), "{path}");
            assert!(
                !path.ends_with("Versions/A/Chromium Embedded Framework"),
                "{path}"
            );
            assert!(!path.ends_with(".icns"), "{path}");
        }
        // `orbit` beside the main executable is code of its own.
        assert!(
            order.iter().any(|path| path == "Contents/MacOS/orbit"),
            "{order:?}"
        );
        assert_eq!(order.len(), 12, "{order:?}");
    }

    #[test]
    fn each_helper_kind_gets_its_entitlements() {
        let app = fake_app("sign_roles");
        let steps = plan(&app).unwrap();
        let role = |suffix: &str| {
            steps
                .iter()
                .find(|step| step.path.to_string_lossy().ends_with(suffix))
                .unwrap()
                .role
        };
        assert_eq!(role("Helper (Renderer).app"), Role::Renderer);
        assert_eq!(role("Helper (GPU).app"), Role::Gpu);
        assert_eq!(role("Helper (Plugin).app"), Role::Helper);
        assert_eq!(role("Helper (Alerts).app"), Role::Helper);
        assert_eq!(role("orbit-browser Helper.app"), Role::Helper);
        assert_eq!(role("Updater.app"), Role::Plain);
        assert_eq!(role("libEGL.dylib"), Role::Plain);
    }

    #[test]
    fn a_developer_id_signature_uses_the_hardened_runtime() {
        let step = Step {
            path: "X Helper (Renderer).app".into(),
            role: Role::Renderer,
        };
        let signer = Signer::DeveloperId("Developer ID Application: Orbit (TEAM)".into());
        let args = codesign_args(&step, &signer, Path::new("/e"), None);
        assert_eq!(
            args,
            [
                "--force",
                "--sign",
                "Developer ID Application: Orbit (TEAM)",
                "--timestamp",
                "--options",
                "runtime",
                "--entitlements",
                "/e/renderer.entitlements",
                "X Helper (Renderer).app",
            ]
        );
    }

    #[test]
    fn an_ad_hoc_signature_asks_for_no_identity_or_entitlements() {
        let step = Step {
            path: "Orbit.app".into(),
            role: Role::App,
        };
        let args = codesign_args(
            &step,
            &Signer::AdHoc,
            Path::new("/e"),
            Some(Path::new("/p")),
        );
        assert_eq!(args, ["--force", "--sign", "-", "Orbit.app"]);
    }

    #[test]
    fn a_provisioned_build_only_changes_the_main_apps_entitlements() {
        let signer = Signer::DeveloperId("Developer ID Application: Orbit (TEAM)".into());
        let provisioned = Some(Path::new("/p/app-provisioned.entitlements"));
        let entitlements_of = |role| {
            let step = Step {
                path: "X".into(),
                role,
            };
            let args = codesign_args(&step, &signer, Path::new("/e"), provisioned);
            let at = args.iter().position(|arg| arg == "--entitlements")?;
            Some(args[at + 1].clone())
        };
        assert_eq!(
            entitlements_of(Role::App),
            Some("/p/app-provisioned.entitlements".into())
        );
        assert_eq!(
            entitlements_of(Role::Renderer),
            Some("/e/renderer.entitlements".into())
        );
        assert_eq!(entitlements_of(Role::Plain), None);
    }

    const FIND_IDENTITY: &str = r#"  1) 1111111111111111111111111111111111111111 "Apple Development: Me (ABC)"
  2) 2222222222222222222222222222222222222222 "Developer ID Application: Me (TEAM)"
     2 valid identities found
"#;

    #[test]
    fn the_identity_must_be_in_the_keychain_once() {
        assert!(check_identity(FIND_IDENTITY, "Developer ID Application: Me (TEAM)").is_ok());
        let message = check_identity(FIND_IDENTITY, "Developer ID Application: You (X)")
            .unwrap_err()
            .to_string();
        assert!(message.contains("no valid signing identity"), "{message}");
        assert!(check_identity("     0 valid identities found\n", "Developer ID").is_err());
    }

    #[test]
    fn a_renewed_certificate_of_the_same_name_is_named_with_its_hash() {
        let renewed = format!(
            "{FIND_IDENTITY}  3) 3333333333333333333333333333333333333333 \"Developer ID Application: Me (TEAM)\"\n"
        );
        let message = check_identity(&renewed, "Developer ID Application: Me (TEAM)")
            .unwrap_err()
            .to_string();
        assert!(message.contains("2 signing identities"), "{message}");
        assert!(
            message.contains("2222222222222222222222222222222222222222"),
            "{message}"
        );
        assert!(
            message.contains("3333333333333333333333333333333333333333"),
            "{message}"
        );
        // The hash picks one, in either case.
        assert!(check_identity(&renewed, "3333333333333333333333333333333333333333").is_ok());
        assert!(check_identity(&renewed, &"a".repeat(40)).is_err());
    }

    #[test]
    fn the_minimum_os_is_the_highest_over_every_architecture() {
        let universal = "\
/x/libEGL.dylib (architecture x86_64):
Load command 9
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform MACOS
    minos 12.0
      sdk 15.0
   ntools 1
     tool LD
  version 1115.7.3
/x/libEGL.dylib (architecture arm64):
Load command 9
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform MACOS
    minos 13.3
      sdk 15.0
   ntools 1
     tool LD
  version 1115.7.3
";
        assert_eq!(minimum_os(universal), Some(Version::parse("13.3").unwrap()));
        let old = "\
/x/old:
Load command 8
      cmd LC_VERSION_MIN_MACOSX
  cmdsize 16
  version 10.13
      sdk 10.15
";
        assert_eq!(minimum_os(old), Some(Version::parse("10.13").unwrap()));
        assert_eq!(minimum_os("/x/none:\n"), None);
        assert!(
            minimum_os(universal).unwrap()
                > Version::parse(crate::info_plist::MINIMUM_SYSTEM_VERSION).unwrap()
        );
    }

    #[test]
    fn every_mach_o_is_checked_for_its_minimum_os() {
        let app = fake_app("sign_minos");
        let mut files = Vec::new();
        mach_o_files(&app, &mut files).unwrap();
        let names = relative(
            &app,
            &files
                .into_iter()
                .map(|path| Step {
                    path,
                    role: Role::Plain,
                })
                .collect::<Vec<_>>(),
        );
        // Main executables too, which their bundle's signature covers.
        assert!(
            names
                .iter()
                .any(|name| name == "Contents/MacOS/orbit-browser"),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name.ends_with("MacOS/Updater")),
            "{names:?}"
        );
        assert!(
            !names
                .iter()
                .any(|name| name.ends_with(".json") || name.contains("Current")),
            "{names:?}"
        );
    }

    #[test]
    fn a_missing_identity_says_what_to_set() {
        let message = signer(false, None).unwrap_err().to_string();
        assert!(message.contains(IDENTITY_VAR), "{message}");
        assert!(message.contains("docs/release.md"), "{message}");
        assert_eq!(signer(true, None).unwrap(), Signer::AdHoc);
    }

    #[test]
    fn every_role_with_entitlements_has_a_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("entitlements");
        for role in [Role::App, Role::Renderer, Role::Gpu, Role::Helper] {
            let file = dir.join(role.entitlements().unwrap());
            Value::from_file(&file).unwrap_or_else(|error| panic!("{file:?}: {error}"));
        }
    }

    #[test]
    fn the_renderer_can_jit_and_the_app_can_reach_devices() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("entitlements");
        let keys = |file: &str| -> Vec<String> {
            Value::from_file(dir.join(file))
                .unwrap()
                .into_dictionary()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(
            keys("renderer.entitlements"),
            ["com.apple.security.cs.allow-jit"]
        );
        assert_eq!(
            keys("gpu.entitlements"),
            ["com.apple.security.cs.allow-jit"]
        );
        assert!(keys("helper.entitlements").is_empty());
        let app = keys("app.entitlements");
        for key in [
            "device.camera",
            "device.audio-input",
            "personal-information.location",
        ] {
            assert!(app.contains(&format!("com.apple.security.{key}")), "{key}");
        }
    }
}
