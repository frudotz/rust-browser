//! What cef-rs's Info.plist leaves out or fills in with the executable's name.

use std::path::Path;

use anyhow::Context;
use plist::{Dictionary, Value};

use crate::{updates::UpdateConfig, IDENTIFIER};

/// What macOS shows when a site first asks for the device. Pages only reach
/// it after Orbit's own prompt, so this says who decides.
const USAGE_DESCRIPTIONS: &[(&str, &str)] = &[
    (
        "NSCameraUsageDescription",
        "Websites you allow, such as video calls, can use your camera.",
    ),
    (
        "NSMicrophoneUsageDescription",
        "Websites you allow, such as video calls, can use your microphone.",
    ),
    (
        "NSLocationWhenInUseUsageDescription",
        "Websites you allow can ask for your location.",
    ),
    (
        "NSBluetoothAlwaysUsageDescription",
        "Websites you allow can use security keys and other Bluetooth devices.",
    ),
    (
        "NSWebBrowserPublicKeyCredentialUsageDescription",
        "Websites can ask you to sign in with a passkey.",
    ),
];

struct UrlType {
    name: &'static str,
    schemes: &'static [&'static str],
}

/// macOS lists an app as a possible default browser when it claims these.
const URL_TYPES: &[UrlType] = &[UrlType {
    name: "Web site URL",
    schemes: &["http", "https"],
}];

struct DocumentType {
    name: &'static str,
    rank: &'static str,
    content_types: &'static [&'static str],
}

/// Web pages rank Default, so Orbit can be picked to open them. The rest is
/// Alternate: Orbit can show a PDF, but should not take it from Preview.
const DOCUMENT_TYPES: &[DocumentType] = &[
    DocumentType {
        name: "HTML document",
        rank: "Default",
        content_types: &["public.html"],
    },
    DocumentType {
        name: "XHTML document",
        rank: "Default",
        content_types: &["public.xhtml"],
    },
    DocumentType {
        name: "Web archive",
        rank: "Alternate",
        content_types: &["org.ietf.mhtml"],
    },
    DocumentType {
        name: "PDF document",
        rank: "Alternate",
        content_types: &["com.adobe.pdf"],
    },
    DocumentType {
        name: "SVG image",
        rank: "Alternate",
        content_types: &["public.svg-image"],
    },
    DocumentType {
        name: "Image",
        rank: "Alternate",
        content_types: &[
            "public.png",
            "public.jpeg",
            "com.compuserve.gif",
            "org.webmproject.webp",
        ],
    },
    DocumentType {
        name: "Text",
        rank: "Alternate",
        content_types: &["public.plain-text"],
    },
];

/// cef-rs says 11.0, but CEF's 8127 branch deploys to macOS 13 and later.
pub const MINIMUM_SYSTEM_VERSION: &str = "13.0";

/// Each helper's identifier, by the suffix of its name. cef-rs gives them all
/// the main app's, and two signed bundles should not share an identity.
/// These are the suffixes Chromium uses.
const HELPER_IDENTIFIERS: &[(&str, &str)] = &[
    ("Helper (Renderer)", "helper.renderer"),
    ("Helper (GPU)", "helper.gpu"),
    ("Helper (Plugin)", "helper.plugin"),
    ("Helper (Alerts)", "helper.alerts"),
    ("Helper", "helper"),
];

fn strings(values: &[&str]) -> Value {
    Value::Array(values.iter().map(|value| (*value).into()).collect())
}

fn url_types() -> Value {
    let types = URL_TYPES.iter().map(|url_type| {
        let mut entry = Dictionary::new();
        entry.insert("CFBundleURLName".into(), url_type.name.into());
        entry.insert("CFBundleTypeRole".into(), "Viewer".into());
        entry.insert("CFBundleURLSchemes".into(), strings(url_type.schemes));
        Value::Dictionary(entry)
    });
    Value::Array(types.collect())
}

fn document_types() -> Value {
    let types = DOCUMENT_TYPES.iter().map(|document| {
        let mut entry = Dictionary::new();
        entry.insert("CFBundleTypeName".into(), document.name.into());
        entry.insert("CFBundleTypeRole".into(), "Viewer".into());
        entry.insert("LSHandlerRank".into(), document.rank.into());
        entry.insert("LSItemContentTypes".into(), strings(document.content_types));
        Value::Dictionary(entry)
    });
    Value::Array(types.collect())
}

/// Whether the binary inside was compiled for a Developer ID signature, which
/// is what turns on the Keychain and the updater.
const SIGNED_BUILD_KEY: &str = "OrbitSignedBuild";

/// The keys of the main app's Info.plist that Orbit decides itself.
fn entries(signed: bool, updates: Option<&UpdateConfig>) -> Vec<(String, Value)> {
    let mut entries: Vec<(String, Value)> = USAGE_DESCRIPTIONS
        .iter()
        .map(|(key, text)| ((*key).into(), (*text).into()))
        .collect();
    entries.push((SIGNED_BUILD_KEY.into(), signed.into()));
    entries.push(("CFBundleURLTypes".into(), url_types()));
    entries.push(("CFBundleDocumentTypes".into(), document_types()));
    entries.push((
        "LSMinimumSystemVersion".into(),
        MINIMUM_SYSTEM_VERSION.into(),
    ));
    if let Some(updates) = updates {
        entries.extend(updates.info_plist_entries());
    }
    entries
}

fn edit(plist: &Path, change: impl FnOnce(&mut Dictionary)) -> anyhow::Result<()> {
    let mut value = Value::from_file(plist).with_context(|| plist.display().to_string())?;
    let dictionary = value
        .as_dictionary_mut()
        .with_context(|| format!("{} is not a dictionary", plist.display()))?;
    change(dictionary);
    value.to_file_xml(plist)?;
    Ok(())
}

pub fn apply(app: &Path, signed: bool, updates: Option<&UpdateConfig>) -> anyhow::Result<()> {
    edit(&app.join("Contents/Info.plist"), |dictionary| {
        for (key, value) in entries(signed, updates) {
            dictionary.insert(key, value);
        }
    })
}

/// Refuses to give a bundle a signature its binary was not built for: the
/// Keychain and the updater are fixed at compile time, and nothing else would
/// show that they disagree.
pub fn check_signature_kind(app: &Path, developer_id: bool) -> anyhow::Result<()> {
    let plist = app.join("Contents/Info.plist");
    let value = Value::from_file(&plist).with_context(|| plist.display().to_string())?;
    let built_signed = value
        .as_dictionary()
        .and_then(|dictionary| dictionary.get(SIGNED_BUILD_KEY))
        .and_then(Value::as_boolean)
        .unwrap_or(false);
    match (built_signed, developer_id) {
        (false, true) => anyhow::bail!(
            "{} was not built to be signed; run `cargo run -p xtask -- release --signed`",
            app.display()
        ),
        (true, false) => anyhow::bail!(
            "{} was built for a Developer ID and would use the real Keychain unsigned",
            app.display()
        ),
        _ => Ok(()),
    }
}

fn helper_identifier(bundle_stem: &str) -> Option<String> {
    let (_, suffix) = HELPER_IDENTIFIERS
        .iter()
        .find(|(name, _)| bundle_stem.ends_with(name))?;
    Some(format!("{IDENTIFIER}.{suffix}"))
}

/// Gives every helper bundle its own identifier.
pub fn name_helpers(app: &Path) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(app.join("Contents/Frameworks"))? {
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "app") {
            continue;
        }
        let stem = path.file_stem().unwrap_or_default().to_string_lossy();
        let Some(identifier) = helper_identifier(&stem) else {
            continue;
        };
        edit(&path.join("Contents/Info.plist"), |dictionary| {
            dictionary.insert("CFBundleIdentifier".into(), identifier.into());
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_plist(path: &Path, identifier: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut dictionary = Dictionary::new();
        dictionary.insert("CFBundleIdentifier".into(), identifier.into());
        dictionary.insert("NSCameraUsageDescription".into(), "orbit-browser".into());
        dictionary.insert("LSMinimumSystemVersion".into(), "11.0".into());
        Value::Dictionary(dictionary).to_file_xml(path).unwrap();
    }

    fn read(path: &Path) -> Dictionary {
        Value::from_file(path).unwrap().into_dictionary().unwrap()
    }

    fn schemes(plist: &Dictionary) -> Vec<&str> {
        plist["CFBundleURLTypes"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap()["CFBundleURLSchemes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|scheme| scheme.as_string().unwrap())
            .collect()
    }

    #[test]
    fn a_signature_has_to_match_what_the_bundle_was_built_for() {
        let dir = crate::test_dir("info_plist_kind");
        let path = dir.join("Contents/Info.plist");
        write_plist(&path, IDENTIFIER);
        assert!(check_signature_kind(&dir, true).is_err());
        assert!(check_signature_kind(&dir, false).is_ok());
        apply(&dir, true, None).unwrap();
        assert!(check_signature_kind(&dir, true).is_ok());
        assert!(check_signature_kind(&dir, false).is_err());
        apply(&dir, false, None).unwrap();
        assert!(check_signature_kind(&dir, true).is_err());
    }

    #[test]
    fn the_bundle_claims_the_web_so_macos_offers_it_as_default_browser() {
        let dir = crate::test_dir("info_plist_web");
        let path = dir.join("Contents/Info.plist");
        write_plist(&path, IDENTIFIER);
        apply(&dir, false, None).unwrap();
        let plist = read(&path);

        assert_eq!(schemes(&plist), ["http", "https"]);
        let documents = plist["CFBundleDocumentTypes"].as_array().unwrap();
        let of = |content_type: &str| {
            documents
                .iter()
                .map(|document| document.as_dictionary().unwrap())
                .find(|document| {
                    document["LSItemContentTypes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|item| item.as_string() == Some(content_type))
                })
                .unwrap_or_else(|| panic!("{content_type} is not claimed"))
        };
        assert_eq!(
            of("public.html")["LSHandlerRank"].as_string(),
            Some("Default")
        );
        assert_eq!(
            of("public.xhtml")["LSHandlerRank"].as_string(),
            Some("Default")
        );
        assert_eq!(
            of("com.adobe.pdf")["LSHandlerRank"].as_string(),
            Some("Alternate")
        );
    }

    #[test]
    fn usage_descriptions_replace_the_executable_name() {
        let dir = crate::test_dir("info_plist_usage");
        let path = dir.join("Contents/Info.plist");
        write_plist(&path, IDENTIFIER);
        apply(&dir, false, None).unwrap();
        let plist = read(&path);

        for key in [
            "NSCameraUsageDescription",
            "NSMicrophoneUsageDescription",
            "NSLocationWhenInUseUsageDescription",
        ] {
            let text = plist[key].as_string().unwrap();
            assert!(text.contains("Websites"), "{key}: {text}");
        }
        assert_eq!(plist["LSMinimumSystemVersion"].as_string(), Some("13.0"));
        assert_eq!(plist["CFBundleIdentifier"].as_string(), Some(IDENTIFIER));
    }

    #[test]
    fn without_a_config_no_updater_keys_are_written() {
        assert!(!entries(false, None)
            .iter()
            .any(|(key, _)| key.starts_with("SU")));
    }

    #[test]
    fn every_helper_kind_gets_its_own_identifier() {
        let names = [
            "orbit-browser Helper",
            "orbit-browser Helper (GPU)",
            "orbit-browser Helper (Renderer)",
            "orbit-browser Helper (Plugin)",
            "orbit-browser Helper (Alerts)",
        ];
        let mut identifiers: Vec<String> = names
            .iter()
            .map(|name| helper_identifier(name).unwrap())
            .collect();
        assert_eq!(identifiers[0], "com.browsewithorbit.app.helper");
        assert_eq!(identifiers[1], "com.browsewithorbit.app.helper.gpu");
        identifiers.sort();
        identifiers.dedup();
        assert_eq!(identifiers.len(), names.len());
    }

    #[test]
    fn naming_helpers_leaves_other_bundles_alone() {
        let dir = crate::test_dir("info_plist_helpers");
        let helper = dir.join("Contents/Frameworks/orbit-browser Helper (GPU).app");
        write_plist(&helper.join("Contents/Info.plist"), IDENTIFIER);
        let framework = dir.join("Contents/Frameworks/Sparkle.framework");
        fs::create_dir_all(&framework).unwrap();

        name_helpers(&dir).unwrap();

        assert_eq!(
            read(&helper.join("Contents/Info.plist"))["CFBundleIdentifier"].as_string(),
            Some("com.browsewithorbit.app.helper.gpu")
        );
    }
}
