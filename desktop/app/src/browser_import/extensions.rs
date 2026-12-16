//! Which of a profile's extensions can come over: those from the Chrome Web
//! Store, which Orbit fetches from there again by their id.
//!
//! Copying an extension's folder would bring a copy that never updates and
//! that Orbit could not check was the publisher's, so only the id comes over.
//! Chromium lists what a profile has under `extensions.settings`, in
//! `Preferences` and, in newer versions, in `Secure Preferences`; both are
//! read and put together. Extensions that came with the browser stay out
//! without a word. Anything else that cannot come gets a note: one loaded
//! unpacked, one from another store, one that was turned off.

use std::path::Path;

use serde_json::{Map, Value};

use super::{clean, read_small};
use crate::extensions::is_extension_id;

/// Where Chromium says an extension came from (`ManifestLocation`).
const UNPACKED: i64 = 4;
const COMPONENT: i64 = 5;
const COMMAND_LINE: i64 = 8;
const EXTERNAL_COMPONENT: i64 = 10;

/// The Web Store's update address, which its extensions carry.
const STORE_UPDATES: &str = "clients2.google.com/service/update2/crx";

/// What a profile's extensions come to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    /// Web Store ids, in a steady order.
    pub ids: Vec<String>,
    /// A sentence for each that stays behind, or for a group of them.
    pub skipped: Vec<String>,
}

/// `extensions.settings` from each file, put together key by key.
fn settings(files: &[Value]) -> Map<String, Value> {
    let mut all: Map<String, Value> = Map::new();
    for file in files {
        let Some(found) = file
            .pointer("/extensions/settings")
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (id, entry) in found {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            let have = all
                .entry(id.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(have) = have.as_object_mut() {
                for (key, value) in entry {
                    have.insert(key.clone(), value.clone());
                }
            }
        }
    }
    all
}

/// A name from a manifest, or nothing if it has none or only a placeholder
/// for a translation.
fn manifest_name(manifest: &Value) -> Option<String> {
    let name = clean(manifest.get("name")?.as_str()?);
    (!name.is_empty() && !name.starts_with("__MSG_")).then_some(name)
}

/// An extension's manifest from its folder, for the profiles whose
/// preferences no longer carry it.
fn folder_manifest(profile: &Path, entry: &Value) -> Option<Value> {
    let relative = entry.get("path")?.as_str()?;
    if relative.contains("..") || relative.starts_with('/') {
        return None;
    }
    let text = read_small(
        &profile
            .join("Extensions")
            .join(relative)
            .join("manifest.json"),
    )?;
    serde_json::from_str(&text).ok()
}

fn is_turned_off(entry: &Value) -> bool {
    let reasons = match entry.get("disable_reasons") {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0) != 0,
        Some(Value::Array(list)) => !list.is_empty(),
        _ => false,
    };
    reasons || entry.get("state").and_then(Value::as_i64) == Some(0)
}

/// Sorts a profile's extensions into those that can come and those that
/// cannot. `profile` is the profile's folder, where manifests are looked for
/// when the preferences have none.
pub fn sort(files: &[Value], profile: &Path) -> Found {
    let mut found = Found::default();
    let mut turned_off = 0;
    for (id, entry) in settings(files) {
        if !is_extension_id(&id) {
            continue;
        }
        let location = entry.get("location").and_then(Value::as_i64).unwrap_or(0);
        let flag = |key: &str| entry.get(key).and_then(Value::as_bool).unwrap_or(false);
        if matches!(location, COMPONENT | EXTERNAL_COMPONENT)
            || flag("was_installed_by_default")
            || flag("was_installed_by_oem")
        {
            continue;
        }
        let manifest = entry
            .get("manifest")
            .filter(|manifest| manifest.is_object())
            .cloned()
            .or_else(|| folder_manifest(profile, &entry));
        // Themes and apps are not extensions Orbit can run.
        if manifest.as_ref().is_some_and(|manifest| {
            manifest.get("theme").is_some() || manifest.get("app").is_some()
        }) {
            continue;
        }
        let name = manifest
            .as_ref()
            .and_then(manifest_name)
            .unwrap_or_else(|| format!("The extension {id}"));
        let update_url = manifest
            .as_ref()
            .and_then(|manifest| manifest.get("update_url"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let from_store = flag("from_webstore") || update_url.contains(STORE_UPDATES);
        if matches!(location, UNPACKED | COMMAND_LINE) {
            found.skipped.push(format!(
                "{name} was loaded from a folder, not the Chrome Web Store, so it stays behind."
            ));
        } else if !from_store {
            found.skipped.push(format!(
                "{name} isn't from the Chrome Web Store, so it stays behind."
            ));
        } else if is_turned_off(&entry) {
            turned_off += 1;
        } else {
            found.ids.push(id);
        }
    }
    match turned_off {
        0 => {}
        1 => found
            .skipped
            .push("1 extension that was turned off stays behind.".into()),
        n => found
            .skipped
            .push(format!("{n} extensions that were turned off stay behind.")),
    }
    found.ids.sort();
    found
}

/// A profile's extensions, from its preferences files.
pub fn read_profile(dir: &Path) -> Found {
    let files: Vec<Value> = ["Preferences", "Secure Preferences"]
        .iter()
        .filter_map(|name| read_small(&dir.join(name)))
        .filter_map(|text| serde_json::from_str(&text).ok())
        .collect();
    sort(&files, dir)
}
