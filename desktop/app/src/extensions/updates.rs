//! Asking the Web Store whether there is anything newer.

use std::cmp::Ordering;

const CHECK_URL: &str =
    "https://clients2.google.com/service/update2/crx?response=updatecheck&prodversion=158.0.0.0&acceptformat=crx3";
/// How many extensions go in one request, which is a URL and so has a limit.
pub const BATCH: usize = 20;

/// The address that asks about `(id, version)` pairs.
pub fn check_url(extensions: &[(String, String)]) -> String {
    let mut url = CHECK_URL.to_string();
    for (id, version) in extensions {
        url.push_str(&format!("&x=id%3D{id}%26v%3D{version}%26uc"));
    }
    url
}

/// Whether a version string could go in that address: digits and dots.
pub fn is_version(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Compares versions part by part: `1.10` is after `1.9`.
pub fn compare(a: &str, b: &str) -> Ordering {
    let numbers = |version: &str| -> Vec<u64> {
        version
            .split(['.', '_'])
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (numbers(a), numbers(b));
    let length = a.len().max(b.len());
    let part = |list: &[u64], at: usize| list.get(at).copied().unwrap_or(0);
    (0..length)
        .map(|at| part(&a, at).cmp(&part(&b, at)))
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// The value of an attribute inside one tag.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!(" {name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(&tag[start..start + end])
}

/// The `(id, version)` of everything with an update, from the Store's answer.
/// The answer is small and fixed in shape, so this reads only the tags it
/// needs, and a server that says something else gets nothing done.
pub fn parse_response(xml: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for app in xml.split("<app ").skip(1) {
        let tag = format!(" {}", app.split('>').next().unwrap_or_default());
        let Some(id) = attribute(&tag, "appid") else {
            continue;
        };
        let Some((_, check)) = app.split_once("<updatecheck ") else {
            continue;
        };
        let check = format!(" {}", check.split('>').next().unwrap_or_default());
        if attribute(&check, "status") != Some("ok") {
            continue;
        }
        if let Some(version) = attribute(&check, "version").filter(|version| is_version(version)) {
            found.push((id.to_string(), version.to_string()));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As the Store answered on 2026-11-01, shortened.
    const ANSWER: &str = r#"<?xml version="1.0" encoding="UTF-8"?><gupdate xmlns="http://www.google.com/update2/response" protocol="2.0" server="prod"><daystart elapsed_days="7244" elapsed_seconds="30590"/><app appid="ddkjiahejlhfcafbddmgiahcphecmpfh" cohort="1::" cohortname="" status="ok"><updatecheck _esbAllowlist="true" codebase="https://clients2.googleusercontent.com/crx/blobs/a.crx" fp="1.67" hash_sha256="67" protected="0" size="9007954" status="ok" version="2026.1026.1812"/></app><app appid="nngceckbapebfimnlniiiahkandclblb" cohort="1::" cohortname="" status="ok"><updatecheck _esbAllowlist="true" status="noupdate"/></app></gupdate>"#;

    #[test]
    fn the_store_says_what_has_an_update() {
        assert_eq!(
            parse_response(ANSWER),
            [(
                "ddkjiahejlhfcafbddmgiahcphecmpfh".to_string(),
                "2026.1026.1812".to_string()
            )]
        );
    }

    #[test]
    fn an_answer_that_is_not_one_means_no_updates() {
        assert!(parse_response("").is_empty());
        assert!(parse_response("<html>sign in</html>").is_empty());
        assert!(parse_response(r#"<app appid="a"><updatecheck status="error"/></app>"#).is_empty());
        assert!(parse_response(
            r#"<app appid="a"><updatecheck status="ok" version="1&x=2"/></app>"#
        )
        .is_empty());
    }

    #[test]
    fn the_address_asks_about_each_extension_and_its_version() {
        assert_eq!(
            check_url(&[("a".into(), "1.2".into()), ("b".into(), "3".into())]),
            format!("{CHECK_URL}&x=id%3Da%26v%3D1.2%26uc&x=id%3Db%26v%3D3%26uc")
        );
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert_eq!(compare("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare("1.9", "1.10"), Ordering::Less);
        assert_eq!(compare("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(
            compare("2026.1026.1812", "2026.1026.1811"),
            Ordering::Greater
        );
        assert_eq!(compare("1.9.0_0", "1.10.0_0"), Ordering::Less);
    }

    #[test]
    fn a_version_is_only_digits_and_dots() {
        assert!(is_version("1.2.3"));
        assert!(!is_version(""));
        assert!(!is_version("1..2"));
        assert!(!is_version("1.2&x=y"));
    }
}
