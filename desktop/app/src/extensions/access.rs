//! What an extension may do through the bridge.
//!
//! The shim runs inside the extension, so anything it enforces binds only an
//! extension that agrees to it: one can always post to the host page itself.
//! These checks run in the browser, on what the extension's manifest declared
//! before Orbit touched it. See `SECURITY.md`.

use std::collections::HashSet;

use serde_json::Value;

/// A tab's fields that say where the user is.
const REVEALING: [&str; 4] = ["url", "pendingUrl", "title", "favIconUrl"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Access {
    permissions: Vec<String>,
    hosts: Vec<String>,
}

impl Access {
    pub fn new(permissions: Vec<String>, hosts: Vec<String>) -> Self {
        Self { permissions, hosts }
    }

    pub fn has(&self, permission: &str) -> bool {
        self.permissions.iter().any(|name| name == permission)
    }

    /// Whether it can read a tab's address and title with no help from the
    /// user: Chrome's rule, the `tabs` permission or a host permission.
    pub fn sees(&self, url: &str) -> bool {
        self.has("tabs") || self.hosts.iter().any(|host| host_matches(host, url))
    }

    /// Whether it may take pictures of any tab, which Chrome keeps to
    /// `<all_urls>` itself rather than some list of hosts.
    pub fn captures_everywhere(&self) -> bool {
        self.hosts.iter().any(|host| host == "<all_urls>")
    }
}

/// Whether a URL is under a match pattern like `https://*.example.com/*`.
///
/// Never a local file. Chrome keeps `file://` pages from every extension,
/// whatever its patterns say, until the user turns on "Allow access to file
/// URLs" for that one, and there is no such switch here. So neither
/// `<all_urls>` nor `file:///*` reaches a file's address, a picture of it or
/// a menu on it.
pub fn host_matches(pattern: &str, url: &str) -> bool {
    let Some(target) = Address::parse(url) else {
        return false;
    };
    if target.scheme == "file" {
        return false;
    }
    if pattern == "<all_urls>" {
        return matches!(target.scheme, "http" | "https" | "ftp");
    }
    let Some((scheme, rest)) = pattern.split_once("://") else {
        return false;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    let scheme_matches = if scheme == "*" {
        matches!(target.scheme, "http" | "https")
    } else {
        scheme == target.scheme
    };
    if !scheme_matches {
        return false;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if port != "*" => (host, Some(port)),
        Some((host, _)) => (host, None),
        None => (authority, None),
    };
    if port.is_some_and(|port| Some(port) != target.port) {
        return false;
    }
    let host = host.to_ascii_lowercase();
    let host_matches = if host == "*" {
        true
    } else if let Some(domain) = host.strip_prefix("*.") {
        target.host == domain
            || target
                .host
                .strip_suffix(domain)
                .is_some_and(|sub| sub.ends_with('.'))
    } else {
        host == target.host
    };
    host_matches && glob(path, target.path.trim_start_matches('/'))
}

/// `*` standing for anything, everything else for itself.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<_> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// The parts of a URL a match pattern looks at.
struct Address<'a> {
    scheme: &'a str,
    host: String,
    port: Option<&'a str>,
    path: &'a str,
}

impl<'a> Address<'a> {
    fn parse(url: &'a str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.ends_with(':') => (host, Some(port)),
            _ => (authority, None),
        };
        Some(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }
}

/// What the grant of activeTab is tied to: moving within a site keeps it, and
/// leaving ends it, as in Chrome.
/// What pressing an extension can grant it. Like Chrome, never the browser's
/// own pages or another extension's.
pub fn grantable_origin(url: &str) -> Option<String> {
    matches!(scheme(url), Some("http" | "https"))
        .then(|| origin(url))
        .flatten()
}

pub fn origin(url: &str) -> Option<String> {
    let address = Address::parse(url)?;
    let port = address
        .port
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    Some(format!("{}://{}{port}", address.scheme, address.host))
}

/// The scheme at the start of a URL, if it has one. `page.html?x=a:b` does
/// not: a scheme is letters, digits and `+-.` up to the first colon.
fn scheme(url: &str) -> Option<&str> {
    let (scheme, _) = url.split_once(':')?;
    let shaped = scheme.starts_with(|first: char| first.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    shaped.then_some(scheme)
}

/// A path within an extension, from the root of its folder, kept apart from
/// any query. `None` if it names something else or climbs out.
pub fn own_page(extension: &str, page: &str) -> Option<String> {
    let own = format!("chrome-extension://{extension}/");
    let page = page.strip_prefix(&own).unwrap_or(page);
    if scheme(page).is_some() {
        return None;
    }
    let end = page.find(['?', '#']).unwrap_or(page.len());
    let (path, rest) = page.split_at(end);
    let path = super::clean_path(path.trim_start_matches('/'))?;
    Some(format!("{path}{rest}"))
}

/// What extensions may open: the web, and their own pages. A relative address
/// is one of their own. Everything else (`file:`, `chrome:`, `javascript:`,
/// another extension's pages, Orbit's own) stays out of reach.
pub fn resolve_url(extension: &str, url: &str) -> Result<String, String> {
    let refused = || format!("Cannot open {url}");
    let own = format!("chrome-extension://{extension}/");
    match scheme(url).map(str::to_ascii_lowercase).as_deref() {
        Some("http" | "https") => Ok(url.to_string()),
        Some("about") if url == "about:blank" => Ok(url.to_string()),
        Some("chrome-extension") if url.starts_with(&own) => own_page(extension, url)
            .map(|page| format!("{own}{page}"))
            .ok_or_else(refused),
        Some(_) => Err(refused()),
        None if url.is_empty() => Err(refused()),
        None => own_page(extension, url)
            .map(|page| format!("{own}{page}"))
            .ok_or_else(refused),
    }
}

fn redact(tab: &mut Value) {
    if let Some(tab) = tab.as_object_mut() {
        for key in REVEALING {
            tab.remove(key);
        }
    }
}

/// Whether an extension may read this tab: by its manifest, or because the
/// user pressed it on this very tab.
fn tab_is_visible(access: &Access, granted: &HashSet<i64>, tab: &Value) -> bool {
    tab["id"].as_i64().is_some_and(|id| granted.contains(&id))
        || tab["url"].as_str().is_some_and(|url| access.sees(url))
}

/// A tab as this extension is allowed to see it.
pub fn tab_for(access: &Access, granted: &HashSet<i64>, mut tab: Value) -> Value {
    if !tab_is_visible(access, granted, &tab) {
        redact(&mut tab);
    }
    tab
}

/// A tab event as this extension is allowed to hear it, or `None` if all it
/// said was something the extension may not know.
pub fn event_for(
    name: &str,
    access: &Access,
    granted: &HashSet<i64>,
    args: &Value,
) -> Option<Value> {
    let mut args = args.clone();
    let tab_at = match name {
        "tabs.onCreated" => 0,
        "tabs.onUpdated" => 2,
        _ => return Some(args),
    };
    let visible = tab_is_visible(access, granted, &args[tab_at]);
    if !visible {
        redact(&mut args[tab_at]);
        if name == "tabs.onUpdated" {
            redact(&mut args[1]);
            if args[1].as_object().is_some_and(|change| change.is_empty()) {
                return None;
            }
        }
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn access(permissions: &[&str], hosts: &[&str]) -> Access {
        let list = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
        Access::new(list(permissions), list(hosts))
    }

    #[test]
    fn match_patterns_read_like_chromes() {
        assert!(host_matches("<all_urls>", "https://a.com/x"));
        assert!(!host_matches("<all_urls>", "chrome://settings/"));
        assert!(!host_matches(
            "<all_urls>",
            "chrome-extension://abc/page.html"
        ));
        assert!(host_matches("*://*/*", "http://a.com/"));
        assert!(!host_matches("*://*/*", "file:///etc/passwd"));
        assert!(host_matches("https://*/*", "https://a.com/deep/path?q=1"));
        assert!(!host_matches("https://*/*", "http://a.com/"));
        assert!(host_matches("https://*.a.com/*", "https://a.com/"));
        assert!(host_matches("https://*.a.com/*", "https://b.a.com/"));
        assert!(host_matches("https://a.com/x/*", "https://a.com/x/y"));
        assert!(!host_matches("https://a.com/x/*", "https://a.com/y"));
        assert!(host_matches(
            "http://localhost:8545/",
            "http://localhost:8545/"
        ));
        assert!(!host_matches(
            "http://localhost:8545/",
            "http://localhost:1/"
        ));
    }

    #[test]
    fn no_pattern_reaches_a_local_file() {
        assert!(!host_matches("<all_urls>", "file:///Users/a/notes.txt"));
        assert!(!host_matches("file:///*", "file:///Users/a"));
        assert!(!access(&[], &["<all_urls>"]).sees("file:///Users/a/notes.txt"));
        // The `tabs` permission shows every tab's address, as in Chrome.
        assert!(access(&["tabs"], &[]).sees("file:///Users/a/notes.txt"));
    }

    #[test]
    fn a_lookalike_host_does_not_match() {
        assert!(!host_matches("https://*.a.com/*", "https://evila.com/"));
        assert!(!host_matches(
            "https://*.a.com/*",
            "https://a.com.evil.com/"
        ));
        assert!(!host_matches("https://a.com/*", "https://a.com@evil.com/"));
        assert!(host_matches(
            "https://evil.com/*",
            "https://a.com@evil.com/"
        ));
    }

    #[test]
    fn an_origin_is_the_scheme_host_and_port() {
        assert_eq!(origin("https://a.com/x?y").unwrap(), "https://a.com");
        assert_eq!(origin("http://a.com:8080/").unwrap(), "http://a.com:8080");
        assert_eq!(origin("https://u@a.com/").unwrap(), "https://a.com");
        assert_eq!(origin("about:blank"), None);
    }

    #[test]
    fn a_tab_keeps_its_address_only_for_those_allowed_it() {
        let tab =
            json!({ "id": 1, "url": "https://a.com/secret", "title": "Secret", "active": true });
        let none = HashSet::new();
        let blind = tab_for(&access(&[], &[]), &none, tab.clone());
        assert_eq!(blind, json!({ "id": 1, "active": true }));
        assert_eq!(tab_for(&access(&["tabs"], &[]), &none, tab.clone()), tab);
        let host = access(&[], &["https://a.com/*"]);
        assert_eq!(tab_for(&host, &none, tab.clone()), tab);
        let other = access(&[], &["https://b.com/*"]);
        assert_eq!(tab_for(&other, &none, tab.clone())["url"], Value::Null);
    }

    #[test]
    fn pressing_an_extension_shows_it_that_tab_and_no_other() {
        let granted = HashSet::from([1]);
        let pressed = json!({ "id": 1, "url": "https://a.com/" });
        let other = json!({ "id": 2, "url": "https://b.com/" });
        let active_tab = access(&["activeTab"], &[]);
        assert_eq!(
            tab_for(&active_tab, &granted, pressed.clone())["url"],
            "https://a.com/"
        );
        assert_eq!(tab_for(&active_tab, &granted, other)["url"], Value::Null);
    }

    #[test]
    fn an_extension_with_no_rights_never_hears_where_tabs_go() {
        let none = HashSet::new();
        let blind = access(&[], &[]);
        let change = json!([1, { "url": "https://a.com/" }, { "id": 1, "url": "https://a.com/" }]);
        assert_eq!(event_for("tabs.onUpdated", &blind, &none, &change), None);

        let mixed = json!([1, { "url": "https://a.com/", "pinned": true }, { "id": 1, "url": "https://a.com/" }]);
        assert_eq!(
            event_for("tabs.onUpdated", &blind, &none, &mixed),
            Some(json!([1, { "pinned": true }, { "id": 1 }]))
        );

        let created = json!([{ "id": 1, "url": "https://a.com/" }]);
        assert_eq!(
            event_for("tabs.onCreated", &blind, &none, &created),
            Some(json!([{ "id": 1 }]))
        );
        let seeing = access(&["tabs"], &[]);
        assert_eq!(
            event_for("tabs.onCreated", &seeing, &none, &created),
            Some(created)
        );
        let activated = json!([{ "tabId": 1, "windowId": 2 }]);
        assert_eq!(
            event_for("tabs.onActivated", &blind, &none, &activated),
            Some(activated)
        );
    }

    #[test]
    fn pressing_an_extension_grants_it_only_web_pages() {
        assert_eq!(
            grantable_origin("https://a.example/x").as_deref(),
            Some("https://a.example")
        );
        assert_eq!(
            grantable_origin("chrome-extension://core/orbit/settings.html"),
            None
        );
        assert_eq!(grantable_origin("file:///etc/hosts"), None);
    }

    #[test]
    fn only_all_urls_lets_an_extension_capture_any_tab() {
        assert!(access(&[], &["<all_urls>"]).captures_everywhere());
        assert!(!access(&[], &["https://*/*", "http://*/*"]).captures_everywhere());
    }

    #[test]
    fn extensions_can_only_open_the_web_and_their_own_pages() {
        let resolve = |url| resolve_url("abc", url);
        assert_eq!(resolve("https://a.com/").unwrap(), "https://a.com/");
        assert_eq!(resolve("about:blank").unwrap(), "about:blank");
        assert_eq!(
            resolve("/page.html").unwrap(),
            "chrome-extension://abc/page.html"
        );
        assert_eq!(
            resolve("page.html?x=1").unwrap(),
            "chrome-extension://abc/page.html?x=1"
        );
        assert_eq!(
            resolve("page.html?next=https://a.com/").unwrap(),
            "chrome-extension://abc/page.html?next=https://a.com/"
        );
        assert_eq!(
            resolve("chrome-extension://abc/page.html").unwrap(),
            "chrome-extension://abc/page.html"
        );
        assert!(resolve("chrome-extension://other/page.html").is_err());
        assert!(resolve("chrome-extension://abcd/page.html").is_err());
        assert!(resolve("javascript:alert(1)").is_err());
        assert!(resolve("JavaScript:alert(1)").is_err());
        assert!(resolve("file:///etc/passwd").is_err());
        assert!(resolve("chrome://settings").is_err());
        assert!(resolve("bark://extensions").is_err());
        assert!(resolve("data:text/html,hi").is_err());
        assert!(resolve("view-source:https://a.com/").is_err());
        assert!(resolve("about:config").is_err());
        assert!(resolve("../../../etc/passwd").is_err());
        assert!(resolve("chrome-extension://abc/../../etc/passwd").is_err());
        assert!(resolve("").is_err());
    }

    #[test]
    fn an_extension_page_stays_in_the_extension() {
        assert_eq!(own_page("abc", "popup.html").unwrap(), "popup.html");
        assert_eq!(own_page("abc", "/a/popup.html").unwrap(), "a/popup.html");
        assert_eq!(
            own_page("abc", "chrome-extension://abc/popup.html#x").unwrap(),
            "popup.html#x"
        );
        assert_eq!(own_page("abc", "https://a.com/"), None);
        assert_eq!(own_page("abc", "chrome-extension://other/popup.html"), None);
        assert_eq!(own_page("abc", "../popup.html"), None);
        assert_eq!(own_page("abc", ""), None);
    }
}
