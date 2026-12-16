//! Which space a link from another app opens in, as Arc's Air Traffic Control
//! has it: a site, or part of one, is sent to one space. Everything else
//! opens in the space that is showing.
//!
//! A route's site is a host with or without a path, like `github.com` or
//! `github.com/acme`. A host takes its subdomains with it, and a path takes
//! what is under it. When several match, the longest one decides.

use serde_json::{json, Value};

const MAX_ROUTES: usize = 128;
const MAX_SITE: usize = 512;

/// A site whose links from other apps go to one space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRoute {
    /// A host, lowercase, with or without a path. No scheme, no `www.`.
    pub site: String,
    /// The space's id, which outlasts its name and place.
    pub space: u64,
}

/// The host and path of a web address, the host in lowercase without port,
/// sign-in or `www.`.
fn host_and_path(url: &str) -> Option<(String, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    // Chromium reads a backslash here as a slash: the host ends at either.
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    // `https://github.com@evil.example/` is at evil.example.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = match host.strip_prefix('[') {
        // An IPv6 address keeps its colons.
        Some(_) => host,
        None => host.split(':').next().unwrap_or(host),
    };
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let path = after.split(['?', '#']).next().unwrap_or_default();
    (!host.is_empty()).then_some((host, path))
}

/// What someone typed for a site, as a route keeps it. They may well paste a
/// whole address, so the scheme, `www.`, a query and a trailing slash go.
pub fn site_from(typed: &str) -> Option<String> {
    let typed = typed.trim();
    if typed.is_empty() || typed.len() > MAX_SITE || typed.contains(char::is_whitespace) {
        return None;
    }
    // A scheme is only one at the very start: an address can carry another
    // address in its path, and a site is kept without its scheme.
    let scheme = typed.split_once("://").map(|(scheme, _)| scheme);
    let has_scheme = scheme.is_some_and(|scheme| {
        let part_of_one = |byte: u8| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte);
        !scheme.is_empty() && scheme.bytes().all(part_of_one)
    });
    let address = match has_scheme {
        true => typed.to_string(),
        false => format!("https://{typed}"),
    };
    // Only a host and maybe a port before the path: `javascript:x` and
    // `user@host` are not sites.
    let authority = address.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#', '\\']).next()?;
    let port = authority.split_once(':').map_or("", |(_, port)| port);
    if authority.contains('@') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (host, path) = host_and_path(&address)?;
    let named = host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
    if !named || host.starts_with('.') || host.ends_with('.') || !reads_as_written(path) {
        return None;
    }
    Some(format!("{host}{}", path.trim_end_matches('/')))
}

fn route_from(value: &Value) -> Option<LinkRoute> {
    Some(LinkRoute {
        site: site_from(value.get("site")?.as_str()?)?,
        space: value.get("space")?.as_u64()?,
    })
}

/// Routes from a file or a page. `None` if any of them is not one, so a
/// change that is half wrong is refused whole. A site listed twice keeps the
/// later space.
pub fn routes_from(value: &Value) -> Option<Vec<LinkRoute>> {
    let list = value.as_array().filter(|list| list.len() <= MAX_ROUTES)?;
    let mut routes: Vec<LinkRoute> = Vec::new();
    for route in list.iter().map(route_from) {
        let route = route?;
        routes.retain(|other| other.site != route.site);
        routes.push(route);
    }
    Some(routes)
}

pub fn routes_json(routes: &[LinkRoute]) -> Value {
    let routes = routes
        .iter()
        .map(|route| json!({ "site": route.site, "space": route.space }));
    Value::Array(routes.collect())
}

/// Whether a path goes where it reads. Chromium resolves `..`, spelled out
/// or as `%2e`, and takes a backslash for a slash, so a path with any of
/// those may load something else than it says.
fn reads_as_written(path: &str) -> bool {
    let dots = |part: &str| part == "." || part == "..";
    !path.contains('\\') && !path.to_ascii_lowercase().contains("%2e") && !path.split('/').any(dots)
}

fn covers(site: &str, host: &str, path: &str) -> bool {
    let (site_host, site_path) = match site.find('/') {
        Some(slash) => site.split_at(slash),
        None => (site, ""),
    };
    let host_matches = host == site_host
        || host
            .strip_suffix(site_host)
            .is_some_and(|sub| sub.ends_with('.'));
    // `/acme` covers `/acme/site` and not `/acme-labs`.
    let under_it = || {
        let under = path.strip_prefix(site_path);
        under.is_some_and(|under| under.is_empty() || under.starts_with('/'))
    };
    host_matches && (site_path.is_empty() || (reads_as_written(path) && under_it()))
}

/// The space `url` is routed to, if any route covers it.
pub fn space_for(routes: &[LinkRoute], url: &str) -> Option<u64> {
    let (host, path) = host_and_path(url)?;
    routes
        .iter()
        .filter(|route| covers(&route.site, &host, path))
        .max_by_key(|route| route.site.len())
        .map(|route| route.space)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(list: &[(&str, u64)]) -> Vec<LinkRoute> {
        let route = |(site, space): &(&str, u64)| LinkRoute {
            site: site.to_string(),
            space: *space,
        };
        list.iter().map(route).collect()
    }

    #[test]
    fn a_host_takes_its_subdomains_and_nothing_that_only_ends_like_it() {
        let routes = routes(&[("github.com", 1)]);
        assert_eq!(space_for(&routes, "https://github.com/"), Some(1));
        assert_eq!(space_for(&routes, "https://gist.github.com/a?b#c"), Some(1));
        assert_eq!(space_for(&routes, "https://www.github.com"), Some(1));
        assert_eq!(space_for(&routes, "HTTPS://GitHub.com:443/x"), Some(1));
        assert_eq!(space_for(&routes, "https://notgithub.com/"), None);
        assert_eq!(space_for(&routes, "https://github.com.evil.example/"), None);
        assert_eq!(space_for(&routes, "https://github.com@evil.example/"), None);
    }

    #[test]
    fn a_path_takes_what_is_under_it() {
        let routes = routes(&[("github.com/acme", 2)]);
        assert_eq!(space_for(&routes, "https://github.com/acme"), Some(2));
        assert_eq!(
            space_for(&routes, "https://github.com/acme/site/pulls"),
            Some(2)
        );
        assert_eq!(
            space_for(&routes, "https://github.com/acme?tab=repos"),
            Some(2)
        );
        assert_eq!(space_for(&routes, "https://github.com/acme-labs"), None);
        assert_eq!(space_for(&routes, "https://github.com/"), None);
    }

    #[test]
    fn a_path_that_loads_somewhere_else_is_not_under_the_one_it_names() {
        let routes = routes(&[("github.com/acme", 2), ("evil.example", 9)]);
        for url in [
            "https://github.com/acme/../other",
            "https://github.com/acme/%2E%2e/other",
            "https://github.com/acme/./x",
            "https://github.com/acme\\..\\other",
        ] {
            assert_eq!(space_for(&routes, url), None, "{url}");
        }
        // Chromium loads this from evil.example, so that is whose it is.
        let disguised = "https://evil.example\\.github.com/acme";
        assert_eq!(space_for(&routes, disguised), Some(9));
        // The host alone still decides for a route without a path.
        let whole = super::routes_from(&json!([{ "site": "github.com", "space": 1 }])).unwrap();
        assert_eq!(
            space_for(&whole, "https://github.com/acme/../other"),
            Some(1)
        );
    }

    #[test]
    fn the_longest_match_decides() {
        let routes = routes(&[("github.com", 1), ("github.com/acme", 2), ("com", 3)]);
        assert_eq!(space_for(&routes, "https://github.com/acme/site"), Some(2));
        assert_eq!(space_for(&routes, "https://github.com/else"), Some(1));
        assert_eq!(space_for(&routes, "https://example.com/"), Some(3));
    }

    #[test]
    fn only_web_addresses_are_routed() {
        let routes = routes(&[("example.com", 1)]);
        assert_eq!(space_for(&routes, "file:///example.com/a"), None);
        assert_eq!(space_for(&routes, "example.com"), None);
        assert_eq!(space_for(&routes, ""), None);
    }

    #[test]
    fn a_pasted_address_becomes_a_site() {
        assert_eq!(site_from(" GitHub.com ").as_deref(), Some("github.com"));
        assert_eq!(
            site_from("https://www.github.com/acme/?tab=repos").as_deref(),
            Some("github.com/acme")
        );
        assert_eq!(
            site_from("http://localhost:3000/").as_deref(),
            Some("localhost")
        );
        for bad in [
            "",
            "two words",
            "ftp://example.com",
            "https://",
            ".com",
            "exa mple.com",
            "a_b.com",
            "javascript:x",
            "user@example.com",
            "https://bank.example@evil.example/",
            "github.com/acme/../other",
            "evil.example\\.github.com",
        ] {
            assert_eq!(site_from(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_site_reads_back_as_itself() {
        // Or one such route would cost the whole list at the next launch.
        for typed in [
            "github.com/acme",
            "https://web.archive.org/web/2023/https://example.com/",
            "example.com/login?next=https://other.example/",
            "http://localhost:3000/a//b/",
        ] {
            let site = site_from(typed).unwrap_or_else(|| panic!("{typed}"));
            assert_eq!(site_from(&site).as_deref(), Some(site.as_str()), "{typed}");
        }
        assert_eq!(
            site_from("https://web.archive.org/web/2023/https://example.com/").as_deref(),
            Some("web.archive.org/web/2023/https://example.com")
        );
    }

    #[test]
    fn a_list_with_one_bad_route_is_refused_whole() {
        let good = json!([{ "site": "https://a.example/", "space": 5 }]);
        assert_eq!(routes_from(&good), Some(routes(&[("a.example", 5)])));
        assert_eq!(routes_from(&json!([{ "site": "a.example" }])), None);
        assert_eq!(routes_from(&json!([{ "site": "a b", "space": 1 }])), None);
        assert_eq!(
            routes_from(&json!({ "site": "a.example", "space": 1 })),
            None
        );
    }

    #[test]
    fn a_site_listed_again_moves_to_the_later_space() {
        let twice = json!([
            { "site": "a.example", "space": 1 },
            { "site": "b.example", "space": 1 },
            { "site": "A.example/", "space": 2 },
        ]);
        let expected = routes(&[("b.example", 1), ("a.example", 2)]);
        assert_eq!(routes_from(&twice), Some(expected));
    }

    #[test]
    fn routes_come_back_from_json_unchanged() {
        let routes = routes(&[("github.com/acme", 1_730_000_000_000), ("a.example", 2)]);
        assert_eq!(routes_from(&routes_json(&routes)), Some(routes));
    }
}
