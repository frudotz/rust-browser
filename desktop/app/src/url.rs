//! Turning what people type into URLs, and URLs into what people read.

/// Strips what nobody needs to read: the scheme, `www.`, a trailing slash.
pub fn display_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest);
    let host = rest
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    // `https://bank.com@evil.example/` is at evil.example.
    let host = match rest {
        Some(_) => host.rsplit('@').next().unwrap_or(host),
        None => host,
    };
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

/// Two-label endings under which each name is a site of its own: country
/// domains like `co.uk`, and hosts that give every customer a name. Not all
/// of the Public Suffix List, only the ones people meet most.
const SHARED_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "ltd.uk",
    "plc.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.nz",
    "org.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "co.kr",
    "or.kr",
    "com.br",
    "net.br",
    "org.br",
    "com.mx",
    "com.ar",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "com.hk",
    "com.sg",
    "com.my",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "com.tr",
    "co.il",
    "com.ua",
    "co.id",
    "com.ph",
    "com.vn",
    "com.pl",
    "com.es",
    "com.pt",
    "co.th",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "appspot.com",
    "blogspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "glitch.me",
    "fly.dev",
    "onrender.com",
    "ngrok.io",
    "ngrok-free.app",
    "replit.app",
    "wixsite.com",
    "squarespace.com",
    "myshopify.com",
];

/// Where the site itself starts in a host as [`display_host`] writes it:
/// `evil.tld` in `accounts.google.com.security-check.evil.tld`, `bbc.co.uk`
/// in `news.bbc.co.uk`. Everything before is names the site gave itself,
/// which say nothing about whose it is. 0 for a host that is all site, an
/// address by number, or a name of one label.
pub fn site_start(host: &str) -> usize {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let name = name.trim_end_matches('.');
    let numeric = name
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()));
    if name.starts_with('[') || numeric {
        return 0;
    }
    let dots: Vec<usize> = name.match_indices('.').map(|(at, _)| at).collect();
    let ending = |labels: usize| {
        let from = dots.len().checked_sub(labels - 1)?;
        let at = if from == 0 { 0 } else { dots[from - 1] + 1 };
        Some(at)
    };
    let suffix = ending(2).map(|at| name[at..].to_ascii_lowercase());
    let labels = if suffix.is_some_and(|suffix| SHARED_SUFFIXES.contains(&suffix.as_str())) {
        3
    } else {
        2
    };
    if dots.len() < labels {
        return 0;
    }
    ending(labels).unwrap_or(0)
}

/// Where the host (with any port) sits in a URL, for drawing it brighter
/// than the rest of the address.
pub fn host_range(url: &str) -> Option<std::ops::Range<usize>> {
    let start = url.find("://")? + 3;
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |len| start + len);
    let start = url[start..end]
        .rfind('@')
        .map_or(start, |at| start + at + 1);
    (end > start).then_some(start..end)
}

/// Turns what someone typed into a URL to load, searching `engine` for anything
/// that is not an address.
///
/// Returns `None` for input that should not navigate at all, so an accidental
/// Enter on an empty address bar does not blank the page.
pub fn normalize_url(input: &str, engine: &SearchEngine) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Already a URL, including file:// and about:blank.
    if trimmed.contains("://") || trimmed.starts_with("about:") {
        return Some(trimmed.to_string());
    }

    if looks_like_a_host(trimmed) {
        // Local development servers almost never speak https.
        let scheme = if is_loopback(trimmed) {
            "http"
        } else {
            "https"
        };
        return Some(format!("{scheme}://{trimmed}"));
    }

    Some(engine.url(trimmed))
}

/// Where a search template takes the query.
const QUERY_SLOT: &str = "%s";

/// The engines Orbit knows: id, name, search template and suggestions template.
/// Every suggestions address answers in the OpenSearch format
/// [`parse_suggestions`] reads.
/// The engines the browser knows: id, name, search, suggestions, and the home
/// page new windows and tabs open on.
const ENGINES: &[(&str, &str, &str, &str, &str)] = &[
    (
        "google",
        "Google",
        "https://www.google.com/search?q=%s",
        "https://suggestqueries.google.com/complete/search?client=chrome&q=%s",
        "https://www.google.com/",
    ),
    (
        "duckduckgo",
        "DuckDuckGo",
        "https://duckduckgo.com/?q=%s",
        "https://duckduckgo.com/ac/?type=list&q=%s",
        "https://duckduckgo.com/",
    ),
    (
        "kagi",
        "Kagi",
        "https://kagi.com/search?q=%s",
        "https://kagisuggest.com/api/autosuggest?q=%s",
        "https://kagi.com/",
    ),
    (
        "bing",
        "Bing",
        "https://www.bing.com/search?q=%s",
        "https://www.bing.com/osjson.aspx?query=%s",
        "https://www.bing.com/",
    ),
    (
        "brave",
        "Brave",
        "https://search.brave.com/search?q=%s",
        "https://search.brave.com/api/suggest?q=%s",
        "https://search.brave.com/",
    ),
];

/// Somewhere to search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchEngine {
    pub name: String,
    template: String,
    suggestions: Option<String>,
    home: String,
}

impl SearchEngine {
    /// One of the engines Orbit knows, by id.
    pub fn built_in(id: &str) -> Option<Self> {
        ENGINES.iter().find(|engine| engine.0 == id).map(
            |(_, name, template, suggestions, home)| Self {
                name: name.to_string(),
                template: template.to_string(),
                suggestions: Some(suggestions.to_string()),
                home: home.to_string(),
            },
        )
    }

    /// An engine of the user's. It has no suggestions: there is no telling
    /// what format its site would answer in.
    pub fn custom(name: &str, template: &str) -> Self {
        Self {
            name: name.to_string(),
            template: template.to_string(),
            suggestions: None,
            // A template that would not search either has no site: the
            // first engine's home stands in.
            home: origin_of_template(template)
                .or_else(|| is_search_template(template).then(|| fill_template(template, "")))
                .unwrap_or_else(|| ENGINES[0].4.to_string()),
        }
    }

    /// The page a new window or tab opens on: the engine's own front page,
    /// or for one of the user's, the site its searches go to.
    pub fn home_url(&self) -> &str {
        &self.home
    }

    /// The ids and names of the engines Orbit knows, for the Settings page.
    pub fn built_in_names() -> impl Iterator<Item = (&'static str, &'static str)> {
        ENGINES.iter().map(|engine| (engine.0, engine.1))
    }

    /// A search for `query`.
    pub fn url(&self, query: &str) -> String {
        fill_template(&self.template, query)
    }

    /// Where to ask for suggestions for `query`, if this engine has any.
    pub fn suggestions_url(&self, query: &str) -> Option<String> {
        let template = self.suggestions.as_ref()?;
        Some(fill_template(template, query))
    }
}

/// `https://example.com/` for `https://example.com/search?q=%s`. `None` if
/// the query is part of the host, which then means nothing on its own.
fn origin_of_template(template: &str) -> Option<String> {
    let template = template.trim();
    let (scheme, rest) = template.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let usable = matches!(scheme, "http" | "https") && !host.is_empty() && !host.contains('%');
    usable.then(|| format!("{scheme}://{host}/"))
}

/// A search reached by a word typed first: "gh rust" searches GitHub for rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyword {
    pub keyword: String,
    pub name: String,
    pub template: String,
}

/// Which keyword search `input` is, and what it searches for.
pub fn keyword_search<'a, 'b>(
    input: &'a str,
    keywords: &'b [Keyword],
) -> Option<(&'b Keyword, &'a str)> {
    let (word, query) = input.trim().split_once(char::is_whitespace)?;
    let query = query.trim_start();
    if query.is_empty() {
        return None;
    }
    let found = keywords
        .iter()
        .find(|keyword| keyword.keyword.eq_ignore_ascii_case(word))?;
    Some((found, query))
}

/// Puts a query in a template. In a query string a space may be a plus, but
/// in a path a plus is a plus.
pub fn fill_template(template: &str, query: &str) -> String {
    let in_path = template
        .find(QUERY_SLOT)
        .is_some_and(|slot| !template[..slot].contains('?'));
    let encoded = urlencode(query);
    let encoded = if in_path {
        encoded.replace('+', "%20")
    } else {
        encoded
    };
    template.replace(QUERY_SLOT, &encoded)
}

/// Whether a template is one to send queries to: a web address, with
/// somewhere to put the query.
pub fn is_search_template(template: &str) -> bool {
    let template = template.trim();
    let scheme = template
        .strip_prefix("https://")
        .or_else(|| template.strip_prefix("http://"));
    let has_host = scheme.is_some_and(|rest| {
        !rest.starts_with(QUERY_SLOT) && rest.split(['/', '?', '#']).next() != Some("")
    });
    has_host && template.contains(QUERY_SLOT) && !template.contains(char::is_whitespace)
}

/// The list in an OpenSearch answer: `["query", ["suggestion", ...], ...]`.
pub fn parse_suggestions(body: &str) -> Result<Vec<String>, String> {
    let json: serde_json::Value = serde_json::from_str(body).map_err(|error| error.to_string())?;
    Ok(json
        .get(1)
        .and_then(|list| list.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default())
}

/// The name of the browser's own page an address asks for: "history" for
/// `orbit://history`. The scheme of the browser's old name is taken too, as
/// pins and links saved under it may hold it.
pub fn own_page(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    [crate::brand::SCHEME, crate::brand::OLD_SCHEME]
        .into_iter()
        .find_map(|scheme| {
            let (given, rest) = trimmed.split_once("://")?;
            given.eq_ignore_ascii_case(scheme).then_some(rest)
        })
        .map(|name| name.trim_end_matches('/'))
        .filter(|name| !name.is_empty())
}

/// Whether typing this means going somewhere rather than searching for it.
pub fn is_address(input: &str) -> bool {
    let trimmed = input.trim();
    trimmed.contains("://") || trimmed.starts_with("about:") || looks_like_a_host(trimmed)
}

/// Whether this looks like somewhere to connect to rather than something to
/// search for.
fn looks_like_a_host(input: &str) -> bool {
    if input.contains(char::is_whitespace) {
        return false;
    }

    let host = input
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();

    if host.is_empty() {
        return false;
    }
    // "localhost" and "localhost:3000" have no dot but are still hosts.
    if is_loopback(input) {
        return true;
    }
    // Otherwise require a dotted name with a non-empty last label, so "3.5" is a
    // host but "hello." and "1." are searches.
    match host.rsplit_once('.') {
        Some((before, tld)) => !before.is_empty() && !tld.is_empty(),
        None => false,
    }
}

/// Whether the input points at this machine.
fn is_loopback(input: &str) -> bool {
    let host = input
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default();
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

/// Just enough percent-encoding to put a search term in a query string.
pub fn urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Whether loading `url` would run it as a script in the page it lands on.
/// Chromium skips leading spaces and control characters and drops tabs and
/// line breaks anywhere, so "java\tscript:" counts too.
pub fn is_script_url(url: &str) -> bool {
    let scheme: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .take("javascript:".len())
        .collect();
    scheme.eq_ignore_ascii_case("javascript:")
}

/// Query parameters that only tell a site where a click came from.
const TRACKING: [&str; 19] = [
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "twclid",
    "igshid",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "oly_anon_id",
    "oly_enc_id",
    "vero_id",
    "__s",
    "ref_src",
];

/// `url` without the parameters that only track who shared it, for copying.
/// Everything else, its order and the fragment stay as they were.
pub fn strip_tracking(url: &str) -> String {
    // In a javascript: or data: address a "?" is just text.
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    if !matches!(scheme.as_deref(), Some("http" | "https")) {
        return url.to_string();
    }
    let (rest, fragment) = match url.find('#') {
        Some(at) => url.split_at(at),
        None => (url, ""),
    };
    let Some((base, query)) = rest.split_once('?') else {
        return url.to_string();
    };
    // YouTube and Spotify use `si` to tie a shared link to whoever shared it.
    let host = display_host(base).to_ascii_lowercase();
    let host = host.split(':').next().unwrap_or_default();
    let si_tracks = ["youtube.com", "youtu.be", "open.spotify.com"]
        .iter()
        .any(|site| host == *site || host.ends_with(&format!(".{site}")));
    let kept: Vec<_> = query
        .split('&')
        .filter(|pair| {
            let name = pair
                .split('=')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            !(name.starts_with("utm_")
                || TRACKING.contains(&name.as_str())
                || si_tracks && name == "si")
        })
        .collect();
    if kept.is_empty() {
        format!("{base}{fragment}")
    } else {
        format!("{base}?{}{fragment}", kept.join("&"))
    }
}

/// How long a selection can be before a link to it names only its first and
/// last words, and how many words those are.
const MAX_FRAGMENT_TEXT: usize = 300;
const FRAGMENT_WORDS: usize = 4;

/// A link to `selection` on the page at `url`: the address without trackers,
/// plus a text fragment that Chrome and Safari scroll to.
pub fn link_to_highlight(url: &str, selection: &str) -> Option<String> {
    // A browser never matches a term of a text fragment across the end of a
    // paragraph or heading, so a selection over several lines is named by
    // the start of its first line and the end of its last.
    let lines: Vec<Vec<&str>> = selection
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|words| !words.is_empty())
        .collect();
    let (first, last) = (lines.first()?, lines.last()?);
    // The page's own fragment stays, since a hash-routed app finds its page
    // there, and a text fragment can follow it; an old text fragment goes.
    let page = strip_tracking(url);
    let page = page.split(":~:").next().unwrap_or_default();
    let page = page.strip_suffix('#').unwrap_or(page);
    let joint = if page.contains('#') { "" } else { "#" };
    let text = first.join(" ");
    let fragment = if lines.len() > 1
        || (text.chars().count() > MAX_FRAGMENT_TEXT && first.len() > FRAGMENT_WORDS * 2)
    {
        let start = first[..first.len().min(FRAGMENT_WORDS)].join(" ");
        let end = last[last.len().saturating_sub(FRAGMENT_WORDS)..].join(" ");
        format!("{},{}", fragment_encode(&start), fragment_encode(&end))
    } else {
        fragment_encode(&text)
    };
    Some(format!("{page}{joint}:~:text={fragment}"))
}

/// Percent-encoding for a text fragment, which also gives `-`, `,` and `&` a
/// meaning of their own.
fn fragment_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'~' => out.push(*byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host as shown, split where the site starts.
    fn split(host: &str) -> (&str, &str) {
        host.split_at(site_start(host))
    }

    #[test]
    fn the_site_is_the_end_of_the_host() {
        assert_eq!(
            split("accounts.google.com.security-check.evil.tld"),
            ("accounts.google.com.security-check.", "evil.tld")
        );
        assert_eq!(split("mail.google.com"), ("mail.", "google.com"));
        assert_eq!(split("google.com"), ("", "google.com"));
        assert_eq!(split("news.bbc.co.uk"), ("news.", "bbc.co.uk"));
        assert_eq!(split("bbc.co.uk"), ("", "bbc.co.uk"));
        assert_eq!(
            split("paypal.com.evil.github.io"),
            ("paypal.com.", "evil.github.io")
        );
        assert_eq!(split("a.b.example.com:8443"), ("a.b.", "example.com:8443"));
        assert_eq!(split("WWW2.Example.CO.UK"), ("WWW2.", "Example.CO.UK"));
    }

    #[test]
    fn a_host_that_is_all_site_is_not_split() {
        for host in [
            "localhost",
            "localhost:3000",
            "192.168.0.1",
            "10.0.0.1:80",
            "[::1]:8080",
            "co.uk",
            "",
        ] {
            assert_eq!(site_start(host), 0, "{host}");
        }
    }

    fn google() -> SearchEngine {
        SearchEngine::built_in("google").unwrap()
    }

    fn normalize(input: &str) -> Option<String> {
        normalize_url(input, &google())
    }

    #[test]
    fn an_empty_address_bar_does_not_navigate() {
        assert_eq!(normalize(""), None);
        assert_eq!(normalize("   "), None);
    }

    #[test]
    fn existing_schemes_are_left_alone() {
        assert_eq!(
            normalize("https://example.com/a?b=c"),
            Some("https://example.com/a?b=c".into())
        );
        assert_eq!(
            normalize("file:///tmp/page.html"),
            Some("file:///tmp/page.html".into())
        );
        assert_eq!(normalize("about:blank"), Some("about:blank".into()));
    }

    #[test]
    fn bare_hosts_get_https() {
        assert_eq!(normalize("example.com"), Some("https://example.com".into()));
        assert_eq!(
            normalize("example.com:8080/path"),
            Some("https://example.com:8080/path".into())
        );
        assert_eq!(normalize("192.168.0.1"), Some("https://192.168.0.1".into()));
    }

    #[test]
    fn local_development_servers_get_http() {
        // A dev server on localhost almost never has a certificate.
        assert_eq!(
            normalize("localhost:3000"),
            Some("http://localhost:3000".into())
        );
        assert_eq!(normalize("localhost"), Some("http://localhost".into()));
        assert_eq!(
            normalize("127.0.0.1:8080/health"),
            Some("http://127.0.0.1:8080/health".into())
        );
    }

    #[test]
    fn everything_else_is_a_search() {
        assert_eq!(
            normalize("hello world"),
            Some("https://www.google.com/search?q=hello+world".into())
        );
        // A trailing dot is a typo, not a host.
        assert_eq!(
            normalize("hello."),
            Some("https://www.google.com/search?q=hello.".into())
        );
        assert_eq!(
            normalize("rust"),
            Some("https://www.google.com/search?q=rust".into())
        );
    }

    #[test]
    fn search_terms_are_percent_encoded() {
        assert_eq!(urlencode("a b&c"), "a+b%26c");
        // Multi-byte input has to be encoded per UTF-8 byte.
        assert_eq!(urlencode("あ"), "%E3%81%82");
    }

    #[test]
    fn host_range_covers_the_host_and_port() {
        let url = "https://www.google.com/search?q=rust";
        assert_eq!(&url[host_range(url).unwrap()], "www.google.com");
        let url = "http://localhost:3000";
        assert_eq!(&url[host_range(url).unwrap()], "localhost:3000");
        assert_eq!(host_range("about:blank"), None);
    }

    #[test]
    fn addresses_and_searches_are_told_apart() {
        assert!(is_address("example.com"));
        assert!(is_address("localhost:3000"));
        assert!(is_address("https://example.com/a b"));
        assert!(!is_address("rust gpui"));
        assert!(!is_address("hello"));
    }

    #[test]
    fn searches_go_to_the_chosen_engine() {
        let duck = SearchEngine::built_in("duckduckgo").unwrap();
        assert_eq!(
            normalize_url("rust gpui", &duck),
            Some("https://duckduckgo.com/?q=rust+gpui".into())
        );
        assert_eq!(duck.name, "DuckDuckGo");
        assert_eq!(SearchEngine::built_in("altavista"), None);
        for (id, _) in SearchEngine::built_in_names() {
            let engine = SearchEngine::built_in(id).unwrap();
            assert!(engine.url("x&y").contains("x%26y"), "{id}");
            assert!(engine.suggestions_url("x&y").unwrap().contains("x%26y"));
        }
    }

    #[test]
    fn each_engine_has_a_home_page_of_its_own() {
        let home = |id| SearchEngine::built_in(id).unwrap().home_url().to_string();
        assert_eq!(home("google"), "https://www.google.com/");
        assert_eq!(home("duckduckgo"), "https://duckduckgo.com/");
        for (id, _) in SearchEngine::built_in_names() {
            let engine = SearchEngine::built_in(id).unwrap();
            let host = |url: &str| url.split('/').nth(2).map(str::to_string);
            assert_eq!(host(&home(id)), host(&engine.url("x")), "{id}");
        }
    }

    #[test]
    fn a_custom_engine_s_home_is_its_site() {
        let home = |template| {
            SearchEngine::custom("Mine", template)
                .home_url()
                .to_string()
        };
        assert_eq!(
            home("https://example.com/find?what=%s"),
            "https://example.com/"
        );
        assert_eq!(
            home("http://localhost:8080/?q=%s"),
            "http://localhost:8080/"
        );
        // The query in the host: there is no site without one.
        assert_eq!(home("https://x%s.example/"), "https://x.example/");
        assert_eq!(home(""), "https://www.google.com/");
    }

    #[test]
    fn a_custom_engine_sends_no_suggestions_anywhere() {
        let engine = SearchEngine::custom("Mine", "https://example.com/find?what=%s");
        assert_eq!(engine.url("a b"), "https://example.com/find?what=a+b");
        assert_eq!(engine.suggestions_url("a b"), None);
    }

    #[test]
    fn a_query_in_a_path_keeps_its_spaces() {
        assert_eq!(
            fill_template("https://example.com/s/%s", "a b+c"),
            "https://example.com/s/a%20b%2Bc"
        );
    }

    #[test]
    fn a_keyword_search_needs_its_word_and_something_to_search_for() {
        let keywords = [Keyword {
            keyword: "gh".into(),
            name: "GitHub".into(),
            template: "https://github.com/search?q=%s".into(),
        }];
        let (found, query) = keyword_search("gh rust gpui", &keywords).unwrap();
        assert_eq!((found.name.as_str(), query), ("GitHub", "rust gpui"));
        assert!(keyword_search("GH  rust", &keywords).is_some());
        assert!(keyword_search("gh", &keywords).is_none());
        assert!(keyword_search("gh ", &keywords).is_none());
        assert!(keyword_search("ghost rust", &keywords).is_none());
    }

    #[test]
    fn only_web_addresses_with_a_slot_are_search_templates() {
        assert!(is_search_template("https://example.com/?q=%s"));
        assert!(is_search_template("http://localhost:8080/%s"));
        assert!(!is_search_template("https://example.com/"));
        assert!(!is_search_template("javascript:alert('%s')"));
        assert!(!is_search_template("file:///etc/%s"));
        assert!(!is_search_template("https://%s"));
        assert!(!is_search_template("https:///%s"));
        assert!(!is_search_template("https://exa mple.com/%s"));
    }

    #[test]
    fn suggestions_come_out_of_the_opensearch_format() {
        assert_eq!(
            parse_suggestions(r#"["ru",["rust","ruby",3],[],{}]"#).unwrap(),
            ["rust", "ruby"]
        );
        assert_eq!(parse_suggestions("{}").unwrap(), Vec::<String>::new());
        assert!(parse_suggestions("<html>").is_err());
    }

    #[test]
    fn own_addresses_name_their_page() {
        assert_eq!(own_page("orbit://history"), Some("history"));
        assert_eq!(own_page(" ORBIT://settings/ "), Some("settings"));
        assert_eq!(own_page("orbit://"), None);
        assert_eq!(own_page("https://orbit.example"), None);
        assert_eq!(own_page("orbit"), None);
        assert_eq!(own_page("orbité://x"), None);
    }

    #[test]
    fn the_old_name_s_addresses_still_work() {
        assert_eq!(own_page("bark://history"), Some("history"));
        assert_eq!(own_page(" BARK://settings/ "), Some("settings"));
        assert_eq!(own_page("bark://"), None);
        assert_eq!(own_page("https://orbit.example"), None);
    }

    #[test]
    fn display_host_shows_only_the_host() {
        assert_eq!(
            display_host("https://www.rust-lang.org/learn"),
            "rust-lang.org"
        );
        assert_eq!(display_host("http://localhost:3000/"), "localhost:3000");
        assert_eq!(display_host("about:blank"), "about:blank");
    }

    #[test]
    fn a_name_before_an_at_sign_is_not_the_host() {
        let url = "https://www.bank.com@evil.example/";
        assert_eq!(display_host(url), "evil.example");
        assert_eq!(&url[host_range(url).unwrap()], "evil.example");
        assert_eq!(display_host("https://evil.example/a@b"), "evil.example");
        assert_eq!(
            display_host("mailto:me@example.com"),
            "mailto:me@example.com"
        );
    }

    #[test]
    fn script_addresses_are_told_apart() {
        assert!(is_script_url("javascript://%0Aalert(1)"));
        assert!(is_script_url("  JavaScript:alert(1)"));
        assert!(is_script_url("java\tscript:alert(1)"));
        assert!(is_script_url("\u{1}javascript:x"));
        assert!(!is_script_url("https://javascript.info/"));
        assert!(!is_script_url("javascript"));
    }

    #[test]
    fn copying_drops_tracking_but_keeps_the_rest() {
        assert_eq!(
            strip_tracking("https://a.com/x?utm_source=t&id=3&fbclid=z&b=2#top"),
            "https://a.com/x?id=3&b=2#top"
        );
        assert_eq!(
            strip_tracking("https://a.com/?utm_medium=x&gclid=1"),
            "https://a.com/"
        );
        assert_eq!(
            strip_tracking("https://a.com/?UTM_Campaign=x#f"),
            "https://a.com/#f"
        );
        assert_eq!(
            strip_tracking("https://a.com/?q=a&b&c=1"),
            "https://a.com/?q=a&b&c=1"
        );
        assert_eq!(strip_tracking("https://a.com/p"), "https://a.com/p");
        assert_eq!(
            strip_tracking("https://a.com/#?utm_source=x"),
            "https://a.com/#?utm_source=x"
        );
    }

    #[test]
    fn si_is_only_a_tracker_on_youtube_and_spotify() {
        assert_eq!(
            strip_tracking("https://www.youtube.com/watch?v=abc&si=xyz"),
            "https://www.youtube.com/watch?v=abc"
        );
        assert_eq!(
            strip_tracking("https://youtu.be/abc?si=xyz"),
            "https://youtu.be/abc"
        );
        assert_eq!(
            strip_tracking("https://open.spotify.com/track/1?si=xyz"),
            "https://open.spotify.com/track/1"
        );
        assert_eq!(strip_tracking("https://a.com/?si=1"), "https://a.com/?si=1");
    }

    #[test]
    fn only_web_addresses_lose_trackers() {
        let bookmarklet = "javascript:location.href='https://a.com/?utm_source=x'";
        assert_eq!(strip_tracking(bookmarklet), bookmarklet);
        assert_eq!(
            strip_tracking("data:text/plain,a?utm_source=x"),
            "data:text/plain,a?utm_source=x"
        );
        assert_eq!(
            strip_tracking("HTTPS://a.com/?utm_source=x"),
            "HTTPS://a.com/"
        );
    }

    #[test]
    fn a_link_to_a_highlight_names_the_text() {
        assert_eq!(
            link_to_highlight(
                "https://a.com/p?utm_source=x#old",
                "  Hello,   world - & co "
            )
            .unwrap(),
            "https://a.com/p#old:~:text=Hello%2C%20world%20%2D%20%26%20co"
        );
        assert_eq!(
            link_to_highlight("https://app.example/#/documents/42", "red panda").unwrap(),
            "https://app.example/#/documents/42:~:text=red%20panda"
        );
        assert_eq!(
            link_to_highlight("https://a.com/#:~:text=old", "new").unwrap(),
            "https://a.com/#:~:text=new"
        );
        assert_eq!(link_to_highlight("https://a.com/", " \n "), None);
    }

    #[test]
    fn a_long_highlight_names_its_first_and_last_words() {
        let selection = "one two three four five\nsix seven eight nine ten";
        assert_eq!(
            link_to_highlight("https://a.com/", selection).unwrap(),
            "https://a.com/#:~:text=one%20two%20three%20four,seven%20eight%20nine%20ten"
        );
        let long = "word ".repeat(100);
        let link = link_to_highlight("https://a.com/", &long).unwrap();
        assert!(link.ends_with("text=word%20word%20word%20word,word%20word%20word%20word"));
        // Each term stays on its own line, however few words it has.
        assert_eq!(
            link_to_highlight("https://a.com/", "a\nb").unwrap(),
            "https://a.com/#:~:text=a,b"
        );
        assert_eq!(
            link_to_highlight(
                "https://a.com/",
                "Red pandas\r\n\nThey live in the mountains of Asia"
            )
            .unwrap(),
            "https://a.com/#:~:text=Red%20pandas,the%20mountains%20of%20Asia"
        );
    }
}
