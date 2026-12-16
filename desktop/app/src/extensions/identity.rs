//! Signing in through `chrome.identity`. Chromium's own flow opens a Chrome
//! window, which an Alloy page has none of, so the browser runs it: a window
//! on the sign-in page, watched for the redirect to the extension's address.

use serde_json::Value;

/// Where a sign-in ends for an extension. It never loads: the address alone
/// carries the answer, and only this extension hears it.
pub fn redirect_prefix(extension: &str) -> String {
    format!("https://{extension}.chromiumapp.org/")
}

pub fn is_redirect(extension: &str, url: &str) -> bool {
    url.starts_with(&redirect_prefix(extension))
}

/// Percent-encodes everything but what RFC 3986 leaves alone.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

/// The manifest's `oauth2` entry, as the pieces of a sign-in.
pub fn oauth2(manifest: &Value) -> Option<(String, Vec<String>)> {
    let client = manifest["client_id"].as_str()?.to_string();
    let scopes = manifest["scopes"]
        .as_array()
        .map(|scopes| {
            scopes
                .iter()
                .filter_map(|scope| scope.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some((client, scopes))
}

/// The Google sign-in that stands for `identity.getAuthToken`, which in Chrome
/// comes from the signed-in browser profile, a thing Orbit does not have.
pub fn google_sign_in(extension: &str, client: &str, scopes: &[String]) -> String {
    format!(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&response_type=token&redirect_uri={}&scope={}",
        encoded(client),
        encoded(&redirect_prefix(extension)),
        encoded(&scopes.join(" ")),
    )
}

/// The longest a token is believed to last. The number comes from a redirect,
/// and added to the clock an absurd one would panic.
const MAX_LIFETIME: u64 = 366 * 24 * 60 * 60;

/// The token and its lifetime in seconds from the end of a Google sign-in.
pub fn token_in(redirect: &str) -> Option<(String, u64)> {
    let (_, fragment) = redirect.split_once('#')?;
    let value = |name: &str| {
        fragment.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then_some(value)
        })
    };
    let lifetime = value("expires_in").and_then(|seconds| seconds.parse().ok());
    let lifetime = lifetime.unwrap_or(3600).min(MAX_LIFETIME);
    Some((value("access_token")?.to_string(), lifetime))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_absurd_token_lifetime_is_cut_down() {
        let redirect = "https://a.chromiumapp.org/#access_token=t&expires_in=18446744073709551615";
        assert_eq!(token_in(redirect), Some(("t".to_string(), MAX_LIFETIME)));
    }

    #[test]
    fn only_an_extensions_own_address_ends_its_sign_in() {
        assert!(is_redirect("abc", "https://abc.chromiumapp.org/#token=1"));
        assert!(is_redirect("abc", "https://abc.chromiumapp.org/cb?code=1"));
        assert!(!is_redirect("abc", "https://abc.chromiumapp.org.evil.com/"));
        assert!(!is_redirect("abc", "https://abcd.chromiumapp.org/"));
        assert!(!is_redirect("abc", "https://other.chromiumapp.org/"));
        assert!(!is_redirect("abc", "http://abc.chromiumapp.org/"));
        assert!(!is_redirect(
            "abc",
            "https://evil.com/?https://abc.chromiumapp.org/"
        ));
    }

    #[test]
    fn a_google_sign_in_says_who_is_asking_for_what() {
        let url = google_sign_in("abc", "id&x", &["a b".into(), "c".into()]);
        assert_eq!(
            url,
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=id%26x&response_type=token\
             &redirect_uri=https%3A%2F%2Fabc.chromiumapp.org%2F&scope=a%20b%20c"
        );
    }

    #[test]
    fn the_token_comes_out_of_the_redirect() {
        assert_eq!(
            token_in("https://abc.chromiumapp.org/#access_token=t&token_type=Bearer&expires_in=60"),
            Some(("t".into(), 60))
        );
        assert_eq!(
            token_in("https://abc.chromiumapp.org/#access_token=t"),
            Some(("t".into(), 3600))
        );
        assert_eq!(
            token_in("https://abc.chromiumapp.org/#error=access_denied"),
            None
        );
        assert_eq!(token_in("https://abc.chromiumapp.org/"), None);
    }

    #[test]
    fn a_manifest_names_its_client_and_scopes() {
        let (client, scopes) = oauth2(&json!({ "client_id": "c", "scopes": ["a", 1] })).unwrap();
        assert_eq!((client.as_str(), scopes), ("c", vec!["a".to_string()]));
        assert_eq!(oauth2(&Value::Null), None);
    }
}
