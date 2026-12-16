//! The line between Orbit's page scripts and the app.
//!
//! A script's message is a console line, which anything in the page can write
//! and which does not say which frame wrote it. Replies are different: they
//! are run in the main frame, so only the main document and frames of its own
//! origin can see them. So a script says hello, the reply carries a token, and
//! everything that matters quotes it. A cross-origin iframe never learns the
//! token, and neither does a document on its way out: a token is good for one
//! origin in one tab, checked against the address the tab has now.

use std::{
    collections::HashMap,
    hash::{BuildHasher, Hasher, RandomState},
};

use serde_json::Value;

/// More than any real message needs, and little enough to parse on a whim.
const MAX_MESSAGE: usize = 64 * 1024;
const MAX_TOKEN: usize = 64;

/// A message from a page script, known only to be well formed.
pub struct Envelope {
    pub kind: String,
    pub token: Option<String>,
    pub body: Value,
}

/// Reads a script's message: a JSON object saying what kind it is.
pub fn open_envelope(text: &str) -> Option<Envelope> {
    if text.len() > MAX_MESSAGE {
        return None;
    }
    let body: Value = serde_json::from_str(text).ok()?;
    let kind = body.get("kind")?.as_str()?.to_string();
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| token.len() <= MAX_TOKEN)
        .map(str::to_string);
    Some(Envelope { kind, token, body })
}

/// Whether `id` is fit to keep and hand back to a page: what the scripts
/// generate, and nothing else of any length.
pub fn is_page_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The page's origin in the form CEF reports one, like
/// `https://meet.google.com/`. `None` for anything but a web address.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    // `https://mail.google.com@evil.example/` is at evil.example.
    let host = authority.rsplit('@').next()?.to_ascii_lowercase();
    (!host.is_empty()).then(|| format!("{scheme}://{host}/"))
}

/// Whether a site at `origin` counts as secure, as browsers define it.
pub fn is_secure(origin: &str) -> bool {
    if origin.starts_with("https://") {
        return true;
    }
    let host = origin.trim_start_matches("http://").trim_end_matches('/');
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !name.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    matches!(name, "localhost" | "127.0.0.1" | "[::1]") || name.ends_with(".localhost")
}

/// JavaScript that hands `reply` to the script listening at `receiver`. JSON
/// is a valid JavaScript expression, so nothing in `reply` can break out.
///
/// Every object in it is made with no prototype (`"__proto__":null` in an
/// object literal sets the prototype, and is not a property). The script
/// runs in the page's world, where a plain literal would inherit from the
/// page's `Object.prototype`: a getter the page put there for a name the
/// reply does not have would run on the reply itself, and could change what
/// the app said, a picked screen for one.
pub fn reply_script(receiver: &str, reply: &Value) -> String {
    let mut literal = String::new();
    write_literal(reply, &mut literal);
    format!("window.{receiver}?.({literal})")
}

/// `value` as a JavaScript expression whose objects have no prototype.
fn write_literal(value: &Value, out: &mut String) {
    match value {
        Value::Object(fields) => {
            out.push_str("{\"__proto__\":null");
            // A field of that name would be a second prototype, which is a
            // syntax error: no reply has one.
            for (name, field) in fields.iter().filter(|(name, _)| *name != "__proto__") {
                out.push(',');
                out.push_str(&Value::String(name.clone()).to_string());
                out.push(':');
                write_literal(field, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_literal(item, out);
            }
            out.push(']');
        }
        plain => out.push_str(&plain.to_string()),
    }
}

/// Which pages' scripts have said hello, and what they were told. A page is
/// known by a number of its own, which stays with it through moves between
/// windows: scripts only say hello once per document.
#[derive(Default)]
pub struct Channels {
    open: HashMap<u64, (String, String)>,
}

impl Channels {
    pub fn is_open(&self, tab: u64) -> bool {
        self.open.contains_key(&tab)
    }

    /// The token for `tab` while it shows `origin`.
    pub fn open(&mut self, tab: u64, origin: &str) -> String {
        match self.open.get(&tab) {
            Some((open_origin, token)) if open_origin == origin => token.clone(),
            _ => {
                let token = new_token();
                self.open.insert(tab, (origin.to_string(), token.clone()));
                token
            }
        }
    }

    /// Whether a message quoting `token` comes from `tab`'s page, which now
    /// shows `origin`.
    pub fn verify(&self, tab: u64, token: Option<&str>, origin: &str) -> bool {
        self.open
            .get(&tab)
            .is_some_and(|(open_origin, open_token)| {
                open_origin == origin && Some(open_token.as_str()) == token
            })
    }

    pub fn close(&mut self, tab: u64) {
        self.open.remove(&tab);
    }
}

/// Unguessable, which is all it needs to be: SipHash keyed from the system's
/// random source, twice over.
pub fn new_token() -> String {
    let state = RandomState::new();
    let word = |salt: u64| {
        let mut hasher = state.build_hasher();
        hasher.write_u64(salt);
        hasher.finish()
    };
    format!("{:016x}{:016x}", word(1), word(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_is_the_page_address_up_to_the_host() {
        assert_eq!(
            origin_of("https://mail.google.com/mail/u/0/#inbox").as_deref(),
            Some("https://mail.google.com/")
        );
        assert_eq!(
            origin_of("http://localhost:3000/a?b=c").as_deref(),
            Some("http://localhost:3000/")
        );
        assert_eq!(
            origin_of("HTTPS://Slack.COM").as_deref(),
            Some("https://slack.com/")
        );
    }

    #[test]
    fn only_web_addresses_have_an_origin() {
        assert_eq!(origin_of("about:blank"), None);
        assert_eq!(origin_of("file:///etc/passwd"), None);
        assert_eq!(origin_of("chrome-extension://abc/page.html"), None);
        assert_eq!(origin_of("https://"), None);
        assert_eq!(origin_of(""), None);
    }

    #[test]
    fn a_name_before_the_at_sign_is_not_the_site() {
        assert_eq!(
            origin_of("https://mail.google.com@evil.example/inbox").as_deref(),
            Some("https://evil.example/")
        );
        assert_eq!(
            origin_of("https://evil.example\\@mail.google.com/").as_deref(),
            Some("https://evil.example/")
        );
    }

    #[test]
    fn secure_means_https_or_this_machine() {
        assert!(is_secure("https://slack.com/"));
        assert!(is_secure("http://localhost:3000/"));
        assert!(is_secure("http://127.0.0.1/"));
        assert!(is_secure("http://[::1]:8080/"));
        assert!(is_secure("http://app.localhost/"));
        assert!(!is_secure("http://example.com/"));
        assert!(!is_secure("http://localhost.example.com/"));
    }

    #[test]
    fn a_message_that_is_not_an_object_with_a_kind_is_dropped() {
        assert!(open_envelope("not json").is_none());
        assert!(open_envelope("[1,2]").is_none());
        assert!(open_envelope(r#"{"token":"a"}"#).is_none());
        assert!(open_envelope(r#"{"kind":7}"#).is_none());
        assert!(open_envelope(&format!(r#"{{"kind":"{}"}}"#, "a".repeat(MAX_MESSAGE))).is_none());
    }

    #[test]
    fn an_oversized_token_counts_as_none() {
        let long = format!(r#"{{"kind":"a","token":"{}"}}"#, "t".repeat(MAX_TOKEN + 1));
        assert_eq!(open_envelope(&long).and_then(|e| e.token), None);
    }

    #[test]
    fn a_page_id_cannot_carry_anything_but_a_name() {
        assert!(is_page_id("n4f2-17"));
        assert!(!is_page_id(""));
        assert!(!is_page_id("a'b"));
        assert!(!is_page_id("a b"));
        assert!(!is_page_id(&"a".repeat(65)));
    }

    #[test]
    fn a_reply_cannot_break_out_of_its_string() {
        let reply = serde_json::json!({ "id": "');alert(1);//\"" });
        assert_eq!(
            reply_script("__orbit", &reply),
            r#"window.__orbit?.({"__proto__":null,"id":"');alert(1);//\""})"#
        );
    }

    #[test]
    fn a_reply_s_objects_inherit_nothing_from_the_page() {
        let reply = serde_json::json!({ "a": [{ "b": 1 }], "__proto__": { "stop": true } });
        assert_eq!(
            reply_script("__orbit", &reply),
            r#"window.__orbit?.({"__proto__":null,"a":[{"__proto__":null,"b":1}]})"#
        );
    }

    #[test]
    fn a_token_only_works_for_its_tab_and_origin() {
        let mut channels = Channels::default();
        let token = channels.open(1, "https://a.example/");
        assert!(channels.verify(1, Some(&token), "https://a.example/"));
        assert!(!channels.verify(2, Some(&token), "https://a.example/"));
        assert!(!channels.verify(1, Some("guess"), "https://a.example/"));
        assert!(!channels.verify(1, None, "https://a.example/"));
    }

    #[test]
    fn a_document_on_its_way_out_cannot_speak_for_the_next_one() {
        let mut channels = Channels::default();
        let old = channels.open(1, "https://evil.example/");
        // The tab's address has moved on before the old page's message is read.
        assert!(!channels.verify(1, Some(&old), "https://mail.google.com/"));
        let new = channels.open(1, "https://mail.google.com/");
        assert_ne!(old, new);
        assert!(!channels.verify(1, Some(&old), "https://mail.google.com/"));
    }

    #[test]
    fn saying_hello_again_keeps_the_token() {
        let mut channels = Channels::default();
        let token = channels.open(1, "https://a.example/");
        assert_eq!(channels.open(1, "https://a.example/"), token);
    }

    #[test]
    fn a_closed_channel_trusts_nothing() {
        let mut channels = Channels::default();
        let token = channels.open(1, "https://a.example/");
        channels.close(1);
        assert!(!channels.verify(1, Some(&token), "https://a.example/"));
    }
}
