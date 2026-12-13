use rb_desktop::shell::{Locale, QuarantinePrompt};
use rb_extensions::manifest::ExtensionManifest;
use rb_extensions::registry::{InstallState, InstalledExtension};
use serde::Serialize;

use rb_storage::session::MAX_TAB_URL_BYTES;
use url::Url;

pub const BLANK: &str = "about:blank";
pub const BLOCKED: &str = "Navigation blocked. Enter an HTTP or HTTPS URL, or about:blank.";

/// Never turn a malformed URL or a rejected scheme into a search request.
pub fn normalize_address(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_TAB_URL_BYTES || raw.chars().any(char::is_control) {
        return Err(BLOCKED);
    }
    let input = raw.trim();
    if input == BLANK {
        return Ok(input.into());
    }
    let (scheme, rest) = input.split_once("://").ok_or(BLOCKED)?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || rest.starts_with('/')
        || input.contains('\\')
        || input.chars().any(char::is_whitespace)
        || rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .contains('@')
    {
        return Err(BLOCKED);
    }
    let url = Url::parse(input).map_err(|_| BLOCKED)?;
    if url.host().is_none() || url.as_str().len() > MAX_TAB_URL_BYTES {
        return Err(BLOCKED);
    }
    Ok(url.into())
}

#[test]
fn address_policy() {
    assert_eq!(
        normalize_address(" HTTPS://Example.COM ").unwrap(),
        "https://example.com/"
    );
    for invalid in [
        "javascript:alert(1)",
        "data:,x",
        "file:///etc",
        "\nhttps://example.org",
        "https://user@example.org",
        "http:///bad",
        "search terms",
        &format!("https://a/{}", "a".repeat(MAX_TAB_URL_BYTES)),
    ] {
        assert_eq!(normalize_address(invalid), Err(BLOCKED));
    }
}

#[derive(Serialize)]
pub struct ExtensionRow<'a> {
    pub id: &'a str,
    pub status: &'static str,
    pub digest: &'a str,
    pub requested: &'a ExtensionManifest,
    pub additions: Vec<String>,
}

impl<'a> From<&'a InstalledExtension> for ExtensionRow<'a> {
    fn from(e: &'a InstalledExtension) -> Self {
        let (status, digest, requested) = match &e.state {
            InstallState::Active => ("approved", &e.sha256_digest, &e.manifest),
            InstallState::Blocked => ("blocked", &e.sha256_digest, &e.manifest),
            InstallState::QuarantinedPendingHumanApproval(q) => {
                ("quarantined", &q.staged_digest, &q.staged_manifest)
            }
        };
        Self {
            id: &e.id,
            status,
            digest,
            requested,
            additions: QuarantinePrompt::from_installed(e, Locale::En)
                .map(|p| p.added_items)
                .unwrap_or_default(),
        }
    }
}

/// Transient UI intent only. The registry independently verifies the staged bytes.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Default)]
pub(crate) struct ApprovalIntent(Option<(String, String)>);

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
impl ApprovalIntent {
    pub fn begin(&mut self, id: &str, digest: &str) {
        self.0 = Some((id.into(), digest.into()));
    }

    pub fn matches(&self, id: &str, digest: &str) -> bool {
        self.0
            .as_ref()
            .is_some_and(|(extension, hash)| extension == id && hash == digest)
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }

    pub fn consume(&mut self, id: &str, digest: &str) -> bool {
        let valid = self.matches(id, digest);
        self.clear();
        valid
    }
}

#[test]
fn confirmation_is_cancelable_single_use_and_version_bound() {
    let mut intent = ApprovalIntent::default();
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    assert!(!intent.consume("b", "1"));
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    assert!(!intent.consume("a", "2"));
    intent.begin("a", "1");
    intent.clear();
    assert!(!intent.consume("a", "1"));
    intent.begin("a", "1");
    intent.begin("b", "2");
    assert!(!intent.matches("a", "1"));
    assert!(intent.consume("b", "2"));
    assert!(!intent.consume("b", "2"));
}
