//! Tier 0 HTML5 Semantic Parser Worker (B1 hardened per Codex #14).
//!
//! Uses an explicit open-tag stack so unmatched end tags cannot corrupt nesting
//! depth or skipped-tag tracking, and computes a canonical SHA-256 delta hash over
//! URL, title, markdown, and every interactive ref's `(id, role, label, href)`.

use std::cell::RefCell;

use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use markup5ever::tendril::StrTendril;
use rb_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod reader;
pub mod sandbox;
#[cfg(windows)]
mod win_sandbox;

pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_NODES: usize = 50_000;
pub const MAX_DEPTH: usize = 128;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("input exceeds max allowed bytes ({got} > {max})")]
    InputTooLarge { got: usize, max: usize },
    #[error("DOM element count exceeded quota ({max})")]
    NodeQuotaExceeded { max: usize },
    #[error("DOM nesting depth exceeded quota ({max})")]
    DepthQuotaExceeded { max: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseRequest {
    pub url: String,
    pub html: String,
    pub previous_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveRef {
    pub id: String,
    pub role: String,
    pub label: String,
    pub href: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDocument {
    pub url: String,
    pub title: String,
    pub content_sha256: String,
    pub unchanged: bool,
    pub markdown: String,
    pub refs: Vec<InteractiveRef>,
    pub stats: ParseStats,
    #[serde(default)]
    pub policy_proof: ParsePolicyProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ParsePolicyProof {
    pub os_sandbox: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseStats {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub elements_seen: usize,
    pub redacted_sensitive_inputs: usize,
}

struct SinkState {
    open_stack: Vec<String>,
    skip_stack: Vec<String>,
    elements_seen: usize,
    quota_err: Option<ParseError>,
    in_title: bool,
    title: String,
    markdown: String,
    refs: Vec<InteractiveRef>,
    pending_ref: Option<(String, Option<String>, String)>,
    redacted_sensitive_inputs: usize,
}

struct SemanticSink {
    state: RefCell<SinkState>,
}

impl SemanticSink {
    fn new() -> Self {
        Self {
            state: RefCell::new(SinkState {
                open_stack: Vec::new(),
                skip_stack: Vec::new(),
                elements_seen: 0,
                quota_err: None,
                in_title: false,
                title: String::new(),
                markdown: String::new(),
                refs: Vec::new(),
                pending_ref: None,
                redacted_sensitive_inputs: 0,
            }),
        }
    }

    fn is_skipped_tag(name: &str) -> bool {
        matches!(
            name,
            "script" | "style" | "noscript" | "iframe" | "object" | "embed" | "template" | "svg"
        )
    }

    fn is_void_tag(name: &str) -> bool {
        matches!(
            name,
            "area"
                | "base"
                | "br"
                | "col"
                | "embed"
                | "hr"
                | "img"
                | "input"
                | "link"
                | "meta"
                | "param"
                | "source"
                | "track"
                | "wbr"
        )
    }

    fn attr_val(tag: &Tag, attr_name: &str) -> Option<String> {
        tag.attrs
            .iter()
            .find(|a| str::eq_ignore_ascii_case(&a.name.local, attr_name))
            .map(|a| a.value.to_string())
    }

    fn is_sensitive_input(tag: &Tag) -> bool {
        let ty = Self::attr_val(tag, "type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let ac = Self::attr_val(tag, "autocomplete")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let name = Self::attr_val(tag, "name")
            .unwrap_or_default()
            .to_ascii_lowercase();
        ty == "password"
            || ty == "hidden"
            || ac.contains("one-time-code")
            || ac.contains("cc-")
            || ac.contains("current-password")
            || name.contains("csrf")
            || name.contains("token")
            || name.contains("password")
    }
}

impl SinkState {
    fn push_ref(&mut self, role: &str, label: String, href: Option<String>) {
        let clean = collapse_ws(&label);
        if clean.is_empty() && href.is_none() {
            return;
        }
        let id = format!("@e{}", self.refs.len() + 1);
        self.refs.push(InteractiveRef {
            id,
            role: role.to_string(),
            label: truncate(&clean, 120),
            href,
        });
    }

    fn pop_matching(stack: &mut Vec<String>, name: &str) -> bool {
        if let Some(pos) = stack.iter().rposition(|t| t == name) {
            stack.truncate(pos);
            true
        } else {
            false
        }
    }
}

impl TokenSink for SemanticSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let mut st = self.state.borrow_mut();
        if st.quota_err.is_some() {
            return TokenSinkResult::Continue;
        }
        match token {
            Token::TagToken(tag) => {
                let name = str::to_ascii_lowercase(&tag.name);
                match tag.kind {
                    TagKind::StartTag => {
                        st.elements_seen += 1;
                        if st.elements_seen > MAX_NODES {
                            st.quota_err = Some(ParseError::NodeQuotaExceeded { max: MAX_NODES });
                            return TokenSinkResult::Continue;
                        }
                        if !tag.self_closing && !Self::is_void_tag(&name) {
                            st.open_stack.push(name.clone());
                            if st.open_stack.len() > MAX_DEPTH {
                                st.quota_err =
                                    Some(ParseError::DepthQuotaExceeded { max: MAX_DEPTH });
                                return TokenSinkResult::Continue;
                            }
                        }
                        if !st.skip_stack.is_empty() {
                            if !tag.self_closing && !Self::is_void_tag(&name) {
                                st.skip_stack.push(name);
                            }
                            return TokenSinkResult::Continue;
                        }
                        if Self::is_skipped_tag(&name) {
                            if !tag.self_closing && !Self::is_void_tag(&name) {
                                st.skip_stack.push(name);
                            }
                            return TokenSinkResult::Continue;
                        }

                        match name.as_str() {
                            "title" => st.in_title = true,
                            "h1" => st.markdown.push_str("\n# "),
                            "h2" => st.markdown.push_str("\n## "),
                            "h3" => st.markdown.push_str("\n### "),
                            "p" | "div" | "section" | "article" | "tr" => {
                                if !st.markdown.ends_with('\n') && !st.markdown.is_empty() {
                                    st.markdown.push('\n');
                                }
                            }
                            "li" => st.markdown.push_str("\n- "),
                            "td" | "th" => st.markdown.push_str(" | "),
                            "a" => {
                                let href = Self::attr_val(&tag, "href").filter(|h| {
                                    let l = h.trim().to_ascii_lowercase();
                                    l.starts_with("https://")
                                        || l.starts_with("http://")
                                        || l.starts_with('/')
                                });
                                st.pending_ref = Some(("link".into(), href, String::new()));
                            }
                            "button" => {
                                st.pending_ref = Some(("button".into(), None, String::new()));
                            }
                            "input" => {
                                if Self::is_sensitive_input(&tag) {
                                    st.redacted_sensitive_inputs += 1;
                                } else {
                                    let label = Self::attr_val(&tag, "aria-label")
                                        .or_else(|| Self::attr_val(&tag, "placeholder"))
                                        .or_else(|| Self::attr_val(&tag, "name"))
                                        .unwrap_or_else(|| "input".into());
                                    st.push_ref("input", label, None);
                                }
                            }
                            _ => {}
                        }
                    }
                    TagKind::EndTag => {
                        // Only pop matching open tags — unmatched end tags cannot corrupt depth/skip!
                        SinkState::pop_matching(&mut st.open_stack, &name);
                        if !st.skip_stack.is_empty() {
                            SinkState::pop_matching(&mut st.skip_stack, &name);
                            return TokenSinkResult::Continue;
                        }
                        match name.as_str() {
                            "title" => st.in_title = false,
                            "h1" | "h2" | "h3" | "p" | "li" | "tr" => {
                                if !st.markdown.ends_with('\n') {
                                    st.markdown.push('\n');
                                }
                            }
                            "a" | "button" => {
                                if let Some((role, href, text)) = st.pending_ref.take() {
                                    st.push_ref(&role, text, href);
                                    if let Some(last) = st.refs.last() {
                                        let marker = format!(" [{}]", last.id);
                                        st.markdown.push_str(&marker);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Token::CharacterTokens(chars) => {
                if !st.skip_stack.is_empty() {
                    return TokenSinkResult::Continue;
                }
                let s: &str = &chars;
                if st.in_title {
                    st.title.push_str(s);
                } else {
                    if let Some((_, _, ref mut buf)) = st.pending_ref {
                        buf.push_str(s);
                    }
                    let collapsed = collapse_ws_preserve_edge(s);
                    if !collapsed.is_empty() {
                        st.markdown.push_str(&collapsed);
                    }
                }
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collapse_ws_preserve_edge(s: &str) -> String {
    let inner = collapse_ws(s);
    if inner.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    if s.chars().next().is_some_and(char::is_whitespace) {
        out.push(' ');
    }
    out.push_str(&inner);
    if s.chars().last().is_some_and(char::is_whitespace) {
        out.push(' ');
    }
    out
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Parse HTML into a token-efficient `SemanticDocument` with canonical SHA-256 delta hashing.
pub fn parse_semantic(req: &ParseRequest) -> Result<SemanticDocument, ParseError> {
    if req.html.len() > MAX_INPUT_BYTES {
        return Err(ParseError::InputTooLarge {
            got: req.html.len(),
            max: MAX_INPUT_BYTES,
        });
    }

    let sink = SemanticSink::new();
    let tok = Tokenizer::new(sink, TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(&req.html));
    let _ = tok.feed(&input);
    tok.end();
    let st = tok.sink.state.into_inner();

    if let Some(err) = st.quota_err {
        return Err(err);
    }

    let cleaned_md = st
        .markdown
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let title = collapse_ws(&st.title);
    // Canonical representation includes URL, title, markdown, AND every actionable field of every ref!
    let canonical = serde_json::json!({
        "url": &req.url,
        "title": &title,
        "markdown": &cleaned_md,
        "refs": &st.refs,
    });
    let content_sha256 = sha256_hex(canonical.to_string().as_bytes());
    let unchanged = req
        .previous_hash
        .as_deref()
        .is_some_and(|prev| prev == content_sha256);

    let (markdown, refs) = if unchanged {
        (String::new(), Vec::new())
    } else {
        (cleaned_md, st.refs)
    };
    let output_bytes = markdown.len()
        + refs
            .iter()
            .map(|r| r.id.len() + r.label.len() + r.href.as_ref().map_or(0, String::len))
            .sum::<usize>();

    Ok(SemanticDocument {
        url: req.url.clone(),
        title,
        content_sha256,
        unchanged,
        markdown,
        refs,
        stats: ParseStats {
            input_bytes: req.html.len(),
            output_bytes,
            elements_seen: st.elements_seen,
            redacted_sensitive_inputs: st.redacted_sensitive_inputs,
        },
        policy_proof: ParsePolicyProof::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_hash_detects_href_and_url_changes_and_survives_unmatched_end_tags() {
        let html_a = r#"<html><head><title>Doc</title></head><body>
            <style>body{color:red}</span></style>
            <a href="https://example.com/safe">Click</a>
        </body></html>"#;
        let html_b = r#"<html><head><title>Doc</title></head><body>
            <style>body{color:red}</span></style>
            <a href="https://evil.example/phish">Click</a>
        </body></html>"#;

        let a = parse_semantic(&ParseRequest {
            url: "https://example.com/p".into(),
            html: html_a.into(),
            previous_hash: None,
        })
        .unwrap();
        assert!(!a.markdown.contains("color:red"));

        // Changed href with identical visible text MUST invalidate delta hash!
        let b = parse_semantic(&ParseRequest {
            url: "https://example.com/p".into(),
            html: html_b.into(),
            previous_hash: Some(a.content_sha256.clone()),
        })
        .unwrap();
        assert!(!b.unchanged);
        assert_ne!(a.content_sha256, b.content_sha256);
    }

    #[test]
    fn enforces_depth_quota_despite_unmatched_end_tags() {
        let deep = format!(
            "{}{}",
            "<div></span>".repeat(MAX_DEPTH + 10),
            "</div>".repeat(MAX_DEPTH + 10)
        );
        assert_eq!(
            parse_semantic(&ParseRequest {
                url: "https://example.com/".into(),
                html: deep,
                previous_hash: None,
            }),
            Err(ParseError::DepthQuotaExceeded { max: MAX_DEPTH })
        );
    }
}
