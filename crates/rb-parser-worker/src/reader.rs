//! Stage K / B4 Tier-1 Offline Reader & Document HTML Sanitizer (`rb-parser-worker::reader`).
//!
//! Designed to execute exclusively inside the 3/3 OS-sandboxed `rb-parser-worker` process
//! (macOS Seatbelt, Linux seccomp-bpf/Landlock, Windows zero-capability AppContainer + Job Object).
//!
//! Security guarantees:
//! 1. Zero network access, zero JavaScript, zero inline CSS (`style` tag and attribute stripped),
//!    zero automatic subresource loading (`img`, `link`, `meta`, `base`, `iframe`, `svg`, `math`,
//!    `object`, `embed`, `audio`, `video`, `source`, `picture`, `form`, `input`, etc. stripped).
//! 2. Uses WHATWG HTML5 `html5ever` tokenizer with namespace-aware `RawData` (`ScriptData`,
//!    `Rawtext`, `Rcdata`) and `Plaintext` state transitions (applied ONLY in HTML namespace,
//!    never inside foreign `<svg>`/`<math>` subtrees; non-void HTML tags never self-close).
//!    `<noscript>` subtrees are unconditionally dropped as conservative defense-in-depth against
//!    JS-enabled vs JS-disabled parser mXSS divergence.
//! 3. Strict static element & attribute allowlists; every URL attribute (`a[href]`, `blockquote[cite]`,
//!    `q[cite]`) is validated via `NetworkPolicy::validate_url_syntax`, checked against
//!    `MAX_URL_ATTR_BYTES` AFTER URL canonicalization, escaped without truncation, and emitted on
//!    `<a>` with `rel="noopener noreferrer"`. Every emitted `<a href>` is tracked under
//!    `MAX_READER_LINKS` so `links` is a complete inventory of emitted hyperlinks.
//! 4. Synchronized `open_stack` + `emitted_stack` with independent `MAX_READER_DEPTH` enforcement,
//!    CR/CRLF normalization, and strict LIFO unwinding guarantee well-formed, strictly idempotent
//!    output HTML under hard input, output, node, attribute, depth, and link quotas.

use std::cell::RefCell;
use std::collections::BTreeSet;

use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use markup5ever::tendril::StrTendril;
use rb_core::crypto::sha256_hex;
use rb_core::net_policy::NetworkPolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MAX_INPUT_BYTES, MAX_NODES};

pub const MAX_READER_OUTPUT_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_READER_DEPTH: usize = 64;
pub const MAX_READER_LINKS: usize = 2_000;
pub const MAX_ATTRS_PER_TAG: usize = 64;
pub const MAX_TOTAL_ATTRS: usize = 100_000;
pub const MAX_URL_ATTR_BYTES: usize = 2_048;
pub const MAX_TITLE_CHARS: usize = 256;
pub const MAX_PREVIEW_CHARS: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReaderSanitizeError {
    #[error("input exceeds max allowed bytes ({got} > {max})")]
    InputTooLarge { got: usize, max: usize },
    #[error("invalid or disallowed source URL: {0}")]
    InvalidSourceUrl(String),
    #[error("DOM element count exceeded quota ({max})")]
    NodeQuotaExceeded { max: usize },
    #[error("DOM attribute count exceeded quota ({max})")]
    AttributeQuotaExceeded { max: usize },
    #[error("DOM nesting depth exceeded quota ({max})")]
    DepthQuotaExceeded { max: usize },
    #[error("sanitized HTML output exceeded quota ({max} bytes)")]
    OutputQuotaExceeded { max: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReaderSanitizeRequest {
    pub url: String,
    pub html: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReaderSanitizeStats {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub elements_seen: usize,
    pub elements_allowed: usize,
    pub elements_stripped: usize,
    pub attributes_stripped: usize,
    pub dangerous_urls_blocked: usize,
    pub comments_stripped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReaderPolicyProof {
    pub network_disabled: bool,
    pub javascript_disabled: bool,
    pub inline_css_disabled: bool,
    pub subresources_stripped: bool,
    pub os_sandbox: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedReaderDocument {
    pub source_url: String,
    pub title: String,
    pub sanitized_html: String,
    pub plain_text_preview: String,
    pub links: Vec<String>,
    pub content_sha256: String,
    pub stats: ReaderSanitizeStats,
    pub policy_proof: ReaderPolicyProof,
}

fn canonical_allowed_container_tag(name: &str) -> Option<&'static str> {
    match name {
        "article" => Some("article"),
        "section" => Some("section"),
        "header" => Some("header"),
        "footer" => Some("footer"),
        "main" => Some("main"),
        "aside" => Some("aside"),
        "nav" => Some("nav"),
        "h1" => Some("h1"),
        "h2" => Some("h2"),
        "h3" => Some("h3"),
        "h4" => Some("h4"),
        "h5" => Some("h5"),
        "h6" => Some("h6"),
        "p" => Some("p"),
        "blockquote" => Some("blockquote"),
        "pre" => Some("pre"),
        "ul" => Some("ul"),
        "ol" => Some("ol"),
        "li" => Some("li"),
        "dl" => Some("dl"),
        "dt" => Some("dt"),
        "dd" => Some("dd"),
        "figure" => Some("figure"),
        "figcaption" => Some("figcaption"),
        "table" => Some("table"),
        "thead" => Some("thead"),
        "tbody" => Some("tbody"),
        "tfoot" => Some("tfoot"),
        "tr" => Some("tr"),
        "th" => Some("th"),
        "td" => Some("td"),
        "caption" => Some("caption"),
        "details" => Some("details"),
        "summary" => Some("summary"),
        "a" => Some("a"),
        "em" => Some("em"),
        "strong" => Some("strong"),
        "b" => Some("b"),
        "i" => Some("i"),
        "u" => Some("u"),
        "s" => Some("s"),
        "code" => Some("code"),
        "kbd" => Some("kbd"),
        "samp" => Some("samp"),
        "var" => Some("var"),
        "mark" => Some("mark"),
        "small" => Some("small"),
        "sub" => Some("sub"),
        "sup" => Some("sup"),
        "abbr" => Some("abbr"),
        "cite" => Some("cite"),
        "q" => Some("q"),
        "time" => Some("time"),
        "span" => Some("span"),
        "div" => Some("div"),
        _ => None,
    }
}

fn canonical_allowed_void_tag(name: &str) -> Option<&'static str> {
    match name {
        "br" => Some("br"),
        "hr" => Some("hr"),
        "wbr" => Some("wbr"),
        _ => None,
    }
}

fn is_html_void_tag(name: &str) -> bool {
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
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_foreign_root_tag(name: &str) -> bool {
    matches!(name, "svg" | "math")
}

fn is_subtree_drop_container(name: &str) -> bool {
    matches!(
        name,
        "script"
            | "style"
            | "noscript"
            | "noembed"
            | "noframes"
            | "iframe"
            | "xmp"
            | "textarea"
            | "svg"
            | "math"
            | "template"
            | "object"
            | "applet"
            | "form"
            | "select"
            | "option"
            | "optgroup"
            | "button"
            | "canvas"
            | "audio"
            | "video"
            | "picture"
            | "frameset"
            | "frame"
            | "dialog"
    )
}

fn html_raw_tokenizer_transition(name: &str) -> Option<TokenSinkResult<()>> {
    match name {
        "script" => Some(TokenSinkResult::RawData(RawKind::ScriptData)),
        "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => {
            Some(TokenSinkResult::RawData(RawKind::Rawtext))
        }
        "textarea" | "title" => Some(TokenSinkResult::RawData(RawKind::Rcdata)),
        "plaintext" => Some(TokenSinkResult::Plaintext),
        _ => None,
    }
}

/// Escape text node content and normalize CR/CRLF (`\r`, `\r\n`) to `\n` so decoded character
/// references like `&#13;` remain strictly idempotent across re-parsing.
fn escape_html_text(raw: &str, out: &mut String, max_bytes: usize) -> bool {
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\0' {
            continue;
        }
        let normalized = if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            '\n'
        } else {
            ch
        };
        let piece: &str = match normalized {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#39;",
            _ => {
                if out.len() + normalized.len_utf8() > max_bytes {
                    return false;
                }
                out.push(normalized);
                continue;
            }
        };
        if out.len() + piece.len() > max_bytes {
            return false;
        }
        out.push_str(piece);
    }
    true
}

/// Escape an already-validated attribute value WITHOUT truncation (used for canonical URLs).
fn escape_html_attr_untruncated(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() && ch != ' ' {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape a bounded free-text attribute (such as `title`), normalizing CR/LF/controls cleanly.
fn escape_html_attr_bounded(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(max_chars) {
        if ch.is_control() && ch != ' ' {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Validate a reader URL attribute and enforce `MAX_URL_ATTR_BYTES` BOTH before parsing AND
/// AFTER WHATWG URL canonicalization/percent-encoding so rendered hrefs and recorded links match.
fn validate_reader_url(net_policy: &NetworkPolicy, raw: &str) -> Option<String> {
    if raw.len() > MAX_URL_ATTR_BYTES {
        return None;
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = net_policy.validate_url_syntax(trimmed).ok()?;
    let canonical = parsed.as_str();
    if canonical.len() > MAX_URL_ATTR_BYTES {
        return None;
    }
    Some(canonical.to_string())
}

fn is_valid_datetime_attr(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed.bytes().all(|b| {
            b.is_ascii_digit()
                || matches!(
                    b,
                    b'-' | b':' | b'T' | b't' | b'Z' | b'z' | b'+' | b'.' | b' '
                )
        })
}

struct ReaderSinkState {
    net_policy: NetworkPolicy,
    open_stack: Vec<String>,
    skip_stack: Vec<String>,
    /// Synchronized `(open_stack_index, tag_name)` pairs for every open emitted element.
    emitted_stack: Vec<(usize, &'static str)>,
    in_title: bool,
    in_plaintext_drop: bool,
    title: String,
    title_chars_remaining: usize,
    html_out: String,
    preview_text: String,
    preview_chars_remaining: usize,
    links_set: BTreeSet<String>,
    links: Vec<String>,
    emitted_href_count: usize,
    elements_seen: usize,
    total_attrs_seen: usize,
    elements_allowed: usize,
    elements_stripped: usize,
    attributes_stripped: usize,
    dangerous_urls_blocked: usize,
    comments_stripped: usize,
    err: Option<ReaderSanitizeError>,
}

impl ReaderSinkState {
    fn in_foreign_content(&self) -> bool {
        self.skip_stack.iter().any(|t| is_foreign_root_tag(t))
    }

    fn push_html(&mut self, s: &str) -> bool {
        if self.html_out.len() + s.len() > MAX_READER_OUTPUT_BYTES {
            self.err = Some(ReaderSanitizeError::OutputQuotaExceeded {
                max: MAX_READER_OUTPUT_BYTES,
            });
            return false;
        }
        self.html_out.push_str(s);
        true
    }

    /// Close all emitted elements whose `open_stack` index is `>= cut_pos` in exact LIFO order.
    fn unwind_emitted_from_open_pos(&mut self, cut_pos: usize) {
        while let Some(&(open_idx, open_tag)) = self.emitted_stack.last() {
            if open_idx < cut_pos {
                break;
            }
            self.emitted_stack.pop();
            let closing = format!("</{open_tag}>");
            if !self.push_html(&closing) {
                return;
            }
        }
    }

    /// Unwind `open_stack` to the innermost matching `name` and close every emitted descendant
    /// whose `open_stack` index is `>= pos` in exact LIFO order (single authoritative unwind —
    /// eliminates double-unwinding on nested same-named tags).
    fn pop_matching_open(&mut self, name: &str) {
        if let Some(pos) = self.open_stack.iter().rposition(|t| t == name) {
            self.open_stack.truncate(pos);
            self.unwind_emitted_from_open_pos(pos);
        }
    }

    fn pop_matching_skip(stack: &mut Vec<String>, name: &str) {
        if let Some(pos) = stack.iter().rposition(|t| t == name) {
            stack.truncate(pos);
        }
    }

    /// Enforce `MAX_READER_LINKS` on total emitted `<a href>` attributes so both emitted hyperlinks
    /// and the deduplicated `links` inventory are strictly bounded (`<= MAX_READER_LINKS`).
    fn try_record_emitted_link(&mut self, canonical_url: &str) -> bool {
        if self.emitted_href_count >= MAX_READER_LINKS {
            return false;
        }
        self.emitted_href_count += 1;
        if self.links_set.insert(canonical_url.to_string()) {
            self.links.push(canonical_url.to_string());
        }
        true
    }
}

struct ReaderSink {
    state: RefCell<ReaderSinkState>,
}

impl ReaderSink {
    fn new() -> Self {
        Self {
            state: RefCell::new(ReaderSinkState {
                net_policy: NetworkPolicy::default(),
                open_stack: Vec::new(),
                skip_stack: Vec::new(),
                emitted_stack: Vec::new(),
                in_title: false,
                in_plaintext_drop: false,
                title: String::new(),
                title_chars_remaining: MAX_TITLE_CHARS * 2,
                html_out: String::new(),
                preview_text: String::new(),
                preview_chars_remaining: MAX_PREVIEW_CHARS * 2,
                links_set: BTreeSet::new(),
                links: Vec::new(),
                emitted_href_count: 0,
                elements_seen: 0,
                total_attrs_seen: 0,
                elements_allowed: 0,
                elements_stripped: 0,
                attributes_stripped: 0,
                dangerous_urls_blocked: 0,
                comments_stripped: 0,
                err: None,
            }),
        }
    }
}

impl TokenSink for ReaderSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let mut st = self.state.borrow_mut();
        if st.err.is_some() || st.in_plaintext_drop {
            return TokenSinkResult::Continue;
        }

        match token {
            Token::CommentToken(_) => {
                st.comments_stripped += 1;
                TokenSinkResult::Continue
            }
            Token::DoctypeToken(_) | Token::NullCharacterToken | Token::ParseError(_) => {
                TokenSinkResult::Continue
            }
            Token::EOFToken => TokenSinkResult::Continue,
            Token::TagToken(tag) => {
                let name = str::to_ascii_lowercase(&tag.name);
                match tag.kind {
                    TagKind::StartTag => {
                        st.elements_seen += 1;
                        if st.elements_seen > MAX_NODES {
                            st.err =
                                Some(ReaderSanitizeError::NodeQuotaExceeded { max: MAX_NODES });
                            return TokenSinkResult::Continue;
                        }
                        if tag.attrs.len() > MAX_ATTRS_PER_TAG {
                            st.err = Some(ReaderSanitizeError::AttributeQuotaExceeded {
                                max: MAX_ATTRS_PER_TAG,
                            });
                            return TokenSinkResult::Continue;
                        }
                        st.total_attrs_seen = st.total_attrs_seen.saturating_add(tag.attrs.len());
                        if st.total_attrs_seen > MAX_TOTAL_ATTRS {
                            st.err = Some(ReaderSanitizeError::AttributeQuotaExceeded {
                                max: MAX_TOTAL_ATTRS,
                            });
                            return TokenSinkResult::Continue;
                        }

                        let in_foreign = st.in_foreign_content();

                        // `<plaintext>` only switches tokenizer state in HTML namespace!
                        if !in_foreign && name == "plaintext" {
                            st.elements_stripped += 1;
                            st.in_plaintext_drop = true;
                            return TokenSinkResult::Plaintext;
                        }

                        // HTML rawtext/RCDATA/ScriptData transitions apply ONLY in HTML namespace,
                        // NEVER inside foreign `<svg>` or `<math>` content!
                        let raw_transition = if in_foreign {
                            None
                        } else {
                            html_raw_tokenizer_transition(&name)
                        };
                        let void_tag = !in_foreign && is_html_void_tag(&name);
                        // Per WHATWG HTML5: in HTML namespace, non-void elements NEVER self-close
                        // (`<form/>`, `<template/>`, `<script/>` all open containers!). In foreign
                        // content (`<svg>`, `<math>`), XML self-closing syntax IS honored!
                        let effective_self_closing =
                            (in_foreign || is_foreign_root_tag(&name)) && tag.self_closing;

                        let pushed_open_idx = if !effective_self_closing && !void_tag {
                            let idx = st.open_stack.len();
                            st.open_stack.push(name.clone());
                            if st.open_stack.len() > MAX_READER_DEPTH {
                                st.err = Some(ReaderSanitizeError::DepthQuotaExceeded {
                                    max: MAX_READER_DEPTH,
                                });
                                return TokenSinkResult::Continue;
                            }
                            Some(idx)
                        } else {
                            None
                        };

                        // Already inside a dropped subtree (e.g. `<svg>`, `<math>`, `<template>`, `<form>`).
                        if !st.skip_stack.is_empty() {
                            st.elements_stripped += 1;
                            if !effective_self_closing && !void_tag {
                                st.skip_stack.push(name);
                            }
                            return raw_transition.unwrap_or(TokenSinkResult::Continue);
                        }

                        // Capture HTML `<title>` text separately; never emit `<title>` into body HTML.
                        if name == "title" {
                            st.elements_stripped += 1;
                            if !effective_self_closing {
                                st.in_title = true;
                            }
                            return raw_transition.unwrap_or(TokenSinkResult::Continue);
                        }

                        // Drop entire active/foreign/form/rawtext subtrees.
                        if is_subtree_drop_container(&name) {
                            st.elements_stripped += 1;
                            if !effective_self_closing && !void_tag {
                                st.skip_stack.push(name);
                            }
                            return raw_transition.unwrap_or(TokenSinkResult::Continue);
                        }

                        // Allowed void typography tags (`br`, `hr`, `wbr`).
                        if let Some(allowed_void) = canonical_allowed_void_tag(&name) {
                            st.elements_allowed += 1;
                            st.attributes_stripped += tag.attrs.len();
                            let snippet = format!("<{allowed_void}>");
                            let _ = st.push_html(&snippet);
                            return TokenSinkResult::Continue;
                        }

                        // Allowed container tags.
                        let Some(allowed_tag) = canonical_allowed_container_tag(&name) else {
                            st.elements_stripped += 1;
                            st.attributes_stripped += tag.attrs.len();
                            return TokenSinkResult::Continue;
                        };

                        // Independently enforce `MAX_READER_DEPTH` on emitted output nesting!
                        if st.emitted_stack.len() >= MAX_READER_DEPTH {
                            st.err = Some(ReaderSanitizeError::DepthQuotaExceeded {
                                max: MAX_READER_DEPTH,
                            });
                            return TokenSinkResult::Continue;
                        }

                        // Disallow nested `<a>` interactive links in reader output.
                        if allowed_tag == "a" && st.emitted_stack.iter().any(|&(_, t)| t == "a") {
                            st.elements_stripped += 1;
                            st.attributes_stripped += tag.attrs.len();
                            return TokenSinkResult::Continue;
                        }

                        // Filter attributes against strict per-tag allowlist.
                        let mut emitted_attrs: Vec<(&'static str, String)> = Vec::new();
                        let mut seen_attr_names: BTreeSet<&'static str> = BTreeSet::new();
                        let mut has_valid_href = false;

                        for attr in &tag.attrs {
                            let attr_name = str::to_ascii_lowercase(&attr.name.local);
                            let raw_val: &str = &attr.value;
                            match (allowed_tag, attr_name.as_str()) {
                                ("a", "href") => {
                                    if seen_attr_names.insert("href") {
                                        if let Some(clean_url) =
                                            validate_reader_url(&st.net_policy, raw_val)
                                        {
                                            if st.try_record_emitted_link(&clean_url) {
                                                has_valid_href = true;
                                                emitted_attrs.push((
                                                    "href",
                                                    escape_html_attr_untruncated(&clean_url),
                                                ));
                                            } else {
                                                st.attributes_stripped += 1;
                                            }
                                        } else {
                                            st.dangerous_urls_blocked += 1;
                                            st.attributes_stripped += 1;
                                        }
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("blockquote" | "q", "cite") => {
                                    if seen_attr_names.insert("cite") {
                                        if let Some(clean_url) =
                                            validate_reader_url(&st.net_policy, raw_val)
                                        {
                                            emitted_attrs.push((
                                                "cite",
                                                escape_html_attr_untruncated(&clean_url),
                                            ));
                                        } else {
                                            st.dangerous_urls_blocked += 1;
                                            st.attributes_stripped += 1;
                                        }
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("a" | "abbr", "title") => {
                                    if seen_attr_names.insert("title") {
                                        let escaped = escape_html_attr_bounded(raw_val.trim(), 256);
                                        if !escaped.is_empty() {
                                            emitted_attrs.push(("title", escaped));
                                        } else {
                                            st.attributes_stripped += 1;
                                        }
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("th" | "td", "colspan") => {
                                    if seen_attr_names.insert("colspan")
                                        && let Ok(n) = raw_val.trim().parse::<u16>()
                                        && (1..=32).contains(&n)
                                    {
                                        emitted_attrs.push(("colspan", n.to_string()));
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("th" | "td", "rowspan") => {
                                    if seen_attr_names.insert("rowspan")
                                        && let Ok(n) = raw_val.trim().parse::<u16>()
                                        && (1..=32).contains(&n)
                                    {
                                        emitted_attrs.push(("rowspan", n.to_string()));
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("ol", "start") => {
                                    if seen_attr_names.insert("start")
                                        && let Ok(n) = raw_val.trim().parse::<i32>()
                                        && (1..=100_000).contains(&n)
                                    {
                                        emitted_attrs.push(("start", n.to_string()));
                                    } else {
                                        st.attributes_stripped += 1;
                                    }
                                }
                                ("time", "datetime")
                                    if seen_attr_names.insert("datetime")
                                        && is_valid_datetime_attr(raw_val) =>
                                {
                                    emitted_attrs.push((
                                        "datetime",
                                        escape_html_attr_bounded(raw_val.trim(), 64),
                                    ));
                                }
                                _ => {
                                    st.attributes_stripped += 1;
                                }
                            }
                        }

                        if has_valid_href {
                            emitted_attrs.push(("rel", "noopener noreferrer".to_string()));
                        }

                        st.elements_allowed += 1;
                        let mut open_tag_str = format!("<{allowed_tag}");
                        for (k, v) in emitted_attrs {
                            open_tag_str.push(' ');
                            open_tag_str.push_str(k);
                            open_tag_str.push_str("=\"");
                            open_tag_str.push_str(&v);
                            open_tag_str.push('"');
                        }
                        open_tag_str.push('>');
                        if !st.push_html(&open_tag_str) {
                            return TokenSinkResult::Continue;
                        }
                        if let Some(open_idx) = pushed_open_idx {
                            st.emitted_stack.push((open_idx, allowed_tag));
                        } else {
                            let closing = format!("</{allowed_tag}>");
                            let _ = st.push_html(&closing);
                        }
                        TokenSinkResult::Continue
                    }
                    TagKind::EndTag => {
                        if !st.skip_stack.is_empty() {
                            ReaderSinkState::pop_matching_skip(&mut st.skip_stack, &name);
                            st.pop_matching_open(&name);
                            return TokenSinkResult::Continue;
                        }
                        if name == "title" {
                            st.in_title = false;
                            st.pop_matching_open(&name);
                            return TokenSinkResult::Continue;
                        }
                        st.pop_matching_open(&name);
                        TokenSinkResult::Continue
                    }
                }
            }
            Token::CharacterTokens(chars) => {
                if !st.skip_stack.is_empty() {
                    return TokenSinkResult::Continue;
                }
                let s: &str = &chars;
                if st.in_title {
                    for ch in s.chars() {
                        if st.title_chars_remaining == 0 {
                            break;
                        }
                        if ch != '\0' && (!ch.is_control() || ch.is_whitespace()) {
                            st.title.push(ch);
                            st.title_chars_remaining -= 1;
                        }
                    }
                    return TokenSinkResult::Continue;
                }
                if !escape_html_text(s, &mut st.html_out, MAX_READER_OUTPUT_BYTES) {
                    st.err = Some(ReaderSanitizeError::OutputQuotaExceeded {
                        max: MAX_READER_OUTPUT_BYTES,
                    });
                    return TokenSinkResult::Continue;
                }
                if st.preview_chars_remaining > 0 {
                    for ch in s.chars() {
                        if st.preview_chars_remaining == 0 {
                            break;
                        }
                        if ch != '\0' && (!ch.is_control() || ch.is_whitespace()) {
                            st.preview_text.push(ch);
                            st.preview_chars_remaining -= 1;
                        }
                    }
                }
                TokenSinkResult::Continue
            }
        }
    }
}

fn collapse_ws_bounded(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in s.chars() {
        if ch == '\0' {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space && count < max_chars {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
        } else if !ch.is_control() {
            if count >= max_chars {
                break;
            }
            out.push(ch);
            count += 1;
            prev_space = false;
        }
    }
    out.trim_end().to_string()
}

/// Sanitize untrusted HTML into a strictly balanced, zero-JS, zero-CSS, zero-subresource
/// B4 Tier-1 Offline Reader document.
pub fn sanitize_reader_html(
    req: &ReaderSanitizeRequest,
) -> Result<SanitizedReaderDocument, ReaderSanitizeError> {
    if req.html.len() > MAX_INPUT_BYTES {
        return Err(ReaderSanitizeError::InputTooLarge {
            got: req.html.len(),
            max: MAX_INPUT_BYTES,
        });
    }
    let net_policy = NetworkPolicy::default();
    net_policy
        .validate_url_syntax(&req.url)
        .map_err(|e| ReaderSanitizeError::InvalidSourceUrl(e.to_string()))?;
    let source_url = net_policy.sanitize_url_for_log(&req.url);

    let sink = ReaderSink::new();
    let tok = Tokenizer::new(sink, TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(&req.html));
    let _ = tok.feed(&input);
    tok.end();

    let mut st = tok.sink.state.into_inner();
    if let Some(err) = st.err {
        return Err(err);
    }

    // Close all remaining open allowlisted tags in exact LIFO order so output is always balanced.
    while let Some((_, open_tag)) = st.emitted_stack.pop() {
        let closing = format!("</{open_tag}>");
        if !st.push_html(&closing) {
            return Err(st.err.unwrap_or(ReaderSanitizeError::OutputQuotaExceeded {
                max: MAX_READER_OUTPUT_BYTES,
            }));
        }
    }

    let title = collapse_ws_bounded(&st.title, MAX_TITLE_CHARS);
    let plain_text_preview = collapse_ws_bounded(&st.preview_text, MAX_PREVIEW_CHARS);
    let sanitized_html = st.html_out.trim().to_string();
    let canonical = serde_json::json!({
        "source_url": &source_url,
        "title": &title,
        "sanitized_html": &sanitized_html,
        "links": &st.links,
    });
    let content_sha256 = sha256_hex(canonical.to_string().as_bytes());
    let output_bytes = sanitized_html.len();

    Ok(SanitizedReaderDocument {
        source_url,
        title,
        sanitized_html,
        plain_text_preview,
        links: st.links,
        content_sha256,
        stats: ReaderSanitizeStats {
            input_bytes: req.html.len(),
            output_bytes,
            elements_seen: st.elements_seen,
            elements_allowed: st.elements_allowed,
            elements_stripped: st.elements_stripped,
            attributes_stripped: st.attributes_stripped,
            dangerous_urls_blocked: st.dangerous_urls_blocked,
            comments_stripped: st.comments_stripped,
        },
        policy_proof: ReaderPolicyProof {
            network_disabled: true,
            javascript_disabled: true,
            inline_css_disabled: true,
            subresources_stripped: true,
            // Populated ONLY when verified live inside the OS-sandboxed `rb-parser-worker`!
            os_sandbox: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_xss_mxss_rawtext_subresources_css_and_ssrf_urls_and_is_idempotent() {
        let hostile = r#"<!doctype html>
        <!-- secret comment -->
        <html>
          <head>
            <title>Reader <b>Title</b></title>
            <base href="https://evil.example/">
            <meta http-equiv="refresh" content="0;url=https://evil.example/">
            <link rel="stylesheet" href="https://tracker.example/x.css">
            <style>/* <style> */ body { background: url(https://tracker.example/px); }</style>
            <script/>alert(999)</script>
            <script>const x = "<p>fake</p>"; alert(1);</script>
          </head>
          <body onload="alert(1)" style="color:red">
            <article id="main" class="pwn" onclick="evil()">
              <h1>Clean Heading</h1>
              <p>Safe <b>bold <i>italic</b> text</i>&#13;&#10; &amp; quotes "ok".</p>
              <noscript><img src="https://tracker.example/beacon.png" onerror="alert(2)"></noscript>
              <svg><style/>svg_hidden<script/>svg_hidden2</svg>
              <math><mtext><img src=x onerror=alert(5)></mtext></math>
              <template/>tpl_secret</template>
              <form/>form_secret<input type="password" value="TOP_SECRET"></form>
              <iframe srcdoc="<script>alert(7)</script>"></iframe>
              <img src="https://tracker.example/1x1.gif" alt="pixel">
              <a href="javascript:alert(8)" onclick="alert(9)">JS Link</a>
              <a href="	java&#x0a;script:alert(10)">Obfuscated JS</a>
              <a href="data:text/html,<script>alert(11)</script>">Data Link</a>
              <a href="file:///etc/passwd">File Link</a>
              <a href="http://127.0.0.1:8080/admin">Loopback Link</a>
              <a href="http://169.254.169.254/latest/meta-data/">IMDS Link</a>
              <a href="https://user:pass@example.com/secret">Userinfo Link</a>
              <a href="https://example.com/article?a=1&amp;b=2" rel="opener" target="_blank" title="Good">Read More<a href="https://nested.example/">Nested</a></a>
              <table><tr><td colspan="2" rowspan="999" style="width:1px">Cell</td></tr></table>
              <time datetime="2026-12-13T12:00:00Z">Today</time>
            </article>
          </body>
        </html>"#;

        let doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/story?token=secret#frag".into(),
            html: hostile.into(),
        })
        .unwrap();

        // Source URL sanitized (query/fragment stripped).
        assert_eq!(doc.source_url, "https://example.com/story");
        assert!(!doc.source_url.contains("token=secret"));
        assert_eq!(doc.title, "Reader <b>Title</b>");
        assert!(doc.policy_proof.os_sandbox.is_none());

        // Zero active content, CSS, subresources, comments, CRs, or dangerous URLs in sanitized HTML.
        let h = &doc.sanitized_html;
        assert!(!h.contains('\r'), "CR characters must be normalized to LF");
        for forbidden in [
            "<script",
            "<style",
            "<svg",
            "<math",
            "<noscript",
            "<template",
            "<iframe",
            "<form",
            "<input",
            "<img",
            "<link",
            "<meta",
            "<base",
            "alert(",
            "TOP_SECRET",
            "svg_hidden",
            "tpl_secret",
            "form_secret",
            "tracker.example",
            "evil.example",
            "javascript:",
            "data:text/html",
            "file://",
            "127.0.0.1",
            "169.254.169.254",
            "user:pass",
            "onclick",
            "onload",
            "onerror",
            "style=",
            "target=",
            "secret comment",
            "rowspan=\"999\"",
        ] {
            assert!(
                !h.to_ascii_lowercase()
                    .contains(&forbidden.to_ascii_lowercase()),
                "sanitized HTML leaked forbidden token `{forbidden}`:\n{h}"
            );
        }

        // Allowed typography & strictly validated link preserved with `rel="noopener noreferrer"`.
        assert!(h.contains("<h1>Clean Heading</h1>"));
        assert!(h.contains("<b>bold <i>italic</i></b>"));
        assert!(h.contains(
            r#"<a href="https://example.com/article?a=1&amp;b=2" title="Good" rel="noopener noreferrer">Read MoreNested</a>"#
        ));
        assert!(h.contains(r#"<td colspan="2">Cell</td>"#));
        assert!(h.contains(r#"<time datetime="2026-12-13T12:00:00Z">Today</time>"#));
        assert_eq!(doc.links, vec!["https://example.com/article?a=1&b=2"]);
        assert_eq!(doc.stats.comments_stripped, 1);
        assert!(doc.stats.dangerous_urls_blocked >= 7);

        // Strict pure-HTML idempotence (independent of `<title>` reconstruction).
        let second_html = sanitize_reader_html(&ReaderSanitizeRequest {
            url: doc.source_url.clone(),
            html: doc.sanitized_html.clone(),
        })
        .unwrap();
        assert_eq!(second_html.sanitized_html, doc.sanitized_html);
        assert_eq!(second_html.links, doc.links);
        assert_eq!(second_html.title, "");

        // Re-sanitizing with escaped `<title>` produces identical HTML, links, title, and SHA-256!
        let mut escaped_title = String::new();
        assert!(escape_html_text(&doc.title, &mut escaped_title, 4096));
        let second_full = sanitize_reader_html(&ReaderSanitizeRequest {
            url: doc.source_url.clone(),
            html: format!("<title>{escaped_title}</title>{}", doc.sanitized_html),
        })
        .unwrap();
        assert_eq!(second_full.title, doc.title);
        assert_eq!(second_full.sanitized_html, doc.sanitized_html);
        assert_eq!(second_full.content_sha256, doc.content_sha256);
    }

    #[test]
    fn enforces_synchronized_emitted_depth_post_canonical_url_limit_and_link_quota() {
        // 0. Nested same-named tags with intervening text MUST preserve exact structure and be
        // strictly idempotent (no double-unwinding regression)!
        let nested_divs = "<div><div><div>x</div>tail</div></div>";
        let n1 = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: nested_divs.into(),
        })
        .unwrap();
        assert_eq!(n1.sanitized_html, nested_divs);
        let n2 = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: n1.sanitized_html.clone(),
        })
        .unwrap();
        assert_eq!(n2.sanitized_html, nested_divs);
        assert_eq!(n2.content_sha256, n1.content_sha256);

        // 1. Misnested stripped ancestor closing MUST unwind allowed descendants (MAJOR #2)!
        let misnested = "<custom><div><span>inside</custom><p>after</p>";
        let doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: misnested.into(),
        })
        .unwrap();
        assert_eq!(
            doc.sanitized_html,
            "<div><span>inside</span></div><p>after</p>"
        );
        // Repeated `<custom><div></custom>` MUST NOT accumulate unbounded emitted depth!
        let repeated_misnested = "<custom><div></custom>".repeat(MAX_READER_DEPTH + 20);
        let rep_doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: repeated_misnested,
        })
        .unwrap();
        // Re-sanitizing the accepted output MUST ALSO pass depth checks and be idempotent!
        let rep_doc2 = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: rep_doc.sanitized_html.clone(),
        })
        .unwrap();
        assert_eq!(rep_doc2.sanitized_html, rep_doc.sanitized_html);

        // 2. Unicode URL that is < 2048 bytes raw but > 2048 bytes AFTER percent-encoding MUST be rejected (MAJOR #3)!
        // 'é' is 2 bytes UTF-8 -> "%C3%A9" (6 bytes, 3x expansion): 400 × 'é' = 800 raw bytes -> 2400 encoded bytes!
        let expanding_url = format!("https://example.com/{}", "é".repeat(400));
        assert!(expanding_url.len() < MAX_URL_ATTR_BYTES);
        let url_doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: format!(r#"<a href="{expanding_url}">Expanded</a>"#),
        })
        .unwrap();
        assert!(url_doc.links.is_empty());
        assert_eq!(url_doc.sanitized_html, "<a>Expanded</a>");
        assert_eq!(url_doc.stats.dangerous_urls_blocked, 1);

        // 3. Link quota (MAX_READER_LINKS) strips excess hrefs (both distinct and repeated)!
        let mut many_links = String::new();
        for i in 0..(MAX_READER_LINKS + 5) {
            many_links.push_str(&format!(r#"<a href="https://example.com/p/{i}">L</a>"#));
        }
        let link_doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: many_links,
        })
        .unwrap();
        assert_eq!(link_doc.links.len(), MAX_READER_LINKS);
        assert!(
            !link_doc
                .sanitized_html
                .contains(&format!("https://example.com/p/{}", MAX_READER_LINKS))
        );

        let repeated_links =
            r#"<a href="https://example.com/same">L</a>"#.repeat(MAX_READER_LINKS + 5);
        let rep_link_doc = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: repeated_links,
        })
        .unwrap();
        assert_eq!(rep_link_doc.links, vec!["https://example.com/same"]);
        assert_eq!(
            rep_link_doc
                .sanitized_html
                .matches(r#"href="https://example.com/same""#)
                .count(),
            MAX_READER_LINKS
        );
        // Re-sanitizing the bounded link output (including generated `rel` attributes) succeeds!
        let rep_link_doc2 = sanitize_reader_html(&ReaderSanitizeRequest {
            url: "https://example.com/".into(),
            html: rep_link_doc.sanitized_html.clone(),
        })
        .unwrap();
        assert_eq!(rep_link_doc2.sanitized_html, rep_link_doc.sanitized_html);
    }

    #[test]
    fn enforces_source_url_depth_attribute_and_output_quotas() {
        assert!(matches!(
            sanitize_reader_html(&ReaderSanitizeRequest {
                url: "http://169.254.169.254/latest/meta-data/".into(),
                html: "<p>hi</p>".into(),
            }),
            Err(ReaderSanitizeError::InvalidSourceUrl(_))
        ));

        let deep = format!(
            "{}{}",
            "<div></span>".repeat(MAX_READER_DEPTH + 5),
            "</div>".repeat(MAX_READER_DEPTH + 5)
        );
        assert_eq!(
            sanitize_reader_html(&ReaderSanitizeRequest {
                url: "https://example.com/".into(),
                html: deep,
            }),
            Err(ReaderSanitizeError::DepthQuotaExceeded {
                max: MAX_READER_DEPTH
            })
        );

        let many_attrs = format!(
            "<p {}>hi</p>",
            (0..=MAX_ATTRS_PER_TAG)
                .map(|i| format!("a{i}=\"1\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(
            sanitize_reader_html(&ReaderSanitizeRequest {
                url: "https://example.com/".into(),
                html: many_attrs,
            }),
            Err(ReaderSanitizeError::AttributeQuotaExceeded {
                max: MAX_ATTRS_PER_TAG
            })
        );

        // Aggregate attribute quota (MAX_TOTAL_ATTRS) across many valid-sized tags MUST fail closed!
        let tag_with_50_attrs = format!(
            "<p {}>x</p>",
            (0..50)
                .map(|i| format!("a{i}=\"1\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let aggregate_attrs = tag_with_50_attrs.repeat((MAX_TOTAL_ATTRS / 50) + 1);
        assert_eq!(
            sanitize_reader_html(&ReaderSanitizeRequest {
                url: "https://example.com/".into(),
                html: aggregate_attrs,
            }),
            Err(ReaderSanitizeError::AttributeQuotaExceeded {
                max: MAX_TOTAL_ATTRS
            })
        );

        // Output amplification via `&` -> `&amp;` (5x) MUST trigger OutputQuotaExceeded cleanly!
        let amp_bomb = "&".repeat(MAX_READER_OUTPUT_BYTES / 4);
        assert_eq!(
            sanitize_reader_html(&ReaderSanitizeRequest {
                url: "https://example.com/".into(),
                html: amp_bomb,
            }),
            Err(ReaderSanitizeError::OutputQuotaExceeded {
                max: MAX_READER_OUTPUT_BYTES
            })
        );
    }
}
