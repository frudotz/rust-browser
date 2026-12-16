//! Reader mode's article, on its way from a web page to `orbit://reader`.
//!
//! The script in `page_scripts/reader.js` runs inside the page, so a hostile
//! page can send anything at all. What it sends becomes a short list of plain
//! blocks here: known kinds, text, and web addresses. `extensions/reader.js`
//! then builds nodes from those, never markup.

use serde_json::{json, Map, Value};

/// Finds the article and reports it. See the script's own comments.
const SCRIPT: &str = include_str!("page_scripts/reader.js");
/// What the script's messages start with.
pub const MESSAGE_PREFIX: &str = "orbit-reader:";

/// The script, marked so that only its messages count for this request. It
/// runs in the main frame, which an iframe of another origin cannot look into.
pub fn script(nonce: &str) -> String {
    SCRIPT.replace("ORBIT_READER_NONCE", nonce)
}

const MAX_PIECES: usize = 256;
const MAX_PIECE: usize = 64 * 1024;
const MAX_BLOCKS: usize = 5000;
const MAX_RUNS: usize = 2000;
const MAX_ITEMS: usize = 1000;
const MAX_TITLE: usize = 500;
const MAX_URL: usize = 2048;
/// Shorter than this there is nothing to gain from reader mode: the "article"
/// is a stray caption on a page that has none.
const MIN_TEXT: usize = 200;

const TEXT_BLOCKS: &[&str] = &["h2", "h3", "h4", "p", "quote"];
const LIST_BLOCKS: &[&str] = &["ul", "ol"];

/// Puts the script's pieces back together, in whatever order they come.
#[derive(Default)]
pub struct Pieces {
    parts: Vec<Option<String>>,
}

impl Pieces {
    /// Takes one message, without its prefix: `index:count:text`. Gives the
    /// whole text once it has every piece. `Err` means the page is not playing
    /// by the rules, and the article is off.
    pub fn add(&mut self, message: &str) -> Result<Option<String>, ()> {
        let mut parts = message.splitn(3, ':');
        let index: usize = parts.next().and_then(|n| n.parse().ok()).ok_or(())?;
        let count: usize = parts.next().and_then(|n| n.parse().ok()).ok_or(())?;
        let text = parts.next().ok_or(())?;
        if count == 0 || count > MAX_PIECES || index >= count || text.len() > MAX_PIECE {
            return Err(());
        }
        if self.parts.is_empty() {
            self.parts = vec![None; count];
        }
        if self.parts.len() != count {
            return Err(());
        }
        self.parts[index] = Some(text.to_string());
        if self.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        Ok(Some(self.parts.drain(..).flatten().collect()))
    }
}

fn clipped(value: &Value, limit: usize) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(limit)
        .collect()
}

fn web_address(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|url| url.len() <= MAX_URL)
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
}

/// Text with its styles. Only `true` turns a style on, and a link has to go
/// to the web.
fn run(value: &Value) -> Option<Value> {
    let text = value["t"].as_str().filter(|text| !text.is_empty())?;
    let mut run = Map::new();
    run.insert("t".into(), text.into());
    for style in ["b", "i", "c"] {
        if value[style] == true {
            run.insert(style.into(), true.into());
        }
    }
    if let Some(link) = web_address(&value["h"]) {
        run.insert("h".into(), link.into());
    }
    Some(Value::Object(run))
}

fn runs(value: &Value) -> Vec<Value> {
    let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
    list.iter().take(MAX_RUNS).filter_map(run).collect()
}

fn text_of(runs: &[Value]) -> usize {
    runs.iter()
        .filter_map(|run| run["t"].as_str())
        .map(|text| text.trim().len())
        .sum()
}

/// A block that means something, and how much there is to read in it.
fn block(value: &Value) -> Option<(Value, usize)> {
    let kind = value["k"].as_str()?;
    if TEXT_BLOCKS.contains(&kind) {
        let content = runs(&value["c"]);
        let length = text_of(&content);
        (length > 0).then(|| (json!({ "k": kind, "c": content }), length))
    } else if LIST_BLOCKS.contains(&kind) {
        let items: Vec<_> = value["items"]
            .as_array()?
            .iter()
            .take(MAX_ITEMS)
            .map(runs)
            .filter(|item| text_of(item) > 0)
            .collect();
        let length = items.iter().map(|item| text_of(item)).sum();
        (length > 0).then(|| (json!({ "k": kind, "items": items }), length))
    } else if kind == "pre" {
        let text = value["t"].as_str().filter(|text| !text.trim().is_empty())?;
        Some((json!({ "k": "pre", "t": text }), text.len()))
    } else if kind == "img" {
        let source = web_address(&value["src"])?;
        Some((
            json!({ "k": "img", "src": source, "alt": clipped(&value["alt"], MAX_TITLE) }),
            0,
        ))
    } else {
        None
    }
}

fn is_heading(block: &Value, title: &str) -> bool {
    let text = block["c"].as_array().map(|runs| {
        runs.iter()
            .filter_map(|run| run["t"].as_str())
            .collect::<String>()
    });
    block["k"] == "h2" && text.is_some_and(|text| text.trim() == title.trim())
}

/// The article in what the script sent, if there is one worth reading. `url`
/// is where the tab is, whatever the page claims.
pub fn article(text: &str, url: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(text).ok()?;
    let title = clipped(&value["title"], MAX_TITLE);
    let mut length = 0;
    let mut blocks: Vec<_> = value["blocks"]
        .as_array()?
        .iter()
        .take(MAX_BLOCKS)
        .filter_map(block)
        .map(|(block, size)| {
            length += size;
            block
        })
        .collect();
    // Most articles open with their own title, which the page already shows.
    if blocks
        .first()
        .is_some_and(|first| is_heading(first, &title))
    {
        blocks.remove(0);
    }
    (length >= MIN_TEXT).then(|| {
        json!({
            "title": title,
            "byline": clipped(&value["byline"], MAX_TITLE),
            "site": clipped(&value["site"], MAX_TITLE),
            "url": url,
            "blocks": blocks,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_request_marks_its_script() {
        assert!(script("abc123").contains("const NONCE = 'abc123';"));
    }

    fn paragraph(text: &str) -> Value {
        json!({ "k": "p", "c": [{ "t": text }] })
    }

    fn long() -> Value {
        paragraph(&"words ".repeat(50))
    }

    #[test]
    fn pieces_come_together_in_any_order() {
        let mut pieces = Pieces::default();
        assert_eq!(pieces.add("1:3:b:c"), Ok(None));
        assert_eq!(pieces.add("0:3:a"), Ok(None));
        assert_eq!(pieces.add("2:3:d"), Ok(Some("ab:cd".into())));
    }

    #[test]
    fn a_page_that_breaks_the_rules_loses_its_article() {
        let mut pieces = Pieces::default();
        assert!(pieces.add("nonsense").is_err());
        assert!(pieces.add("0:0:x").is_err());
        assert!(pieces.add("5:3:x").is_err());
        assert!(pieces.add("0:999999:x").is_err());
        assert!(pieces
            .add(&format!("0:1:{}", "x".repeat(MAX_PIECE + 1)))
            .is_err());
        assert_eq!(pieces.add("0:2:x"), Ok(None));
        assert!(pieces.add("1:3:x").is_err());
    }

    #[test]
    fn only_known_blocks_get_through() {
        let text = json!({
            "title": "T",
            "blocks": [long(), { "k": "script", "t": "alert(1)" }, { "k": "iframe" }, 7],
        })
        .to_string();
        let article = article(&text, "https://example.com/").unwrap();
        assert_eq!(article["blocks"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn links_and_images_must_go_to_the_web() {
        let text = json!({
            "blocks": [
                long(),
                { "k": "p", "c": [
                    { "t": "bad", "h": "javascript:alert(1)" },
                    { "t": "good", "h": "https://a.example/", "b": true, "i": "yes" },
                ]},
                { "k": "img", "src": "javascript:alert(1)" },
                { "k": "img", "src": "data:image/svg+xml,x" },
                { "k": "img", "src": "https://a.example/i.png", "alt": 3 },
            ],
        })
        .to_string();
        let article = article(&text, "https://example.com/").unwrap();
        let blocks = article["blocks"].as_array().unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[1]["c"][0], json!({ "t": "bad" }));
        assert_eq!(
            blocks[1]["c"][1],
            json!({ "t": "good", "h": "https://a.example/", "b": true })
        );
        assert_eq!(blocks[2]["alt"], "");
    }

    #[test]
    fn a_block_cannot_carry_anything_extra() {
        let text = json!({
            "blocks": [long(), { "k": "h2", "c": [{ "t": "x", "onclick": "y" }], "style": "z" }],
        })
        .to_string();
        let article = article(&text, "https://example.com/").unwrap();
        assert_eq!(
            article["blocks"][1],
            json!({ "k": "h2", "c": [{ "t": "x" }] })
        );
    }

    #[test]
    fn the_address_is_the_tabs_and_not_what_the_page_says() {
        let text = json!({ "url": "https://evil.example/", "blocks": [long()] }).to_string();
        let article = article(&text, "https://real.example/").unwrap();
        assert_eq!(article["url"], "https://real.example/");
    }

    #[test]
    fn a_page_with_too_little_to_read_has_no_article() {
        let text = json!({ "blocks": [paragraph("Just a caption")] }).to_string();
        assert_eq!(article(&text, "https://example.com/"), None);
        assert_eq!(article("not json", "https://example.com/"), None);
        assert_eq!(article("{}", "https://example.com/"), None);
    }

    #[test]
    fn a_title_is_not_shown_twice() {
        let text = json!({
            "title": "Orbit",
            "blocks": [{ "k": "h2", "c": [{ "t": "Orbit" }] }, long()],
        })
        .to_string();
        let article = article(&text, "https://example.com/").unwrap();
        assert_eq!(article["blocks"].as_array().unwrap().len(), 1);
        assert_eq!(article["blocks"][0]["k"], "p");
    }

    #[test]
    fn lists_and_code_count_as_reading() {
        let text = json!({
            "blocks": [
                { "k": "pre", "t": "x".repeat(MIN_TEXT) },
                { "k": "ul", "items": [[{ "t": "one" }], [], "two"] },
            ],
        })
        .to_string();
        let article = article(&text, "https://example.com/").unwrap();
        assert_eq!(article["blocks"][1]["items"].as_array().unwrap().len(), 1);
    }
}
