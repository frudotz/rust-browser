//! A page as an agent reads it: a list of its elements, each one that can be
//! acted on with a ref.
//!
//! ```text
//! - heading "Welcome back" [level=1]
//! - textbox "Email" [ref=e1]: emil@example.com
//! - textbox "Password" [ref=e2]: [hidden]
//! - button "Sign in" [ref=e3]
//! ```
//!
//! It is built from Chromium's accessibility tree
//! (`Accessibility.getFullAXTree`), in the format agent-browser uses, so an
//! agent that knows that loop knows this one. The tree is read here and
//! nothing else is asked of the page: which fields to keep the value of is
//! the caller's to say, since only the DOM knows a field's `autocomplete`.
//! Refs name elements by their DOM node (`backendDOMNodeId`), which is what
//! clicking one needs.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

/// Roles an agent can act on. Each gets a ref.
const INTERACTIVE: &[&str] = &[
    "button",
    "link",
    "textbox",
    "searchbox",
    "checkbox",
    "radio",
    "combobox",
    "listbox",
    "option",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "slider",
    "spinbutton",
    "switch",
    "tab",
    "treeitem",
    "DisclosureTriangle",
    "ColorWell",
];

/// Roles worth showing in a full snapshot, for what they say about the page.
const CONTENT: &[&str] = &[
    "heading",
    "paragraph",
    "listitem",
    "article",
    "region",
    "main",
    "navigation",
    "banner",
    "contentinfo",
    "complementary",
    "form",
    "dialog",
    "alertdialog",
    "alert",
    "status",
    "image",
    "img",
    "cell",
    "columnheader",
    "rowheader",
];

/// Roles whose value is worth showing after the name.
const HAS_VALUE: &[&str] = &["textbox", "searchbox", "combobox", "slider", "spinbutton"];

/// Wrappers that say nothing: their children are shown in their place.
const SILENT: &[&str] = &[
    "RootWebArea",
    "WebArea",
    "generic",
    "none",
    "presentation",
    "InlineTextBox",
    "LineBreak",
    "group",
    "Section",
];

/// Names longer than this are cut, so one long label doesn't crowd out the
/// rest of the page.
const MAX_NAME: usize = 200;

/// What an agent needs to act on a ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ref {
    /// `e1`, `e2`…
    pub id: String,
    /// The element, for `DOM.getContentQuads` and the like.
    pub node: i64,
    pub role: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Only what can be acted on. Otherwise headings, text and landmarks too.
    pub interactive: bool,
    /// At most this many refs.
    pub max_refs: usize,
    /// At most this many bytes of text.
    pub max_bytes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            interactive: true,
            max_refs: 400,
            max_bytes: 64 * 1024,
        }
    }
}

/// The page as text, and what its refs stand for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub text: String,
    pub refs: Vec<Ref>,
    /// Elements left out for space.
    pub left_out: usize,
}

struct Node<'a> {
    raw: &'a Value,
    children: Vec<&'a str>,
}

/// Builds a snapshot from `nodes`, the `nodes` of `Accessibility.getFullAXTree`.
/// The values of the elements in `hidden` (DOM node ids: password, card and
/// one-time-code fields) are never shown.
pub fn build(nodes: &[Value], hidden: &HashSet<i64>, options: Options) -> Snapshot {
    let by_id: HashMap<&str, Node> = nodes
        .iter()
        .filter_map(|raw| {
            let id = raw.get("nodeId")?.as_str()?;
            let children = raw
                .get("childIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            Some((id, Node { raw, children }))
        })
        .collect();
    let mut builder = Builder {
        by_id: &by_id,
        hidden,
        options,
        text: String::new(),
        refs: Vec::new(),
        left_out: 0,
        seen: HashSet::new(),
    };
    // The root is the node no other node names as a child; Chromium sends it
    // first.
    let root = nodes
        .iter()
        .find(|node| node.get("parentId").is_none())
        .or_else(|| nodes.first())
        .and_then(|node| node.get("nodeId")?.as_str());
    if let Some(root) = root {
        builder.walk(root, 0);
    }
    let mut text = builder.text;
    if builder.left_out > 0 {
        text.push_str(&format!(
            "… and {} more elements, left out for space. Snapshot part of the page with `selector`.\n",
            builder.left_out
        ));
    }
    if text.is_empty() {
        text = if options.interactive {
            "(Nothing on this page can be clicked or typed in yet. It may still be loading; \
             `wait` for it, or take a snapshot with interactive set to false.)\n"
        } else {
            "(The page is empty.)\n"
        }
        .to_string();
    }
    Snapshot {
        text,
        refs: builder.refs,
        left_out: builder.left_out,
    }
}

struct Builder<'a> {
    by_id: &'a HashMap<&'a str, Node<'a>>,
    hidden: &'a HashSet<i64>,
    options: Options,
    text: String,
    refs: Vec<Ref>,
    left_out: usize,
    /// Guards against a tree that loops back on itself.
    seen: HashSet<&'a str>,
}

impl<'a> Builder<'a> {
    fn walk(&mut self, id: &'a str, depth: usize) {
        if !self.seen.insert(id) {
            return;
        }
        let Some(node) = self.by_id.get(id) else {
            return;
        };
        let raw = node.raw;
        let role = string_value(raw.get("role"));
        let ignored = raw.get("ignored").and_then(Value::as_bool).unwrap_or(false);
        let shown = !ignored && self.show(raw, &role);
        let child_depth = if shown && !self.options.interactive {
            depth + 1
        } else {
            depth
        };
        if shown {
            self.line(raw, &role, depth);
        }
        // `StaticText` holds its words as `InlineTextBox` children, which
        // would only repeat it. A field whose value is hidden holds that
        // value as text of its own, so nothing inside it is shown.
        if role != "StaticText" && !self.is_hidden(raw) {
            for child in &node.children {
                self.walk(child, child_depth);
            }
        }
    }

    /// Whether the element's value is kept from agents: the caller said so,
    /// or Chromium says it is a password.
    fn is_hidden(&self, raw: &Value) -> bool {
        let node = raw.get("backendDOMNodeId").and_then(Value::as_i64);
        node.is_some_and(|node| self.hidden.contains(&node))
            || properties(raw).get("protected").and_then(Value::as_bool) == Some(true)
    }

    fn show(&self, raw: &Value, role: &str) -> bool {
        if acts(raw, role) {
            return true;
        }
        if self.options.interactive || SILENT.contains(&role) {
            return false;
        }
        let named = !name(raw).is_empty();
        match role {
            "StaticText" => named,
            "image" | "img" => named,
            _ => CONTENT.contains(&role) && (named || role != "paragraph"),
        }
    }

    fn line(&mut self, raw: &Value, role: &str, depth: usize) {
        let will_have_ref = acts(raw, role);
        if self.text.len() >= self.options.max_bytes
            || (will_have_ref && self.refs.len() >= self.options.max_refs)
        {
            self.left_out += 1;
            return;
        }
        let name = name(raw);
        let shown_role = if role == "StaticText" { "text" } else { role };
        let mut line = format!("{}- {shown_role}", "  ".repeat(depth));
        if !name.is_empty() {
            line.push(' ');
            line.push_str(&serde_json::to_string(&name).unwrap_or_default());
        }
        let mut attributes = Vec::new();
        let properties = properties(raw);
        if let Some(level) = properties.get("level").and_then(Value::as_u64) {
            attributes.push(format!("level={level}"));
        }
        for (property, shown_as) in [("checked", "checked"), ("pressed", "pressed")] {
            match properties.get(property) {
                Some(Value::String(state)) if state != "false" => {
                    attributes.push(format!("{shown_as}={state}"));
                }
                Some(Value::Bool(true)) => attributes.push(shown_as.to_string()),
                _ => {}
            }
        }
        if let Some(expanded) = properties.get("expanded").and_then(Value::as_bool) {
            attributes.push(format!("expanded={expanded}"));
        }
        for flag in ["selected", "disabled", "required", "focused"] {
            if properties.get(flag).and_then(Value::as_bool) == Some(true) {
                attributes.push(flag.to_string());
            }
        }
        let node = raw.get("backendDOMNodeId").and_then(Value::as_i64);
        if let (true, Some(node)) = (will_have_ref, node) {
            let id = format!("e{}", self.refs.len() + 1);
            attributes.push(format!("ref={id}"));
            self.refs.push(Ref {
                id,
                node,
                role: role.to_string(),
                name: name.clone(),
            });
        }
        if !attributes.is_empty() {
            line.push_str(&format!(" [{}]", attributes.join(", ")));
        }
        if HAS_VALUE.contains(&role) {
            let hidden = self.is_hidden(raw);
            let value = clean(&string_value(raw.get("value")));
            if hidden && !value.is_empty() {
                line.push_str(": [hidden]");
            } else if !hidden && !value.is_empty() && value != name {
                line.push_str(": ");
                line.push_str(&value);
            }
        }
        line.push('\n');
        self.text.push_str(&line);
    }
}

/// Whether an agent can act on the element: an interactive role, and a DOM
/// node to act on.
fn acts(raw: &Value, role: &str) -> bool {
    INTERACTIVE.contains(&role)
        && raw
            .get("backendDOMNodeId")
            .and_then(Value::as_i64)
            .is_some()
        && raw.get("ignored").and_then(Value::as_bool) != Some(true)
}

fn name(raw: &Value) -> String {
    clean(&string_value(raw.get("name")))
}

/// An AX value's `value`, as text.
fn string_value(value: Option<&Value>) -> String {
    match value.and_then(|value| value.get("value")) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

/// The node's properties, by name, as their plain values.
fn properties(raw: &Value) -> HashMap<&str, Value> {
    raw.get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|property| {
            let name = property.get("name")?.as_str()?;
            let value = property.get("value")?.get("value")?.clone();
            Some((name, value))
        })
        .collect()
}

/// Text on one line: runs of white space as one space, no invisible
/// characters, and cut at [`MAX_NAME`] characters.
fn clean(text: &str) -> String {
    let visible = text.chars().filter(|character| {
        !matches!(
            character,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
        )
    });
    let joined = visible
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if joined.chars().count() <= MAX_NAME {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_NAME).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A sign-in page, as Chromium describes it, cut down.
    fn sign_in_page() -> Vec<Value> {
        let property = |name: &str, value: Value| json!({ "name": name, "value": { "type": "x", "value": value } });
        vec![
            json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": "Sign in" }, "childIds": ["2"], "backendDOMNodeId": 1 }),
            json!({ "nodeId": "2", "parentId": "1", "role": { "value": "generic" }, "childIds": ["3", "4", "6", "7", "8", "9", "10"], "backendDOMNodeId": 2 }),
            json!({ "nodeId": "3", "parentId": "2", "role": { "value": "heading" }, "name": { "value": "Welcome  back" }, "properties": [property("level", json!(1))], "childIds": ["5"], "backendDOMNodeId": 3 }),
            json!({ "nodeId": "5", "parentId": "3", "role": { "value": "StaticText" }, "name": { "value": "Welcome back" }, "childIds": ["11"], "backendDOMNodeId": 5 }),
            json!({ "nodeId": "11", "parentId": "5", "role": { "value": "InlineTextBox" }, "name": { "value": "Welcome back" } }),
            json!({ "nodeId": "4", "parentId": "2", "role": { "value": "textbox" }, "name": { "value": "Email" }, "value": { "value": "emil@example.com" }, "properties": [property("required", json!(true))], "backendDOMNodeId": 40 }),
            json!({ "nodeId": "6", "parentId": "2", "role": { "value": "textbox" }, "name": { "value": "Password" }, "value": { "value": "••••••" }, "backendDOMNodeId": 60 }),
            json!({ "nodeId": "7", "parentId": "2", "role": { "value": "checkbox" }, "name": { "value": "Remember me" }, "properties": [property("checked", json!("true"))], "backendDOMNodeId": 70 }),
            json!({ "nodeId": "8", "parentId": "2", "role": { "value": "button" }, "name": { "value": "Sign in" }, "backendDOMNodeId": 80 }),
            json!({ "nodeId": "9", "parentId": "2", "role": { "value": "button" }, "name": { "value": "Hidden" }, "ignored": true, "backendDOMNodeId": 90 }),
            json!({ "nodeId": "10", "parentId": "2", "role": { "value": "link" }, "name": { "value": "Forgot\u{200B} your password?" }, "properties": [property("disabled", json!(true))], "backendDOMNodeId": 100 }),
        ]
    }

    #[test]
    fn interactive_lists_what_can_be_acted_on() {
        let hidden = HashSet::from([60]);
        let snapshot = build(&sign_in_page(), &hidden, Options::default());
        assert_eq!(
            snapshot.text,
            "- textbox \"Email\" [required, ref=e1]: emil@example.com\n\
             - textbox \"Password\" [ref=e2]: [hidden]\n\
             - checkbox \"Remember me\" [checked=true, ref=e3]\n\
             - button \"Sign in\" [ref=e4]\n\
             - link \"Forgot your password?\" [disabled, ref=e5]\n"
        );
        assert_eq!(snapshot.refs.len(), 5);
        assert_eq!(snapshot.refs[3].node, 80);
        assert_eq!(snapshot.refs[3].name, "Sign in");
    }

    #[test]
    fn a_full_snapshot_shows_the_words_too() {
        let snapshot = build(
            &sign_in_page(),
            &HashSet::new(),
            Options {
                interactive: false,
                ..Options::default()
            },
        );
        let expected = "- heading \"Welcome back\" [level=1]\n  \
            - text \"Welcome back\"\n\
            - textbox \"Email\" [required, ref=e1]: emil@example.com\n\
            - textbox \"Password\" [ref=e2]: ••••••\n\
            - checkbox \"Remember me\" [checked=true, ref=e3]\n\
            - button \"Sign in\" [ref=e4]\n\
            - link \"Forgot your password?\" [disabled, ref=e5]\n";
        assert_eq!(snapshot.text, expected);
    }

    #[test]
    fn hidden_values_never_show_even_when_asked_for_everything() {
        let snapshot = build(
            &sign_in_page(),
            &HashSet::from([40, 60]),
            Options {
                interactive: false,
                ..Options::default()
            },
        );
        assert!(!snapshot.text.contains("emil@example.com"));
        assert!(!snapshot.text.contains("••"));
    }

    #[test]
    fn a_hidden_field_keeps_the_text_inside_it_too() {
        let protected =
            json!({ "name": "protected", "value": { "type": "boolean", "value": true } });
        let nodes = vec![
            json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2", "5", "8"] }),
            json!({ "nodeId": "2", "parentId": "1", "role": { "value": "textbox" }, "name": { "value": "Card number" }, "value": { "value": "4111111111111111" }, "childIds": ["3"], "backendDOMNodeId": 60 }),
            json!({ "nodeId": "3", "parentId": "2", "role": { "value": "generic" }, "childIds": ["4"], "backendDOMNodeId": 61 }),
            json!({ "nodeId": "4", "parentId": "3", "role": { "value": "StaticText" }, "name": { "value": "4111111111111111" }, "backendDOMNodeId": 62 }),
            json!({ "nodeId": "5", "parentId": "1", "role": { "value": "textbox" }, "name": { "value": "Password" }, "value": { "value": "hunter2" }, "properties": [protected], "childIds": ["6"], "backendDOMNodeId": 70 }),
            json!({ "nodeId": "6", "parentId": "5", "role": { "value": "StaticText" }, "name": { "value": "hunter2" }, "backendDOMNodeId": 71 }),
            json!({ "nodeId": "8", "parentId": "1", "role": { "value": "textbox" }, "name": { "value": "Name" }, "value": { "value": "Emil" }, "childIds": ["9"], "backendDOMNodeId": 80 }),
            json!({ "nodeId": "9", "parentId": "8", "role": { "value": "StaticText" }, "name": { "value": "Emil" }, "backendDOMNodeId": 81 }),
        ];
        let snapshot = build(
            &nodes,
            &HashSet::from([60]),
            Options {
                interactive: false,
                ..Options::default()
            },
        );
        assert_eq!(
            snapshot.text,
            "- textbox \"Card number\" [ref=e1]: [hidden]\n\
             - textbox \"Password\" [ref=e2]: [hidden]\n\
             - textbox \"Name\" [ref=e3]: Emil\n  \
             - text \"Emil\"\n"
        );
    }

    #[test]
    fn too_many_elements_are_left_out_and_said_so() {
        let mut nodes =
            vec![json!({ "nodeId": "root", "role": { "value": "RootWebArea" }, "childIds": [] })];
        let mut children = Vec::new();
        for index in 0..10 {
            let id = format!("b{index}");
            children.push(json!(id));
            nodes.push(json!({ "nodeId": id, "parentId": "root", "role": { "value": "button" }, "name": { "value": format!("Button {index}") }, "backendDOMNodeId": 100 + index }));
        }
        nodes[0]["childIds"] = json!(children);
        let snapshot = build(
            &nodes,
            &HashSet::new(),
            Options {
                max_refs: 3,
                ..Options::default()
            },
        );
        assert_eq!(snapshot.refs.len(), 3);
        assert_eq!(snapshot.left_out, 7);
        assert!(snapshot
            .text
            .ends_with("Snapshot part of the page with `selector`.\n"));
    }

    #[test]
    fn an_empty_page_says_what_to_do() {
        let nodes = vec![json!({ "nodeId": "1", "role": { "value": "RootWebArea" } })];
        let snapshot = build(&nodes, &HashSet::new(), Options::default());
        assert!(snapshot.refs.is_empty());
        assert!(snapshot.text.contains("`wait`"));
    }

    #[test]
    fn a_tree_that_loops_ends() {
        let nodes = vec![
            json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2"] }),
            json!({ "nodeId": "2", "parentId": "1", "role": { "value": "generic" }, "childIds": ["1", "3"] }),
            json!({ "nodeId": "3", "parentId": "2", "role": { "value": "button" }, "name": { "value": "OK" }, "backendDOMNodeId": 3 }),
        ];
        let snapshot = build(&nodes, &HashSet::new(), Options::default());
        assert_eq!(snapshot.text, "- button \"OK\" [ref=e1]\n");
    }

    #[test]
    fn long_names_are_cut() {
        let long = "word ".repeat(100);
        assert_eq!(clean(&long).chars().count(), MAX_NAME + 1);
        assert!(clean(&long).ends_with('…'));
    }
}
