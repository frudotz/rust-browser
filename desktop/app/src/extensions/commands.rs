//! Keyboard shortcuts from a manifest's `commands`.

use serde_json::{Map, Value};

/// What runs an extension's toolbar button. The second is the Manifest V2
/// name, which manifests keep alongside for older browsers.
const OPEN_ACTION: [&str; 2] = ["_execute_action", "_execute_browser_action"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    /// In gpui binding syntax. Commands need not come with a shortcut.
    pub keystroke: Option<String>,
}

impl Command {
    /// Whether this presses the extension's button, rather than telling it.
    pub fn opens_action(&self) -> bool {
        OPEN_ACTION.contains(&self.name.as_str())
    }
}

/// A key as Chrome's manifests spell it, in gpui binding syntax. On a Mac
/// `Ctrl` means Command, and `MacCtrl` is the real Control key.
pub fn keystroke(key: &str) -> Option<String> {
    let parts: Vec<_> = key.split('+').map(str::trim).collect();
    let (key, modifiers) = parts.split_last()?;
    let mut keystroke = String::new();
    for modifier in modifiers {
        keystroke.push_str(match *modifier {
            "Ctrl" | "Command" => "cmd-",
            "MacCtrl" => "ctrl-",
            "Alt" => "alt-",
            "Shift" => "shift-",
            _ => return None,
        });
    }
    // A shortcut with no modifier would take that key from every page.
    if keystroke.is_empty() {
        return None;
    }
    let name = match *key {
        "Comma" => ",".to_string(),
        "Period" => ".".to_string(),
        "Home" | "End" | "PageUp" | "PageDown" | "Space" | "Insert" | "Delete" | "Up" | "Down"
        | "Left" | "Right" => key.to_lowercase(),
        key if key.len() == 1 && key.bytes().all(|byte| byte.is_ascii_alphanumeric()) => {
            key.to_lowercase()
        }
        _ => return None,
    };
    Some(keystroke + &name)
}

/// The commands a manifest declares.
pub fn parse(manifest: &Map<String, Value>) -> Vec<Command> {
    let Some(commands) = manifest.get("commands").and_then(Value::as_object) else {
        return Vec::new();
    };
    commands
        .iter()
        .map(|(name, command)| {
            let keys = &command["suggested_key"];
            let key = keys["mac"].as_str().or(keys["default"].as_str());
            Command {
                name: name.clone(),
                keystroke: key.and_then(keystroke),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn chrome_keys_become_mac_keys() {
        assert_eq!(keystroke("Ctrl+Shift+Y").unwrap(), "cmd-shift-y");
        assert_eq!(keystroke("Command+Shift+X").unwrap(), "cmd-shift-x");
        assert_eq!(keystroke("MacCtrl+Shift+Y").unwrap(), "ctrl-shift-y");
        assert_eq!(keystroke("Alt+Shift+M").unwrap(), "alt-shift-m");
        assert_eq!(keystroke("Ctrl+Comma").unwrap(), "cmd-,");
        assert_eq!(keystroke("Alt+Left").unwrap(), "alt-left");
        assert_eq!(keystroke("Ctrl+Shift+9").unwrap(), "cmd-shift-9");
    }

    #[test]
    fn a_key_chrome_would_refuse_is_no_shortcut() {
        assert_eq!(keystroke("Y"), None);
        assert_eq!(keystroke("Hyper+Y"), None);
        assert_eq!(keystroke("Ctrl+Hello"), None);
        assert_eq!(keystroke(""), None);
    }

    #[test]
    fn the_mac_key_wins_over_the_default() {
        let manifest = json!({ "commands": {
            "_execute_action": { "suggested_key": {
                "default": "Ctrl+Shift+X", "mac": "Command+Shift+Z" } },
            "lock": { "suggested_key": { "default": "Ctrl+Shift+L" } },
            "quiet": { "description": "No key" },
        }});
        let commands = parse(manifest.as_object().unwrap());
        let find = |name: &str| {
            commands
                .iter()
                .find(|command| command.name == name)
                .unwrap()
        };
        assert_eq!(
            find("_execute_action").keystroke.as_deref(),
            Some("cmd-shift-z")
        );
        assert!(find("_execute_action").opens_action());
        assert_eq!(find("lock").keystroke.as_deref(), Some("cmd-shift-l"));
        assert!(!find("lock").opens_action());
        assert_eq!(find("quiet").keystroke, None);
    }
}
