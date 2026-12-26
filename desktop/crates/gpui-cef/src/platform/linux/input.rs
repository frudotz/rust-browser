//! Translates GPUI Linux (Wayland + X11/XKB) input events into CEF OSR events.
//!
//! CEF expects Windows virtual-key codes (`VK_*`) in `windows_key_code` and
//! Linux XKB/X11 hardware keycodes (`evdev + 8`) in `native_key_code`.

use cef::{KeyEvent, KeyEventType, MouseButtonType, MouseEvent};
use gpui::{Bounds, Keystroke, Modifiers, MouseButton, Pixels, Point};

const EVENTFLAG_SHIFT_DOWN: u32 = 1 << 1;
const EVENTFLAG_CONTROL_DOWN: u32 = 1 << 2;
const EVENTFLAG_ALT_DOWN: u32 = 1 << 3;
const EVENTFLAG_LEFT_MOUSE_BUTTON: u32 = 1 << 4;
const EVENTFLAG_MIDDLE_MOUSE_BUTTON: u32 = 1 << 5;
const EVENTFLAG_RIGHT_MOUSE_BUTTON: u32 = 1 << 6;
const EVENTFLAG_COMMAND_DOWN: u32 = 1 << 7;

/// Maps GPUI modifier state onto CEF's `cef_event_flags_t` bits.
pub(crate) fn modifiers(modifiers: &Modifiers) -> u32 {
    let mut flags = 0;
    if modifiers.shift {
        flags |= EVENTFLAG_SHIFT_DOWN;
    }
    if modifiers.control {
        flags |= EVENTFLAG_CONTROL_DOWN;
    }
    if modifiers.alt {
        flags |= EVENTFLAG_ALT_DOWN;
    }
    if modifiers.platform {
        flags |= EVENTFLAG_COMMAND_DOWN;
    }
    flags
}

/// Adds the currently pressed mouse button to CEF's modifier flags.
pub(crate) fn with_pressed_button(flags: u32, button: Option<MouseButton>) -> u32 {
    match button {
        Some(MouseButton::Left) => flags | EVENTFLAG_LEFT_MOUSE_BUTTON,
        Some(MouseButton::Middle) => flags | EVENTFLAG_MIDDLE_MOUSE_BUTTON,
        Some(MouseButton::Right) => flags | EVENTFLAG_RIGHT_MOUSE_BUTTON,
        _ => flags,
    }
}

/// Converts a GPUI window-space mouse position into webview-local DIP coordinates.
pub(crate) fn mouse_event(
    position: Point<Pixels>,
    bounds: Bounds<Pixels>,
    modifier_flags: u32,
) -> MouseEvent {
    MouseEvent {
        x: f32::from(position.x - bounds.origin.x).round() as i32,
        y: f32::from(position.y - bounds.origin.y).round() as i32,
        modifiers: modifier_flags,
    }
}

/// Maps GPUI's `MouseButton` onto CEF's `MouseButtonType`.
pub(crate) fn mouse_button(button: MouseButton) -> Option<MouseButtonType> {
    match button {
        MouseButton::Left => Some(MouseButtonType::LEFT),
        MouseButton::Middle => Some(MouseButtonType::MIDDLE),
        MouseButton::Right => Some(MouseButtonType::RIGHT),
        MouseButton::Navigate(_) => None,
    }
}

fn new_key_event(type_: KeyEventType, modifier_flags: u32) -> KeyEvent {
    KeyEvent {
        size: std::mem::size_of::<cef::sys::_cef_key_event_t>(),
        type_,
        modifiers: modifier_flags,
        ..Default::default()
    }
}

/// Builds a CEF `RAWKEYDOWN` event for `keystroke`.
pub(crate) fn key_down_event(keystroke: &Keystroke) -> KeyEvent {
    let vk = windows_key_code(&keystroke.key);
    let mut event = new_key_event(KeyEventType::RAWKEYDOWN, modifiers(&keystroke.modifiers));
    event.windows_key_code = vk;
    event.native_key_code = native_key_code(&keystroke.key);
    event.character = first_utf16(keystroke.key_char.as_deref().unwrap_or_default());
    event.unmodified_character = first_utf16(&keystroke.key);
    event
}

/// Builds a CEF `KEYUP` event for `keystroke`.
pub(crate) fn key_up_event(keystroke: &Keystroke) -> KeyEvent {
    let vk = windows_key_code(&keystroke.key);
    let mut event = new_key_event(KeyEventType::KEYUP, modifiers(&keystroke.modifiers));
    event.windows_key_code = vk;
    event.native_key_code = native_key_code(&keystroke.key);
    event.character = first_utf16(keystroke.key_char.as_deref().unwrap_or_default());
    event.unmodified_character = first_utf16(&keystroke.key);
    event
}

/// Builds the companion `CHAR('\r')` event for an unmodified/shifted `Enter`
/// key press so `<textarea>` and `contenteditable` elements insert newlines in
/// Chromium OSR (`gpui_linux` omits `key_char` for control keys).
pub(crate) fn enter_char_event(modifier_flags: u32) -> KeyEvent {
    let cr = u16::from(b'\r');
    let mut event = new_key_event(KeyEventType::CHAR, modifier_flags);
    event.windows_key_code = i32::from(cr);
    event.native_key_code = native_key_code("enter");
    event.character = cr;
    event.unmodified_character = cr;
    event
}

/// Whether `keystroke` will subsequently trigger
/// `EntityInputHandler::replace_text_in_range` in `gpui_linux` (which forwards
/// `key_char` only when `modifiers.is_subset_of(&Modifiers::shift())`).
pub(crate) fn should_wait_for_text_input(keystroke: &Keystroke) -> bool {
    let m = keystroke.modifiers;
    !m.control
        && !m.alt
        && !m.platform
        && !m.function
        && keystroke
            .key_char
            .as_deref()
            .is_some_and(|text| !text.is_empty() && text.chars().all(|ch| !ch.is_control()))
}

/// Converts committed UTF-8 text into CEF `KeyEventType::CHAR` events.
pub(crate) fn text_events(text: &str) -> Vec<KeyEvent> {
    text.encode_utf16()
        .map(|character| {
            let character = if character == u16::from(b'\n') {
                u16::from(b'\r')
            } else {
                character
            };
            let mut event = new_key_event(KeyEventType::CHAR, 0);
            event.windows_key_code = i32::from(character);
            event.character = character;
            event.unmodified_character = character;
            event
        })
        .collect()
}

fn first_utf16(text: &str) -> u16 {
    text.encode_utf16().next().unwrap_or_default()
}

/// Maps GPUI's Linux XKB key name onto the Linux X11/XKB hardware keycode
/// (`evdev + 8`) expected by Chromium Ozone on X11 and Wayland.
fn native_key_code(key: &str) -> i32 {
    match key {
        "escape" => 9,
        "1" | "!" => 10,
        "2" | "@" => 11,
        "3" | "#" => 12,
        "4" | "$" => 13,
        "5" | "%" => 14,
        "6" | "^" => 15,
        "7" | "&" => 16,
        "8" | "*" => 17,
        "9" | "(" => 18,
        "0" | ")" => 19,
        "-" | "_" => 20,
        "=" | "+" => 21,
        "backspace" => 22,
        "tab" => 23,
        "q" => 24,
        "w" => 25,
        "e" => 26,
        "r" => 27,
        "t" => 28,
        "y" => 29,
        "u" => 30,
        "i" => 31,
        "o" => 32,
        "p" => 33,
        "[" | "{" => 34,
        "]" | "}" => 35,
        "enter" => 36,
        "ctrl" | "control" => 37,
        "a" => 38,
        "s" => 39,
        "d" => 40,
        "f" => 41,
        "g" => 42,
        "h" => 43,
        "j" => 44,
        "k" => 45,
        "l" => 46,
        ";" | ":" => 47,
        "'" | "\"" => 48,
        "`" | "~" => 49,
        "shift" => 50,
        "\\" | "|" => 51,
        "z" => 52,
        "x" => 53,
        "c" => 54,
        "v" => 55,
        "b" => 56,
        "n" => 57,
        "m" => 58,
        "," | "<" => 59,
        "." | ">" => 60,
        "/" | "?" => 61,
        "alt" => 64,
        "space" => 65,
        "capslock" => 66,
        "f1" => 67,
        "f2" => 68,
        "f3" => 69,
        "f4" => 70,
        "f5" => 71,
        "f6" => 72,
        "f7" => 73,
        "f8" => 74,
        "f9" => 75,
        "f10" => 76,
        "f11" => 95,
        "f12" => 96,
        "home" => 110,
        "up" => 111,
        "pageup" => 112,
        "left" => 113,
        "right" => 114,
        "end" => 115,
        "down" => 116,
        "pagedown" => 117,
        "insert" => 118,
        "delete" => 119,
        "cmd" | "platform" | "super" => 133,
        "back" => 166,
        "forward" => 167,
        _ => 0,
    }
}

/// Maps GPUI's key name (including `gpui_linux` shifted symbol names) onto
/// Windows `VK_*` codes expected by CEF/Chromium.
pub(crate) fn windows_key_code(key: &str) -> i32 {
    match key {
        "backspace" => 0x08,
        "tab" => 0x09,
        "enter" => 0x0D,
        "shift" => 0x10,
        "ctrl" | "control" => 0x11,
        "alt" => 0x12,
        "capslock" => 0x14,
        "escape" => 0x1B,
        "space" => 0x20,
        "pageup" => 0x21,
        "pagedown" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "insert" => 0x2D,
        "delete" => 0x2E,
        "cmd" | "platform" | "super" => 0x5B,
        "back" => 0xA6,
        "forward" => 0xA7,
        "!" => b'1' as i32,
        "@" => b'2' as i32,
        "#" => b'3' as i32,
        "$" => b'4' as i32,
        "%" => b'5' as i32,
        "^" => b'6' as i32,
        "&" => b'7' as i32,
        "*" => b'8' as i32,
        "(" => b'9' as i32,
        ")" => b'0' as i32,
        "-" | "_" => 0xBD,
        "=" | "+" => 0xBB,
        "[" | "{" => 0xDB,
        "]" | "}" => 0xDD,
        "\\" | "|" => 0xDC,
        ";" | ":" => 0xBA,
        "'" | "\"" => 0xDE,
        "," | "<" => 0xBC,
        "." | ">" => 0xBE,
        "/" | "?" => 0xBF,
        "`" | "~" => 0xC0,
        _ => {
            let mut chars = key.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if c.is_ascii_alphanumeric() => c.to_ascii_uppercase() as i32,
                (Some('f'), Some(_)) => match key[1..].parse::<i32>() {
                    Ok(n) if (1..=24).contains(&n) => 0x70 + n - 1,
                    _ => 0,
                },
                _ => 0,
            }
        }
    }
}

pub(crate) fn is_plain_escape(flags: u32, windows_key_code: i32) -> bool {
    const VK_ESCAPE: i32 = 0x1B;
    const HELD: u32 =
        EVENTFLAG_SHIFT_DOWN | EVENTFLAG_CONTROL_DOWN | EVENTFLAG_ALT_DOWN | EVENTFLAG_COMMAND_DOWN;
    windows_key_code == VK_ESCAPE && (flags & HELD) == 0
}

pub(crate) fn is_modifier_key(windows_key_code: i32) -> bool {
    matches!(
        windows_key_code,
        0x10 | 0x11 | 0x12 | 0x14 | 0x5B | 0x5C | 0xA0..=0xA5
    )
}

/// Candidate `gpui::Keystroke`s a CEF `RAWKEYDOWN` event could match against
/// reserved browser shortcuts.
pub(crate) fn shortcut_candidates(flags: u32, windows_key_code: i32) -> Vec<Keystroke> {
    let Some((key, shifted, allow_unmodified)) = shortcut_key(windows_key_code) else {
        return Vec::new();
    };
    let shift = (flags & EVENTFLAG_SHIFT_DOWN) != 0;
    let modifiers = Modifiers {
        control: (flags & EVENTFLAG_CONTROL_DOWN) != 0,
        alt: (flags & EVENTFLAG_ALT_DOWN) != 0,
        shift,
        platform: (flags & EVENTFLAG_COMMAND_DOWN) != 0,
        function: false,
    };
    if !allow_unmodified && !modifiers.control && !modifiers.alt && !modifiers.platform {
        return Vec::new();
    }
    let make = |key: &str, modifiers: Modifiers| Keystroke {
        modifiers,
        key: key.into(),
        key_char: None,
    };
    let mut candidates = vec![make(key, modifiers)];
    if let (true, Some(shifted)) = (shift, shifted) {
        candidates.push(make(
            shifted,
            Modifiers {
                shift: false,
                ..modifiers
            },
        ));
    }
    candidates
}

fn shortcut_key(code: i32) -> Option<(&'static str, Option<&'static str>, bool)> {
    const LETTERS: [&str; 26] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y", "z",
    ];
    const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
    const FUNCTIONS: [&str; 24] = [
        "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
        "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24",
    ];
    Some(match code {
        0x41..=0x5A => (LETTERS[(code - 0x41) as usize], None, false),
        0x30..=0x39 => (DIGITS[(code - 0x30) as usize], None, false),
        0x60 => ("0", None, false),
        0x6B => ("+", None, false),
        0x6D => ("-", None, false),
        0x09 => ("tab", None, false),
        0x21 => ("pageup", None, false),
        0x22 => ("pagedown", None, false),
        0x25 => ("left", None, false),
        0x26 => ("up", None, false),
        0x27 => ("right", None, false),
        0x28 => ("down", None, false),
        0x70..=0x87 => (FUNCTIONS[(code - 0x70) as usize], None, true),
        0xA6 => ("back", None, true),
        0xA7 => ("forward", None, true),
        0xBB => ("=", Some("+"), false),
        0xBC => (",", Some("<"), false),
        0xBD => ("-", Some("_"), false),
        0xBE => (".", Some(">"), false),
        0xDB => ("[", Some("{"), false),
        0xDD => ("]", Some("}"), false),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{point, px, size};

    fn make_keystroke(key: &str, key_char: Option<&str>, modifiers: Modifiers) -> Keystroke {
        Keystroke {
            modifiers,
            key: key.into(),
            key_char: key_char.map(Into::into),
        }
    }

    #[test]
    fn linux_xkb_keycodes_and_shifted_symbols_map_cleanly() {
        let ev = key_down_event(&make_keystroke("a", Some("a"), Modifiers::default()));
        assert_eq!(ev.windows_key_code, b'A' as i32);
        assert_eq!(ev.native_key_code, 38);
        assert_eq!(ev.size, std::mem::size_of::<cef::sys::_cef_key_event_t>());

        let plus = key_down_event(&make_keystroke("+", Some("+"), Modifiers::default()));
        assert_eq!(plus.windows_key_code, 0xBB);
        assert_eq!(plus.native_key_code, 21);
    }

    #[test]
    fn alt_chords_do_not_stall_waiting_for_linux_text_input() {
        assert!(should_wait_for_text_input(&make_keystroke(
            "a",
            Some("a"),
            Modifiers::default()
        )));
        assert!(!should_wait_for_text_input(&make_keystroke(
            "a",
            Some("a"),
            Modifiers {
                alt: true,
                ..Default::default()
            }
        )));
    }

    #[test]
    fn mouse_coordinates_are_relative_to_element_bounds() {
        let bounds = Bounds {
            origin: point(px(240.), px(48.)),
            size: size(px(800.), px(600.)),
        };
        let ev = mouse_event(point(px(300.4), px(99.6)), bounds, 0);
        assert_eq!((ev.x, ev.y), (60, 52));
    }
}
