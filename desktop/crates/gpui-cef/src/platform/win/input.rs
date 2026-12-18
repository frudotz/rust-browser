//! Maps Windows CEF `KeyEvent` virtual-key codes and modifier flags onto
//! `gpui::Keystroke` candidates so browser shortcuts can be intercepted in
//! `KeyboardHandler::on_pre_key_event` before reaching the web page.

use gpui::{Keystroke, Modifiers};

const EVENTFLAG_SHIFT_DOWN: u32 = 1 << 1;
const EVENTFLAG_CONTROL_DOWN: u32 = 1 << 2;
const EVENTFLAG_ALT_DOWN: u32 = 1 << 3;
const EVENTFLAG_COMMAND_DOWN: u32 = 1 << 7;

/// Whether a key is plain Esc with no modifier keys held.
pub(crate) fn is_plain_escape(flags: u32, windows_key_code: i32) -> bool {
    const VK_ESCAPE: i32 = 0x1B;
    const HELD: u32 =
        EVENTFLAG_SHIFT_DOWN | EVENTFLAG_CONTROL_DOWN | EVENTFLAG_ALT_DOWN | EVENTFLAG_COMMAND_DOWN;
    windows_key_code == VK_ESCAPE && (flags & HELD) == 0
}

/// Console prefix the pointer-lock shim logs to tell the host the page
/// "locked" (`1`) or "unlocked" (`0`) the pointer.
pub(crate) const POINTER_LOCK_MARKER: &str = "__gpui_cef_pointer_lock__:";

/// Parses a console line written by [`POINTER_LOCK_SHIM`].
pub(crate) fn parse_pointer_lock_marker(line: &str) -> Option<bool> {
    match line.strip_prefix(POINTER_LOCK_MARKER)?.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Emulates the Pointer Lock API where the Alloy runtime lacks
/// `RequestPointerLock`: tracks the lock state, fires `pointerlockchange`,
/// hides the cursor over the page, and releases on Esc / blur. The host
/// confines the OS cursor to the view while locked.
pub(crate) const POINTER_LOCK_SHIM: &str = r#"(function(){
if(window.__gpuiCefPL)return;window.__gpuiCefPL=1;
var el=null,sty=null,P='__gpui_cef_pointer_lock__:';
function say(v){try{console.debug(P+v);}catch(e){}}
function fire(t){try{document.dispatchEvent(new Event(t));}catch(e){}}
function lock(t){
 if(el===t)return;el=t;
 try{sty=document.createElement('style');sty.textContent='*{cursor:none!important}';(document.head||document.documentElement).appendChild(sty);}catch(e){}
 say(1);setTimeout(function(){fire('pointerlockchange');},0);
}
function unlock(){
 if(!el)return;el=null;
 if(sty&&sty.parentNode)sty.parentNode.removeChild(sty);sty=null;
 say(0);setTimeout(function(){fire('pointerlockchange');},0);
}
try{
 Object.defineProperty(Document.prototype,'pointerLockElement',{configurable:true,get:function(){return el;}});
 Element.prototype.requestPointerLock=function(){lock(this);return Promise.resolve();};
 Document.prototype.exitPointerLock=function(){unlock();};
}catch(e){return;}
window.addEventListener('keydown',function(e){if(e.key==='Escape')unlock();},true);
window.addEventListener('blur',unlock);
window.addEventListener('pagehide',unlock);
})();"#;

/// Whether a virtual key is purely a modifier key (pressing it does not count
/// as typing into a page field).
pub(crate) fn is_modifier_key(windows_key_code: i32) -> bool {
    matches!(
        windows_key_code,
        0x10 // VK_SHIFT
            | 0x11 // VK_CONTROL
            | 0x12 // VK_MENU (Alt)
            | 0x14 // VK_CAPITAL
            | 0x5B // VK_LWIN
            | 0x5C // VK_RWIN
            | 0xA0..=0xA5 // VK_LSHIFT..=VK_RMENU
    )
}

/// Candidate `gpui::Keystroke`s a Windows CEF `RAWKEYDOWN` event could match
/// against reserved browser shortcuts.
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
    // Plain typing and navigation keys belong to the page; only unmodified
    // function/browser keys (F3, F5, F11, F12, Back, Forward) or modified
    // chords can match browser shortcuts.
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
        0x60 => ("0", None, false), // VK_NUMPAD0
        0x6B => ("+", None, false), // VK_ADD
        0x6D => ("-", None, false), // VK_SUBTRACT
        0x09 => ("tab", None, false),
        0x21 => ("pageup", None, false),
        0x22 => ("pagedown", None, false),
        0x25 => ("left", None, false),
        0x26 => ("up", None, false),
        0x27 => ("right", None, false),
        0x28 => ("down", None, false),
        0x70..=0x87 => (FUNCTIONS[(code - 0x70) as usize], None, true),
        0xA6 => ("back", None, true),    // VK_BROWSER_BACK
        0xA7 => ("forward", None, true), // VK_BROWSER_FORWARD
        0xBB => ("=", Some("+"), false), // VK_OEM_PLUS
        0xBC => (",", Some("<"), false), // VK_OEM_COMMA
        0xBD => ("-", Some("_"), false), // VK_OEM_MINUS
        0xBE => (".", Some(">"), false), // VK_OEM_PERIOD
        0xDB => ("[", Some("{"), false), // VK_OEM_4
        0xDD => ("]", Some("}"), false), // VK_OEM_6
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_lock_marker_parses() {
        assert_eq!(parse_pointer_lock_marker("__gpui_cef_pointer_lock__:1"), Some(true));
        assert_eq!(parse_pointer_lock_marker("__gpui_cef_pointer_lock__:0"), Some(false));
        assert_eq!(parse_pointer_lock_marker("__gpui_cef_pointer_lock__:x"), None);
        assert_eq!(parse_pointer_lock_marker("hello"), None);
    }

    #[test]
    fn shim_logs_the_marker_it_is_parsed_with() {
        assert!(POINTER_LOCK_SHIM.contains(POINTER_LOCK_MARKER));
    }

    #[test]
    fn plain_typing_and_arrows_are_not_shortcuts() {
        assert!(shortcut_candidates(0, b'A' as i32).is_empty());
        assert!(shortcut_candidates(EVENTFLAG_SHIFT_DOWN, b'A' as i32).is_empty());
        assert!(shortcut_candidates(0, 0x25).is_empty()); // VK_LEFT
        assert!(shortcut_candidates(0, 0x20).is_empty()); // VK_SPACE
    }

    #[test]
    fn windows_function_and_modified_shortcuts_are_recognized() {
        assert_eq!(
            shortcut_candidates(0, 0x7A), // VK_F11
            vec![Keystroke::parse("f11").unwrap()]
        );
        assert_eq!(
            shortcut_candidates(0, 0x74), // VK_F5
            vec![Keystroke::parse("f5").unwrap()]
        );
        assert_eq!(
            shortcut_candidates(EVENTFLAG_CONTROL_DOWN, b'W' as i32),
            vec![Keystroke::parse("ctrl-w").unwrap()]
        );
        assert_eq!(
            shortcut_candidates(EVENTFLAG_ALT_DOWN, 0x25),
            vec![Keystroke::parse("alt-left").unwrap()]
        );
        let zoom_plus = shortcut_candidates(EVENTFLAG_CONTROL_DOWN | EVENTFLAG_SHIFT_DOWN, 0xBB);
        assert!(zoom_plus.contains(&Keystroke::parse("ctrl-+").unwrap()));
    }
}
