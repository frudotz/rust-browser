//! Pure, OS-independent Pointer Lock emulation state machine, coordinate math,
//! console control protocol, and DOM JavaScript shim for Windows Alloy CEF.
//!
//! CEF 158's `RuntimeStyle::ALLOY` (`AlloyBrowserHostImpl`) does not implement
//! `content::WebContentsDelegate::RequestPointerLock` and rejects every native
//! lock request with `kUnknownError`, while switching child `HWND`s to
//! `RuntimeStyle::CHROME` or registering `CefPermissionHandler` triggers ~50 s
//! first-navigation stalls on Windows CI. Emulating Pointer Lock in-process
//! keeps `RuntimeStyle::ALLOY`, the full Chromium sandbox (`no_sandbox = 0`),
//! and the existing `CefClient` handler set intact.

use std::time::{Duration, Instant};

/// Internal console prefix emitted by [`SHIM_JS`] and consumed by
/// `DisplayHandler::on_console_message` on the Windows UI thread.
const CONTROL_PREFIX: &str = "__gpui_cef_pl__:";

/// Maximum age of a native Win32 mouse-down or key-down event required before
/// the browser process honours a pointer-lock request from a page (matching
/// Chromium's 5-second transient user activation lifespan).
const USER_GESTURE_WINDOW: Duration = Duration::from_secs(5);

/// Maximum inward margin (in physical pixels) kept around the recenter anchor
/// inside the `ClipCursor` rectangle so rapid high-DPI flicks never hit the
/// clip edge between messages while clicks inside sub-frames stay in-frame.
const MAX_ANCHOR_MARGIN_PX: i32 = 96;

/// Minimum inward margin (in physical pixels) from the child `HWND` edges for
/// `ClipCursor`, keeping the OS cursor clear of parent resize borders.
const MIN_CLIP_INSET_PX: i32 = 2;

/// Script evaluated across frames when the browser process releases pointer
/// lock (e.g. on `Esc`, focus loss, window deactivation, or tab hide).
pub(crate) const UNLOCK_JS: &str =
    "(function(){if(window.__orbitPointerLock){window.__orbitPointerLock.unlock(false);}})();";

/// Script evaluated across frames when the browser process rejects a pointer
/// lock request (e.g. missing native user gesture or unfocused window).
pub(crate) const LOCK_ERROR_JS: &str =
    "(function(){if(window.__orbitPointerLock){window.__orbitPointerLock.unlock(true);}})();";

/// Idempotent DOM Pointer Lock shim injected into web frames on Windows Alloy.
///
/// Implements `Element.prototype.requestPointerLock`,
/// `Document.prototype.exitPointerLock`, `Document.prototype.pointerLockElement`,
/// and `ShadowRoot.prototype.pointerLockElement`, suppresses spurious
/// `mouseleave`/`pointerleave` pauses while locked, and retargets mouse/pointer/
/// wheel events that hit sibling HUD overlays (such as center crosshairs
/// lacking `pointer-events: none`) onto `pointerLockElement` per the W3C
/// Pointer Lock 2.0 specification.
pub(crate) const SHIM_JS: &str = r#"(function () {
  if (window.__orbitPointerLock) {
    return;
  }
  var PREFIX = "__gpui_cef_pl__:";
  var lockedElement = null;
  var redispatching = false;

  function notifyHost(cmd) {
    try {
      console.debug(PREFIX + cmd);
    } catch (_) {}
  }

  function queueEvent(name) {
    var fire = function () {
      try {
        document.dispatchEvent(new Event(name));
      } catch (_) {}
    };
    if (typeof queueMicrotask === "function") {
      queueMicrotask(fire);
    } else {
      Promise.resolve().then(fire);
    }
  }

  function activeLock() {
    if (lockedElement && !lockedElement.isConnected) {
      lockedElement = null;
      notifyHost("unlock");
      queueEvent("pointerlockchange");
    }
    return lockedElement;
  }

  function hostUnlock(isError) {
    if (!lockedElement && !isError) {
      return;
    }
    lockedElement = null;
    queueEvent(isError ? "pointerlockerror" : "pointerlockchange");
  }

  Object.defineProperty(window, "__orbitPointerLock", {
    value: Object.freeze({ unlock: hostUnlock }),
    configurable: false,
    enumerable: false,
    writable: false
  });

  Object.defineProperty(Document.prototype, "pointerLockElement", {
    configurable: true,
    enumerable: true,
    get: function () {
      var el = activeLock();
      if (!el || el.ownerDocument !== this) {
        return null;
      }
      var root = typeof el.getRootNode === "function" ? el.getRootNode() : this;
      if (root === this) {
        return el;
      }
      return root && root.host ? root.host : el;
    }
  });

  if (typeof ShadowRoot === "function" && ShadowRoot.prototype) {
    Object.defineProperty(ShadowRoot.prototype, "pointerLockElement", {
      configurable: true,
      enumerable: true,
      get: function () {
        var el = activeLock();
        if (!el || typeof el.getRootNode !== "function") {
          return null;
        }
        return el.getRootNode() === this ? el : null;
      }
    });
  }

  Element.prototype.requestPointerLock = function (_options) {
    if (!this || !(this instanceof Element) || !this.isConnected || this.ownerDocument !== document) {
      queueEvent("pointerlockerror");
      return Promise.reject(
        new DOMException("The target element is not in the DOM.", "WrongDocumentError")
      );
    }
    if (document.visibilityState === "hidden") {
      queueEvent("pointerlockerror");
      return Promise.reject(
        new DOMException("The page is not visible.", "SecurityError")
      );
    }
    if (!lockedElement && navigator.userActivation && !navigator.userActivation.isActive) {
      queueEvent("pointerlockerror");
      return Promise.reject(
        new DOMException("Pointer lock requires a user gesture.", "SecurityError")
      );
    }
    lockedElement = this;
    notifyHost("lock");
    queueEvent("pointerlockchange");
    return Promise.resolve();
  };

  Document.prototype.exitPointerLock = function () {
    if (this !== document) {
      throw new TypeError("Illegal invocation");
    }
    if (lockedElement) {
      lockedElement = null;
      notifyHost("unlock");
      queueEvent("pointerlockchange");
    }
  };

  function suppressLeave(ev) {
    if (activeLock()) {
      ev.stopImmediatePropagation();
    }
  }

  window.addEventListener("mouseleave", suppressLeave, true);
  window.addEventListener("pointerleave", suppressLeave, true);
  document.addEventListener("mouseleave", suppressLeave, true);
  document.addEventListener("pointerleave", suppressLeave, true);

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden" && lockedElement) {
      lockedElement = null;
      notifyHost("unlock");
      queueEvent("pointerlockchange");
    }
  }, true);

  window.addEventListener("pagehide", function () {
    if (lockedElement) {
      lockedElement = null;
      notifyHost("unlock");
    }
  }, true);

  window.addEventListener("contextmenu", function (ev) {
    if (activeLock()) {
      ev.preventDefault();
    }
  }, true);

  function cloneToLockedTarget(ev) {
    if (redispatching || !ev.isTrusted) {
      return;
    }
    var el = activeLock();
    if (!el || !ev.target || ev.target === el || (el.contains && el.contains(ev.target))) {
      return;
    }
    ev.stopImmediatePropagation();
    var init = {
      bubbles: true,
      cancelable: ev.cancelable,
      composed: ev.composed,
      view: window,
      detail: ev.detail,
      screenX: ev.screenX,
      screenY: ev.screenY,
      clientX: ev.clientX,
      clientY: ev.clientY,
      ctrlKey: ev.ctrlKey,
      altKey: ev.altKey,
      shiftKey: ev.shiftKey,
      metaKey: ev.metaKey,
      button: ev.button,
      buttons: ev.buttons,
      movementX: ev.movementX || 0,
      movementY: ev.movementY || 0
    };
    var clone;
    if (typeof WheelEvent === "function" && ev instanceof WheelEvent) {
      init.deltaX = ev.deltaX;
      init.deltaY = ev.deltaY;
      init.deltaZ = ev.deltaZ;
      init.deltaMode = ev.deltaMode;
      clone = new WheelEvent(ev.type, init);
    } else if (typeof PointerEvent === "function" && ev instanceof PointerEvent) {
      init.pointerId = ev.pointerId;
      init.width = ev.width;
      init.height = ev.height;
      init.pressure = ev.pressure;
      init.tangentialPressure = ev.tangentialPressure;
      init.tiltX = ev.tiltX;
      init.tiltY = ev.tiltY;
      init.twist = ev.twist;
      init.pointerType = ev.pointerType;
      init.isPrimary = ev.isPrimary;
      clone = new PointerEvent(ev.type, init);
    } else {
      clone = new MouseEvent(ev.type, init);
    }
    if (clone.movementX !== init.movementX || clone.movementY !== init.movementY) {
      try {
        Object.defineProperties(clone, {
          movementX: { value: init.movementX },
          movementY: { value: init.movementY }
        });
      } catch (_) {}
    }
    redispatching = true;
    try {
      el.dispatchEvent(clone);
    } finally {
      redispatching = false;
    }
  }

  var RETARGET_EVENTS = [
    "mousemove",
    "mousedown",
    "mouseup",
    "click",
    "auxclick",
    "dblclick",
    "pointermove",
    "pointerdown",
    "pointerup",
    "wheel"
  ];
  for (var i = 0; i < RETARGET_EVENTS.length; i++) {
    window.addEventListener(RETARGET_EVENTS[i], cloneToLockedTarget, true);
  }
})();"#;

/// Command sent from [`SHIM_JS`] to the Windows browser process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlCommand {
    Lock,
    Unlock,
}

/// Parses an internal pointer-lock console line, returning `None` for any
/// ordinary console output or `gpui-cef:message:` line.
pub(crate) fn parse_control_message(line: &str) -> Option<ControlCommand> {
    match line.strip_prefix(CONTROL_PREFIX)? {
        "lock" => Some(ControlCommand::Lock),
        "unlock" => Some(ControlCommand::Unlock),
        _ => None,
    }
}

/// Returns true if `url` belongs to a web document frame where [`SHIM_JS`]
/// should be installed (excluding `chrome://`, `devtools://`, `view-source:`,
/// and extension frames).
pub(crate) fn should_inject_shim(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "about:blank"
        || lower == "about:srcdoc"
        || lower.starts_with("about:blank#")
        || lower.starts_with("about:blank?")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
}

/// Checks whether a recorded native Win32 input timestamp falls within
/// [`USER_GESTURE_WINDOW`] of `now`.
pub(crate) fn is_gesture_fresh(last_gesture: Option<Instant>, now: Instant) -> bool {
    last_gesture.is_some_and(|ts| now.saturating_duration_since(ts) <= USER_GESTURE_WINDOW)
}

/// Physical-pixel screen point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScreenPoint {
    pub(crate) x: i32,
    pub(crate) y: i32,
}

/// Physical-pixel screen rectangle (`right` and `bottom` are exclusive,
/// matching Win32 `RECT`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScreenRect {
    pub(crate) left: i32,
    pub(crate) top: i32,
    pub(crate) right: i32,
    pub(crate) bottom: i32,
}

impl ScreenRect {
    fn width(self) -> i32 {
        self.right.saturating_sub(self.left)
    }

    fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }

    fn is_valid(self) -> bool {
        self.width() > 0 && self.height() > 0
    }

    fn contains(self, pt: ScreenPoint) -> bool {
        self.is_valid()
            && pt.x >= self.left
            && pt.x < self.right
            && pt.y >= self.top
            && pt.y < self.bottom
    }
}

/// Anchor coordinates converted to DIPs for `cef::MouseInputEvent`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct DipPosition {
    pub(crate) x: f32,
    pub(crate) y: f32,
    pub(crate) screen_x: f32,
    pub(crate) screen_y: f32,
}

/// Computes the `ClipCursor` screen rectangle for a browser view, inset past
/// rounded corners (`SetWindowRgn`) and parent window resize edges while
/// guaranteeing at least a `1x1` interior for any positive view size.
fn compute_clip_rect(view_screen_rect: ScreenRect, corner_radius_px: i32) -> Option<ScreenRect> {
    if !view_screen_rect.is_valid() {
        return None;
    }
    let w = view_screen_rect.width();
    let h = view_screen_rect.height();
    let desired = corner_radius_px.max(MIN_CLIP_INSET_PX);
    let inset_x = desired.clamp(0, ((w - 1) / 2).max(0));
    let inset_y = desired.clamp(0, ((h - 1) / 2).max(0));
    Some(ScreenRect {
        left: view_screen_rect.left + inset_x,
        top: view_screen_rect.top + inset_y,
        right: view_screen_rect.right - inset_x,
        bottom: view_screen_rect.bottom - inset_y,
    })
}

/// Picks a recenter anchor point inside `clip_rect`, preserving the user's
/// click location (clamped away from `clip_rect` edges so high-frequency mouse
/// deltas have headroom in all four directions, while remaining inside clicked
/// sub-frames).
fn compute_anchor_point(clip_rect: ScreenRect, cursor: Option<ScreenPoint>) -> ScreenPoint {
    let w = clip_rect.width().max(1);
    let h = clip_rect.height().max(1);
    let center = ScreenPoint {
        x: clip_rect.left + w / 2,
        y: clip_rect.top + h / 2,
    };
    let Some(pt) = cursor.filter(|&pt| clip_rect.contains(pt)) else {
        return center;
    };
    let margin_x = ((w - 1) / 3).clamp(0, MAX_ANCHOR_MARGIN_PX);
    let margin_y = ((h - 1) / 3).clamp(0, MAX_ANCHOR_MARGIN_PX);
    let min_x = clip_rect.left + margin_x;
    let max_x = (clip_rect.right - 1 - margin_x).max(min_x);
    let min_y = clip_rect.top + margin_y;
    let max_y = (clip_rect.bottom - 1 - margin_y).max(min_y);
    ScreenPoint {
        x: pt.x.clamp(min_x, max_x),
        y: pt.y.clamp(min_y, max_y),
    }
}

/// Converts a physical screen anchor point into widget-relative and
/// desktop-relative DIP coordinates for `cef::MouseInputEvent`.
fn anchor_to_dip(anchor: ScreenPoint, view_origin: ScreenPoint, scale_factor: f32) -> DipPosition {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    DipPosition {
        x: (anchor.x.saturating_sub(view_origin.x) as f32) / scale,
        y: (anchor.y.saturating_sub(view_origin.y) as f32) / scale,
        screen_x: (anchor.x as f32) / scale,
        screen_y: (anchor.y as f32) / scale,
    }
}

/// Action returned by [`LockTracker::on_mouse_move`] for a Win32 `WM_MOUSEMOVE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MoveAction {
    /// Zero delta from `reference` (e.g. the synthetic `WM_MOUSEMOVE` emitted
    /// by `SetCursorPos`); swallow without queuing movement.
    SwallowWarpEcho,
    /// Non-zero relative delta was accumulated; caller should warp OS cursor
    /// back to `warp_to`, report the warp outcome via
    /// [`LockTracker::note_warp_result`], and schedule a pump flush.
    Accumulated { warp_to: ScreenPoint },
}

/// Coalesced relative mouse movement ready to send via
/// `CefBrowserHost::send_mouse_event`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PendingRelativeMove {
    pub(crate) movement_x: i32,
    pub(crate) movement_y: i32,
    pub(crate) dip: DipPosition,
}

/// Geometry update instructions produced when the locked child `HWND` moves or
/// resizes (e.g. fullscreen transition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GeometryUpdate {
    pub(crate) clip_rect: Option<ScreenRect>,
    pub(crate) warp_to: Option<ScreenPoint>,
}

/// Pure pointer-lock cursor confinement and relative-delta tracker.
#[derive(Clone, Debug)]
pub(crate) struct LockTracker {
    clip_rect: ScreenRect,
    view_origin: ScreenPoint,
    scale_factor: f32,
    anchor: ScreenPoint,
    reference: ScreenPoint,
    defer_warp_until_move_or_release: bool,
    pending_dx: i32,
    pending_dy: i32,
}

impl LockTracker {
    /// Initializes a lock session for `view_screen_rect`.
    ///
    /// When `any_button_down` is true and `cursor` is already inside
    /// `clip_rect` (for example, `requestPointerLock()` called inside a
    /// `mousedown` handler), initial recentering is deferred until the mouse
    /// moves or all buttons are released so the matching `WM_LBUTTONUP` lands
    /// on the exact pressed pixel and synthesizes a DOM `click`.
    pub(crate) fn enter(
        view_screen_rect: ScreenRect,
        corner_radius_px: i32,
        scale_factor: f32,
        cursor: Option<ScreenPoint>,
        any_button_down: bool,
    ) -> Option<(Self, ScreenRect, Option<ScreenPoint>)> {
        let clip_rect = compute_clip_rect(view_screen_rect, corner_radius_px)?;
        let anchor = compute_anchor_point(clip_rect, cursor);
        let view_origin = ScreenPoint {
            x: view_screen_rect.left,
            y: view_screen_rect.top,
        };
        let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
            scale_factor
        } else {
            1.0
        };

        let (reference, defer_warp, initial_warp) = match cursor {
            Some(cur) if any_button_down && clip_rect.contains(cur) => (cur, cur != anchor, None),
            _ => (anchor, false, Some(anchor)),
        };

        Some((
            Self {
                clip_rect,
                view_origin,
                scale_factor: scale,
                anchor,
                reference,
                defer_warp_until_move_or_release: defer_warp,
                pending_dx: 0,
                pending_dy: 0,
            },
            clip_rect,
            initial_warp,
        ))
    }

    #[cfg(test)]
    fn anchor(&self) -> ScreenPoint {
        self.anchor
    }

    /// Processes a physical `WM_MOUSEMOVE` at `pt` (screen pixels).
    pub(crate) fn on_mouse_move(&mut self, pt: ScreenPoint) -> MoveAction {
        let dx = pt.x.saturating_sub(self.reference.x);
        let dy = pt.y.saturating_sub(self.reference.y);
        if dx == 0 && dy == 0 {
            return MoveAction::SwallowWarpEcho;
        }
        self.pending_dx = self.pending_dx.saturating_add(dx);
        self.pending_dy = self.pending_dy.saturating_add(dy);
        self.defer_warp_until_move_or_release = false;
        MoveAction::Accumulated {
            warp_to: self.anchor,
        }
    }

    /// Records any movement delta preceding a native button-down without
    /// warping, so stationary `DOWN` + `UP` pairs keep identical coordinates
    /// for click / double-click detection.
    pub(crate) fn on_mouse_button_down(&mut self, pt: ScreenPoint) -> bool {
        let dx = pt.x.saturating_sub(self.reference.x);
        let dy = pt.y.saturating_sub(self.reference.y);
        self.reference = pt;
        if dx == 0 && dy == 0 {
            return false;
        }
        self.pending_dx = self.pending_dx.saturating_add(dx);
        self.pending_dy = self.pending_dy.saturating_add(dy);
        true
    }

    /// Records any movement delta preceding a native button-up and recenters to
    /// `anchor` once all mouse buttons are released.
    pub(crate) fn on_mouse_button_up(
        &mut self,
        pt: ScreenPoint,
        any_other_button_down: bool,
    ) -> (bool, Option<ScreenPoint>) {
        let dx = pt.x.saturating_sub(self.reference.x);
        let dy = pt.y.saturating_sub(self.reference.y);
        let has_delta = dx != 0 || dy != 0;
        if has_delta {
            self.pending_dx = self.pending_dx.saturating_add(dx);
            self.pending_dy = self.pending_dy.saturating_add(dy);
        }
        if !any_other_button_down {
            self.defer_warp_until_move_or_release = false;
            if pt != self.anchor {
                return (has_delta, Some(self.anchor));
            }
        }
        self.reference = pt;
        (has_delta, None)
    }

    /// Updates `reference` after attempting `SetCursorPos(anchor)`. If
    /// `SetCursorPos` failed (e.g. under VM/RDP cursor integration), `reference`
    /// tracks `observed_pt` so subsequent deltas remain accurate.
    pub(crate) fn note_warp_result(&mut self, observed_pt: ScreenPoint, warp_succeeded: bool) {
        self.reference = if warp_succeeded {
            self.anchor
        } else {
            observed_pt
        };
    }

    /// Updates confinement bounds and DIP scale when the child `HWND` moves or
    /// resizes (e.g. entering fullscreen). Returns `None` if the new view rect
    /// is empty/invalid so the caller releases pointer lock.
    pub(crate) fn update_geometry(
        &mut self,
        view_screen_rect: ScreenRect,
        corner_radius_px: i32,
        scale_factor: f32,
    ) -> Option<GeometryUpdate> {
        let new_clip = compute_clip_rect(view_screen_rect, corner_radius_px)?;
        self.view_origin = ScreenPoint {
            x: view_screen_rect.left,
            y: view_screen_rect.top,
        };
        if scale_factor.is_finite() && scale_factor > 0.0 {
            self.scale_factor = scale_factor;
        }
        let clip_changed = new_clip != self.clip_rect;
        self.clip_rect = new_clip;

        let mut warp_to = None;
        if clip_changed || !new_clip.contains(self.anchor) {
            self.anchor = compute_anchor_point(new_clip, Some(self.anchor));
            if !self.defer_warp_until_move_or_release {
                warp_to = Some(self.anchor);
            }
        }
        Some(GeometryUpdate {
            clip_rect: clip_changed.then_some(new_clip),
            warp_to,
        })
    }

    /// Drains any accumulated relative `(dx, dy)` delta for injection into CEF.
    pub(crate) fn take_pending_delta(&mut self) -> Option<PendingRelativeMove> {
        if self.pending_dx == 0 && self.pending_dy == 0 {
            return None;
        }
        let dx = std::mem::replace(&mut self.pending_dx, 0);
        let dy = std::mem::replace(&mut self.pending_dy, 0);
        Some(PendingRelativeMove {
            movement_x: dx,
            movement_y: dy,
            dip: anchor_to_dip(self.anchor, self.view_origin, self.scale_factor),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_messages_parse_without_colliding_with_app_messages() {
        assert_eq!(
            parse_control_message("__gpui_cef_pl__:lock"),
            Some(ControlCommand::Lock)
        );
        assert_eq!(
            parse_control_message("__gpui_cef_pl__:unlock"),
            Some(ControlCommand::Unlock)
        );
        assert_eq!(parse_control_message("__gpui_cef_pl__:other"), None);
        assert_eq!(
            parse_control_message("gpui-cef:message:windows-smoke:640x480"),
            None
        );
        assert_eq!(parse_control_message("ordinary console line"), None);
    }

    #[test]
    fn shim_injection_targets_only_web_documents() {
        assert!(should_inject_shim("https://veck.io/"));
        assert!(should_inject_shim("http://127.0.0.1:8080/index.html"));
        assert!(should_inject_shim("about:blank"));
        assert!(should_inject_shim("about:srcdoc"));
        assert!(should_inject_shim("data:text/html,<canvas></canvas>"));
        assert!(should_inject_shim("blob:https://veck.io/1234"));
        assert!(should_inject_shim("file:///C:/game/index.html"));

        assert!(!should_inject_shim(""));
        assert!(!should_inject_shim("chrome://version"));
        assert!(!should_inject_shim("chrome-extension://abcdef/popup.html"));
        assert!(!should_inject_shim(
            "devtools://devtools/bundled/inspector.html"
        ));
        assert!(!should_inject_shim("view-source:https://veck.io/"));
        assert!(!should_inject_shim("chrome-error://chromewebdata/"));
    }

    #[test]
    fn gesture_freshness_respects_five_second_window() {
        let t0 = Instant::now();
        assert!(!is_gesture_fresh(None, t0));
        assert!(is_gesture_fresh(Some(t0), t0 + Duration::from_millis(250)));
        assert!(is_gesture_fresh(Some(t0), t0 + Duration::from_secs(5)));
        assert!(!is_gesture_fresh(
            Some(t0),
            t0 + Duration::from_millis(5001)
        ));
    }

    #[test]
    fn clip_rect_insets_past_rounded_corners_and_handles_tiny_views() {
        let view = ScreenRect {
            left: 100,
            top: 50,
            right: 1300,
            bottom: 850,
        };
        assert_eq!(
            compute_clip_rect(view, 12),
            Some(ScreenRect {
                left: 112,
                top: 62,
                right: 1288,
                bottom: 838,
            })
        );
        // Zero corner radius still insets by MIN_CLIP_INSET_PX (2px).
        assert_eq!(
            compute_clip_rect(view, 0),
            Some(ScreenRect {
                left: 102,
                top: 52,
                right: 1298,
                bottom: 848,
            })
        );
        // Tiny 2x2 view clamps inset to 0 so the clip rect stays non-empty.
        let tiny = ScreenRect {
            left: 10,
            top: 20,
            right: 12,
            bottom: 22,
        };
        assert_eq!(compute_clip_rect(tiny, 10), Some(tiny));
        // Empty view rejects lock.
        assert_eq!(
            compute_clip_rect(
                ScreenRect {
                    left: 10,
                    top: 10,
                    right: 10,
                    bottom: 20
                },
                0
            ),
            None
        );
    }

    #[test]
    fn continuous_360_rotation_accumulates_deltas_and_swallows_warp_echoes() {
        let view = ScreenRect {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        };
        let (mut tracker, _clip, initial_warp) =
            LockTracker::enter(view, 0, 1.25, None, false).unwrap();
        let anchor = tracker.anchor();
        assert_eq!(initial_warp, Some(anchor));

        // Warp echo from initial SetCursorPos(anchor) must be swallowed.
        assert_eq!(tracker.on_mouse_move(anchor), MoveAction::SwallowWarpEcho);
        assert_eq!(tracker.take_pending_delta(), None);

        // Sweep 5000px to the right across 20 ticks (far wider than the 1280px
        // monitor/view), warping back to anchor after every tick.
        let mut total_x = 0;
        for _ in 0..20 {
            let moved = ScreenPoint {
                x: anchor.x + 250,
                y: anchor.y - 10,
            };
            assert_eq!(
                tracker.on_mouse_move(moved),
                MoveAction::Accumulated { warp_to: anchor }
            );
            tracker.note_warp_result(moved, true);
            assert_eq!(tracker.on_mouse_move(anchor), MoveAction::SwallowWarpEcho);
            let pending = tracker.take_pending_delta().unwrap();
            total_x += pending.movement_x;
            assert_eq!(pending.movement_y, -10);
            assert!((pending.dip.x - (anchor.x as f32 / 1.25)).abs() < 1e-4);
        }
        assert_eq!(total_x, 5000);
    }

    #[test]
    fn mousedown_lock_defers_warp_until_mouseup_so_click_lands_on_same_pixel() {
        let view = ScreenRect {
            left: 100,
            top: 100,
            right: 900,
            bottom: 700,
        };
        // Click near top-left edge inside clip_rect while LBUTTON is held.
        let click_pt = ScreenPoint { x: 110, y: 115 };
        let (mut tracker, _clip, initial_warp) =
            LockTracker::enter(view, 0, 1.0, Some(click_pt), true).unwrap();
        // Must NOT warp before mouseup when button is held!
        assert_eq!(initial_warp, None);
        assert_ne!(tracker.anchor(), click_pt);

        // Stationary release at click_pt emits zero movement delta and now
        // triggers recentering to `anchor`.
        let (has_delta, warp_on_up) = tracker.on_mouse_button_up(click_pt, false);
        assert!(!has_delta);
        assert_eq!(warp_on_up, Some(tracker.anchor()));
        tracker.note_warp_result(click_pt, true);
        assert_eq!(
            tracker.on_mouse_move(tracker.anchor()),
            MoveAction::SwallowWarpEcho
        );
    }

    #[test]
    fn failed_set_cursor_pos_falls_back_to_unwarped_reference_without_drift() {
        let view = ScreenRect {
            left: 0,
            top: 0,
            right: 800,
            bottom: 600,
        };
        let (mut tracker, _, _) = LockTracker::enter(view, 0, 1.0, None, false).unwrap();
        let anchor = tracker.anchor();

        let p1 = ScreenPoint {
            x: anchor.x + 15,
            y: anchor.y + 5,
        };
        assert!(matches!(
            tracker.on_mouse_move(p1),
            MoveAction::Accumulated { .. }
        ));
        // Simulate SetCursorPos failing under RDP/VM integration.
        tracker.note_warp_result(p1, false);

        let p2 = ScreenPoint {
            x: p1.x + 20,
            y: p1.y - 3,
        };
        assert!(matches!(
            tracker.on_mouse_move(p2),
            MoveAction::Accumulated { .. }
        ));
        tracker.note_warp_result(p2, false);

        let delta = tracker.take_pending_delta().unwrap();
        assert_eq!(delta.movement_x, 35);
        assert_eq!(delta.movement_y, 2);
    }

    #[test]
    fn fullscreen_geometry_update_refreshes_clip_rect_and_anchor() {
        let windowed = ScreenRect {
            left: 200,
            top: 150,
            right: 1000,
            bottom: 750,
        };
        let (mut tracker, _, _) = LockTracker::enter(windowed, 10, 1.0, None, false).unwrap();
        let fullscreen = ScreenRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let update = tracker.update_geometry(fullscreen, 0, 1.0).unwrap();
        assert_eq!(
            update.clip_rect,
            Some(ScreenRect {
                left: 2,
                top: 2,
                right: 1918,
                bottom: 1078,
            })
        );
        assert!(update.warp_to.is_some());
    }

    #[test]
    fn button_down_captures_preceding_subframe_delta_without_warping_click_point() {
        let view = ScreenRect {
            left: 0,
            top: 0,
            right: 800,
            bottom: 600,
        };
        let (mut tracker, _, _) = LockTracker::enter(view, 0, 1.0, None, false).unwrap();
        let anchor = tracker.anchor();
        let click_pt = ScreenPoint {
            x: anchor.x + 6,
            y: anchor.y - 4,
        };
        assert!(tracker.on_mouse_button_down(click_pt));
        let delta = tracker.take_pending_delta().unwrap();
        assert_eq!((delta.movement_x, delta.movement_y), (6, -4));

        // Stationary release at the exact same pixel produces zero extra delta
        // and recenters back to `anchor`.
        let (has_delta, warp_to) = tracker.on_mouse_button_up(click_pt, false);
        assert!(!has_delta);
        assert_eq!(warp_to, Some(anchor));
    }

    #[test]
    fn js_shim_and_control_scripts_share_wire_protocol() {
        assert!(SHIM_JS.contains(CONTROL_PREFIX));
        assert!(SHIM_JS.contains("requestPointerLock"));
        assert!(SHIM_JS.contains("exitPointerLock"));
        assert!(SHIM_JS.contains("pointerLockElement"));
        assert!(UNLOCK_JS.contains("__orbitPointerLock.unlock(false)"));
        assert!(LOCK_ERROR_JS.contains("__orbitPointerLock.unlock(true)"));
    }
}
