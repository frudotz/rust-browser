# Windows CEF: mouse clicks, cursor capture and pointer lock

## Finding
The Windows backend hosts CEF (Alloy runtime) as a native child `HWND`; mouse
messages go straight to Chromium's `Chrome_RenderWidgetHostHWND`, not through
GPUI, so click delivery and mouse-up capture are Chromium's own. We found no
code path in `win/` that drops clicks. The most likely cause of "clicks do
nothing" in FPS games (veck.io) is that the Alloy runtime in CEF 158 lacks
`RequestPointerLock`: `requestPointerLock()` fails, the game never leaves its
"click to play" state, the cursor stays visible and leaves the tab, and the
game pauses on `pointerlockchange`. (Unverified on real Windows.)

## Change
Without registering any new CEF handler (nav-stall risk, see the Alloy /
`RuntimeStyle::CHROME` finding), `LoadHandler::on_load_start` injects
`input::POINTER_LOCK_SHIM` into every frame. The shim emulates the API:
`Element.requestPointerLock`, `document.pointerLockElement`,
`exitPointerLock`, `pointerlockchange`; it hides the cursor with
`cursor:none` and releases on Esc / blur / pagehide. It reports state through
the existing console handler as `__gpui_cef_pointer_lock__:1|0`;
`Shared::apply_pointer_lock` then `ClipCursor`s the OS cursor to the child
rect, and releases on focus loss, hide, close or unlock.

## Limits
- No real relative movement: `movementX/Y` come from ordinary mouse moves, so
  look-around stalls when the cursor reaches the clip edge (re-centering with
  `SetCursorPos` would inject spurious deltas; not attempted).
- The shim runs at `on_load_start`; scripts that run earlier in a frame, or
  that cache `requestPointerLock` first, can miss it.
- A page can forge the console marker; the worst effect is confining the
  cursor to its own view, which real pointer lock does too.
- Real fix: a CEF build/runtime with Alloy pointer-lock support.
