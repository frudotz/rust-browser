# Desktop `RefCell already borrowed` — static analysis

Scope: static reading of `desktop/` only; no GUI run, no patches applied. This note
explains three logged `ERROR gpui::window] RefCell already borrowed` lines and two
unexpected closes. Patches below are proposals, not applied.

## Observed facts

- `pump.rs:380–382` states the contract: driving CEF inside a gpui borrow lets
  gpui's paint re-enter from Chromium's run loop and panic with "RefCell already
  borrowed". `on_tick` calls `cef::do_message_loop_work()` at `pump.rs:384` on a
  CFRunLoop timer, outside gpui borrows (`desktop/README.md:310–345`).
- `shared.rs:442–445` states the same for `was_resized()` mid-layout: CEF can spin
  the run loop, and anything gpui handles from there (macOS menu validation) finds
  the App already borrowed and panics. `shared.rs:447` schedules the pump instead.
- However, the **windowed** path in the same function calls
  `self.apply_native_frame(view)` synchronously (`shared.rs:419`) from
  `set_layout`, documented as "Called from gpui's prepaint" (`shared.rs:393`).
  The comment at `shared.rs:416–417` assumes "nothing calls back into gpui from
  here", which the off-screen path explicitly contradicts (`shared.rs:442–445`).
  `hold_size` (`shared.rs:463–468`), `set_overlay` (`shared.rs:472–478`) and
  `set_overlay_spots` (`shared.rs:482–489`) also call `apply_native_frame` inline
  while gpui holds the App.
- `apply_native_frame` reads `self.spots.borrow()` (`shared.rs:506`) and calls
  `view.set_frame(...)` (`shared.rs:513`), an AppKit/ObjC call into CEF's native view.
- Caught panics: `panics::guard` logs `"{what} panicked, and was dropped"` at
  error and sets `CAUGHT` (`panics.rs:38–48`). The next pump tick's
  `check_after_panics` (`pump.rs:442–457`) aborts if no App exists (`449`) or if
  `gpui_still_runs` fails (`456`, defined `463–470` — a panic through a gpui update
  leaves a deferred call permanently unrun, so the probe times out as `false`).
- Uncaught panics still fire `crash::install`'s hook (`crash.rs:116–137`), which
  writes `Location:`/message/backtrace; `panic_cause` maps "already borrowed" to
  "RefCell borrow" (`crash.rs:374`). The doc comment at `crash.rs:113–115` notes a
  panic crossing into AppKit aborts the process.
- Other exit paths: launch is wrapped in `catch_unwind` → `fail_to_start` →
  `std::process::exit(1)` (`main.rs:441–452`, `crash.rs:455–471`); the Quit action
  defers `quit_unless_downloading` → `quit_now` → `finish_session` + `cx.quit()`
  (`main.rs:574–588`), then `runtime.shutdown()` after `run()` returns
  (`main.rs:676–689`). `nsapp.rs:76–98` swizzles `terminate:`.
- `update_window` path: `tick_windowed` calls `apply_native()`
  (`pump.rs:564`) and then `cx.update_window(...)` (`pump.rs:576`) around
  `window.focus` and `window.dispatch_keystroke` (`579–584`); actions triggered
  there can run `sync_history_menu` (`pages.rs:111–125`, calls `cx.set_menus` at
  `123`), i.e. AppKit menu validation from inside a gpui update.
- Open detail: no literal `log::error!("RefCell already borrowed")` exists in the
  cached `gpui-0.3.0` or the vendored Zed tree (`window.rs:448,3216` are unrelated
  messages); the `gpui::window` target line is most likely gpui's own borrow-error
  reporting path at the pinned `ZED_REV` (`desktop/scripts/vendor-gpui.sh`), not
  reproduced here. `AppBorrowError` formats `"RefCell already borrowed: attempted …"`
  at `gpui-0.3.0/src/app.rs:110`.

## Hypotheses (ranked)

### H1 (top): windowed `set_layout` re-enters gpui through `set_frame` mid-prepaint
Evidence: `shared.rs:393`, `419`, `442–445`, `500–514`; `native.rs` `pass_to_gpui!`
blockers forward mouse events to gpui via `msg_send!` (`native.rs:38–63`).
Confirmation: add a thread-local re-entrancy depth/borrow probe around `set_layout`
and log when `set_frame` invokes any Rust/ObjC callback that reaches `App::update`;
or temporarily route `apply_native_frame` through the pump and see whether the three
errors disappear. Check crash logs for `Location:` inside `shared.rs:419`/`513` or a
gpui window prepaint frame.

```diff
--- a/desktop/crates/gpui-cef/src/platform/cef/shared.rs
+++ b/desktop/crates/gpui-cef/src/platform/cef/shared.rs
@@ set_layout (windowed branch)
-            self.bounds.set(bounds);
-            self.apply_native_frame(view);
-            self.view_size.set(bounds.size);
-            self.scale_factor.set(scale_factor);
+            self.bounds.set(bounds);
+            self.view_size.set(bounds.size);
+            self.scale_factor.set(scale_factor);
+            self.native_frame_dirty.set(true);
+            super::pump::schedule(0.);
             return;
```

### H2: gpui update → AppKit menu/event callback → gpui re-borrow
Evidence: `pump.rs:543–557` emits events inside `webview.update`; entities reacting
to them call `sync_history_menu` (`pages.rs:123` `cx.set_menus`), which makes AppKit
validate the menu bar and can dispatch key equivalents (`native.rs:91–122`) or
swizzled `sendEvent:` (`nsapp.rs:52–67`) while the App is borrowed. Same shape
documented at `shared.rs:442–445`.
Confirmation: log at `sync_history_menu` entry/exit with an App-borrow guard, or
move menu sync to `cx.defer`/pump and watch for disappearance.

```diff
--- a/desktop/app/src/browser/pages.rs
+++ b/desktop/app/src/browser/pages.rs
@@ sync_history_menu
-    cx.set_menus(crate::actions::menus(&closed));
-    cx.set_global(ListedClosed(closed));
+    cx.set_global(ListedClosed(closed.clone()));
+    let menus = crate::actions::menus(&closed);
+    cx.defer(move |cx| cx.set_menus(menus));
```

### H3: ObjC swizzle / mouse blocker calls into gpui while App is borrowed
Evidence: `native.rs:38–63` (`pass_to_gpui!` `msg_send!` to the gpui view),
`native.rs:91–122` (`key_equivalent`), `nsapp.rs:52–98` (`sendEvent:`,
`terminate:`). If AppKit delivers these re-entrantly during a tracked menu/modal
loop started inside a gpui update, the wrapper reaches gpui with the borrow held.
Confirmation: instrument the wrappers to log whether a gpui `App::update` probe
succeeds at entry; if it fails, capture the calling stack.

```diff
--- a/desktop/crates/gpui-cef/src/platform/cef/native.rs
+++ b/desktop/crates/gpui-cef/src/platform/cef/native.rs
@@ pass_to_gpui! (macro body)
                 let above: *mut AnyObject = msg_send![this, superview];
                 if let Some(above) = above.as_ref() {
-                    let _: () = msg_send![above, $selector: event];
+                    // If gpui's App is already borrowed, queue the event to the
+                    // pump instead of calling back into gpui synchronously.
+                    if crate::platform::cef::pump::app_is_free() {
+                        let _: () = msg_send![above, $selector: event];
+                    } else {
+                        crate::platform::cef::pump::queue_mouse(above as *mut _, $selector, event);
+                    }
                 }
```

### H4: why the app closes — deliberate abort after a caught panic (and one clean quit)
Evidence: after any guarded panic (`pump.rs:409`, `427`), `check_after_panics`
aborts when gpui no longer runs deferred work (`pump.rs:451–456`) or when no App is
registered yet (`pump.rs:447–449`): a hard close with no Rust backtrace, matching
"unexpected close". If the panic instead unwinds across `extern "C-unwind"` or
crosses AppKit, the process aborts per `crash.rs:113–115`. The second close is
consistent with the normal Quit path (`main.rs:574–588` `quit_now` → `cx.quit()`,
`runtime.shutdown()` at `676–689`, `nsapp.rs:76–98`), which remains reachable
because `terminate:` is only delayed, not blocked.
Confirmation: look at the tail of the app log for `gpui cannot go on after the panic;
ending` / `a panic was caught before the browser was up` (`pump.rs:448,455`) versus
`finish_session`; correlate timestamps with the three `RefCell already borrowed`
lines.

## Recommended order

1. Apply H1 probe/patch first (narrowest, matches both code comments' failure mode).
2. If errors persist, apply H2 and H3 narrowing probes.
3. Keep H4's abort guard as-is; it is the intended last resort, not a bug.
