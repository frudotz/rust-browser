# Draft: binding a screen share to the source that was picked

Status: a design for the next CEF build, not a patch. Nothing here has been
written against the 8127 source yet; names of Chromium types below are from
memory of recent branches and must be checked there.

## The gap

Orbit's share picker (`app/src/browser/share.rs`) lets the user choose a
screen or a window. The page script (`app/src/page_scripts/display_capture.js`)
then calls `getUserMedia` with `chromeMediaSource: 'desktop'` and the chosen
`chromeMediaSourceId` (`screen:<id>:0` or `window:<id>:0`), and the app lets
that one request through without the permission strip.

CEF tells the app only *that* a page wants desktop video
(`CEF_MEDIA_PERMISSION_DESKTOP_VIDEO_CAPTURE` in
`CefPermissionHandler::OnRequestMediaAccessPermission`), never *which*
source. So the app cannot check that the request it lets through names the
source the user picked. Today it narrows the window as far as it can from
outside (a ticket armed by the script right before its own call, good for one
request within a second, and only for a request that arrived after arming),
but a page that wins that race, or gets the script's channel token some other
way, could still capture a different screen or window than the one chosen.

## Where CEF decides

`libcef/browser/media_access_query.cc` (`CefMediaAccessQuery`, reached from
`media_capture_devices_dispatcher` / `CefBrowserContentsDelegate::
RequestMediaAccessPermission`) holds the whole `content::MediaStreamRequest`.
For a desktop request the source the page named is in
`request.requested_video_device_ids` (a vector in current Chromium; older
branches had a single `requested_video_device_id`). When the client allows the
request, `GetDevices()` builds the `blink::mojom::StreamDevicesSet`, and for
`GUM_DESKTOP_VIDEO_CAPTURE` it parses that id with
`content::DesktopMediaID::Parse()`, falling back to the main screen when it is
empty. That is the one place where both the id and the answer are in hand.

## Proposal: an expected source per browser, enforced in CEF

Follow the password bridge (`cef-save-prompt-bridge.patch`): plain exported C
functions looked up with `dlsym`, so no change to CEF's public API, the
translator or cef-rs, and a stock CEF simply lacks them.

```c
// The source the user chose for `browser_id`'s next desktop capture, as
// DesktopMediaID::ToString() writes it ("screen:69734272:0"). Good for one
// request; an empty or null id clears it. Returns 0 if there is no such
// browser.
CEF_EXPORT int orbit_media_expect_desktop_source(int browser_id,
                                                const char* source_id);
```

In `media_access_query.cc`:

1. A UI-thread map `browser_id -> std::string expected` (base::NoDestructor,
   like the password bridge's), filled by the function above.
2. In `HandleRequest`, before the client is asked: if the request is
   `GUM_DESKTOP_VIDEO_CAPTURE` and an expected source is set for the browser,
   take it out of the map (single use) and remember on the query whether
   `requested_video_device_ids` is exactly `{expected}`. Compare the parsed
   `DesktopMediaID`s, not the strings, so `screen:1:0` and its canonical form
   agree.
3. In the allow path (`GetDevices()` / the callback's `Continue`), if a source
   was expected and did not match, answer as denied
   (`MediaStreamRequestResult::PERMISSION_DENIED`) whatever the client said,
   and log it. If none was expected, behave as today.
4. Optionally expose the requested id to the client as well
   (`orbit_media_requested_source(browser_id, request_id)`), so the app can
   show "Sharing <window name>" from what is really captured. Not needed for
   the security fix.

Never let an empty `requested_video_device_ids` fall back to the main screen
while an expected source is set: an empty id must count as a mismatch.

`DISPLAY_VIDEO_CAPTURE` (`getDisplayMedia` itself) carries no source id; it
keeps going through the strip and CEF's main-screen default, as today.

## The Rust side once the build has it

- `crates/gpui-cef/src/platform/cef/media.rs`: look the symbol up at start
  like `passwords::connect`; add `Webview::expect_desktop_source(&str)`, a
  no-op without the symbol.
- `app/src/browser/share.rs` `on_picked`: call it with `source.media_id()`
  next to `source_chosen`, and clear it (`""`) wherever the ticket is dropped
  (`ended`, `Failed`, `Ready`, expiry).
- With the symbol present, the ticket's one-second window and "only one new
  request" rule can stay as a second line; the module doc in `share.rs`
  should then say the source is checked.

## How to test it on a Mac

1. Pick a window in the picker on a test page; the share works and shows that
   window.
2. On a test page that patches nothing but calls
   `getUserMedia({video:{mandatory:{chromeMediaSource:'desktop',
   chromeMediaSourceId:'screen:<main>:0'}}})` from a `focus` listener while
   the picker is closing: with the patch it is denied (or goes to the strip),
   never captured silently.
3. A stock CEF without the symbol behaves exactly as before.
