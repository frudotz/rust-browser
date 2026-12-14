# Desktop tab lifecycle (N2.2)

Set `RB_TAB_DISCARD=1` before launch to enable observation and discard evaluation.
It defaults off. On macOS the controller samples kernel pressure at most
once every five seconds. Unknown pressure skips the sample. No freeze is issued.

**No live tab currently qualifies.** CEF does not yet report media playback,
capture, WebRTC, uploads or unsaved form input to the controller. Each missing
signal vetoes discard. Native security prompts and safe document reconstruction
(method, history and scroll state) also lack complete observations. Pending
downloads, pinned tabs, blocked-navigation resets and quarantined extensions
are protected. Interactive sessions reject agent profiles.

The native bridge unconditionally vetoes discard independently of protection
signals. Completing those signals alone cannot enable native discard. This
feature currently saves no memory.

Discard retains the shell entry in its original session until selection
reopens its validated URL in the same engine. Tests simulate complete signals.
N2.3 will measure memory use.

## Why native discard stays disabled (N2.5)

The bridge selects Chrome style for both browser and window. CEF 158.0.7
(`include/cef_life_span_handler.h`) documents `DoClose` for Alloy style.
Even there, unload has already run or been skipped. Returning true requires
the application to finish closing and can leave a partially closed browser.
It cannot reliably restore a live tab. `OnBeforeClose` only reports teardown.

The Views `CanClose` veto (`include/views/cef_window_delegate.h`) does not
seal the browser against download starts. UI-thread serialization orders
callbacks but provides no guarantee that a pending attachment response has
already produced a callback when the window is checked. A response could
become a download after that check and before teardown. Tracking unresolved
`OnBeforeDownload` calls misses this interval. In `include/cef_download_handler.h`,
updates can precede or follow that callback and `StartDownload` skips
`CanDownload`.

[Download ownership](../../docs/research/n2-safe-discard-freeze.md#32-download-ownership-lifetime-transfer-v)
follows the item's associated WebContents. A popup opened via `window.open`
or an action in another tab cannot be classified by the initiating tab alone.
The callback contract gives no earlier barrier for `blob:` or `data:` either.

In the [macOS survival fixture](../../benchmarks/n2_download_survival/README.md),
closing the owner with `CloseBrowser(true)` yielded 0/10 successful downloads
after progress and 0/10 immediately after continuing `OnBeforeDownload`.
Closing a sibling yielded 10/10. These results show the cost of missing a
download even with a shared context. They do not measure the timing window.
Keep the veto until the host can atomically exclude new starts and account
for pending and active downloads through teardown, or guarantee safe completion
independent of the closing browser.

## Native request filtering

Set `RB_CEF_FILTER_LIST` to a trusted local UTF-8 regular file. The 8 MiB and
200,000-line limits do not bound engine construction or matching work.
Unreadable, non-regular, empty, whitespace-only, non-UTF-8 or over-limit
files leave filtering disabled. `ContentFilter::from_rules` ignores parse
diagnostics, so malformed or unsupported rules may be skipped while other
rules still apply. Requests fail open when FFI inputs exceed their limits
in UTF-16 code units (16,384 for the URL, 2,048 for the initiator and 64 for
the method). For opaque initiators
in a verified web frame tree, the matcher uses an empty source hostname and
third-party semantics. CEF copies the entire frame URL even for a prefix
check. Across all tabs, opaque ancestry checks share 32 frame URL reads
per rolling second, charging each ancestor before the copy. Exhaustion
leaves ancestry unverified and allows the request. Bursts can therefore
reduce ad blocking even in another tab. No classification survives a
request, and privileged schemes remain exempt.

Run `run_macos.py --native-smoke` with `RB_FILTER_SMOKE=off` and then
`RB_FILTER_SMOKE=on`. The loopback probe checks a script and sandboxed
iframe images against controls, including a burst from a padded `data:` frame.
`RB_FRAME_READS` reports full reads of URLs at least 1 Mi UTF-16 units long
and denied reads. The enabled probe expects both blocking and fail-open
results within the burst. WebSocket handshakes currently bypass this
hook and should reach the server in both runs.
