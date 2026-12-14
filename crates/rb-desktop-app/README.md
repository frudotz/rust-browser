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
