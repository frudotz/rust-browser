# Rust Browser user guide (desktop preview)

This describes the desktop shell in `desktop/` (GPL-3.0, based on Orbit) as
`v0.1.0-preview.1`. It is written from the code in `desktop/app/src`; where a
behavior is not measured or verified, it says so.

## Status and limitations

- **Unsigned preview.** Windows SmartScreen and macOS Gatekeeper will warn;
  see [desktop/README.md](../desktop/README.md#rust-browser-preview) for install steps.
- **Windows and Linux are experimental.** The primary target is macOS
  (Apple Silicon). Some features differ by platform; for example the memory
  reading used by the memory saver exists only on macOS (`memory.rs`).
- **The RAM-saving goal (about 50% of Chrome) is not measured yet.** Nothing
  here claims a memory figure. Set `RB_MEM_LOG=1` to log the process tree's
  footprint and tab counts once a minute (macOS only).
- No auto-update; pointer lock is emulated and unverified in games; stock CEF
  has no H.264/AAC on macOS.

## Layouts: sidebar or top bar

Settings, Appearance chooses one of two views of the same tabs and Spaces:

- **Sidebar (Arc-style)**, the default: tabs, address and Spaces in a column
  beside the page.
- **Top bar (Chrome-style)**: a tab strip across the top, the toolbar below.

The change applies at once. Toggle the sidebar with Cmd-S (macOS) or Ctrl-S.

## Themes

Settings, Appearance: **System** (default; follows the OS light or dark),
**Dark**, **Dark high contrast**, **Light**, **Neon**.

## Settings

Open with Cmd-, (macOS), or `orbit://settings`. Sections:

Appearance, Search engine, Privacy and security, Performance, Downloads,
Languages, On startup, Default browser, System and advanced, Extensions,
About. An Agents section appears only if enabled (it is off by default and
under Experimental). The page has a side navigation and a search box.

- **On startup:** *Continue where you left off* (default) or *New window with
  a new tab*. After a run that did not quit cleanly, the previous tabs still
  come back.
- **Search engine:** built-in engines or a custom one (the address must be a
  web address containing `%s`), keywords, and whether typed text is sent for
  suggestions.
- **Privacy:** block third-party cookies, Do Not Track, per-site settings.

## Tab sleeping and memory saver

Settings, Performance:

- **Put idle tabs to sleep after:** 15 min, 30 min, 1 h (default), 2 h or 6 h,
  or never. A sleeping tab is unloaded and reloads when you open it.
- **Memory saver:** *Off*, *Moderate* (default) or *Aggressive*. With it on,
  the idle limit shrinks under memory pressure (to a third of the limit at
  *Warn*, a tenth at *Critical*, never below 5 minutes), and *Aggressive*
  also halves the limit. Pressure is judged from the browser's total memory:
  *Moderate* warns at 3 GiB and is critical at 6 GiB; *Aggressive* at 1.5 and
  3 GiB. *Off* applies only the idle limit. On platforms without a memory
  reading, pressure stays normal.
- **Never put to sleep:** the tab you are looking at, tabs on a call or using
  camera, microphone or screen capture, and tabs whose site may show
  notifications or that have crashed. With the saver on (not *Off*), tabs
  playing sound, downloading a file, holding unsaved typed text, or pinned
  also stay awake.
- **Archive Today tabs after:** 12 h (default), 1 day, 1 week or 30 days.

These thresholds come from `settings.rs` and `browser/sleep_policy.rs`; how
much memory they save has not been measured.

## Downloads

Downloads belong to the whole browser, not a tab. The list shows in the
sidebar and at `orbit://downloads` (Cmd-Shift-J); finished ones are kept
between launches (up to 200). The folder is set under Settings, Downloads
(default `~/Downloads`) through a folder picker and takes effect after a
restart.

## Print panel

Cmd-P (Ctrl-P elsewhere) makes a PDF of the page and shows it in a tab with a
card: **Portrait/Landscape**, **Margins** (Default, None, Minimum), **Cancel**,
**Save as PDF** and **Print**. Only Print opens the system print dialog, which
has no preview.

## Shortcuts

Cmd on macOS; Ctrl on Windows and Linux (from `actions.rs`).

| Action | Keys |
| --- | --- |
| New tab / window / private window | Cmd-T / Cmd-N / Cmd-Shift-N |
| Close / reopen tab | Cmd-W / Cmd-Shift-T |
| Pin tab | Cmd-D |
| Address bar | Cmd-L |
| Tab 1-8, last tab | Cmd-1..8, Cmd-9 |
| Space 1-9 | Ctrl-1..9 on macOS |
| Next / previous tab | Cmd-Alt-Down / Cmd-Alt-Up, or Cmd-} / Cmd-{ |
| Recent tab | Ctrl-Tab |
| Back / forward | Cmd-[ / Cmd-] |
| Reload / hard reload / stop | Cmd-R / Cmd-Shift-R / Cmd-. |
| Zoom in / out / reset | Cmd-= / Cmd-- / Cmd-0 |
| Find, next, previous | Cmd-F, Cmd-G, Cmd-Shift-G |
| Toggle sidebar / split view | Cmd-S / Ctrl-Shift-S |
| Copy URL / as Markdown | Cmd-Shift-C / Cmd-Shift-Alt-C |
| Clear unpinned tabs | Cmd-Shift-K |
| Dev tools / view source | Cmd-Alt-I / Cmd-U |
| Print, history, downloads, settings | Cmd-P, Cmd-Y, Cmd-Shift-J, Cmd-, |
| Fullscreen | Ctrl-Cmd-F |

Some Windows/Linux bindings differ; `actions.rs` is the authority.

## Where your data lives

- Profile (cookies, logins, history, `settings.json`): macOS
  `~/Library/Application Support/Orbit Browser`; Windows
  `%LOCALAPPDATA%\Orbit Browser\profile`. The folder keeps the legacy name so
  existing profiles keep working.
- Logs: macOS `~/Library/Logs/Rust Browser`; Windows
  `%LOCALAPPDATA%\Rust Browser\logs`.

Include recent log files when reporting a bug.
