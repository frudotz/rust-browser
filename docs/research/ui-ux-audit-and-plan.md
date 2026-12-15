# UI/UX audit and plan — GPUI companion shell

**Read-only audit · 15 December 2026 · branch `ui-ux-audit` from `origin/develop` @ `ba6d3534944490c9646fada00e471b9b8510bdaa`**

## Scope and method

Files read (nothing else was scanned):

- `crates/rb-desktop-app/src/gpui_view.rs` (all 1322 lines) — rendering, input, window setup
- `crates/rb-desktop-app/src/tab_strip.rs` (all 373 lines) — tab logic and labels
- `crates/rb-desktop-app/src/ui_state.rs` (lines 1–120) — address policy, edit keys, tab commands
- `docs/research/11-ui-ux-and-design-system.md` (headings + component table)

Context that frames every finding: the GPUI window is a **companion control surface** next to native CEF browser views ("GPUI companion to native CEF Chrome Style Views", gpui_view.rs:1–2), it is **macOS-only** (tab_strip.rs:26), and it renders as **one vertically scrolling column** (gpui_view.rs:720–724) containing header, tab strip, toolbar, omnibox, extension review, settings, and downloads. The design doc (11-ui-ux-and-design-system.md) specifies a token system — 4/8 px base, 12/16/24/32 px spacing, 8 px corners, ≥32×32 px targets, 15 px system font / 14 px technical text, semantic ink/muted/hover/accent/error/ok colours, and a 2 px outer accent focus ring (doc line 41) — **none of which is implemented in the code read**.

Label convention: **[V]** = verified directly from the four files read; **[H]** = hypothesis requiring code or runtime evidence outside this audit's scope. Severity is for a daily user: **blocker** (trust or core daily flow broken), **major** (daily friction), **minor** (polish). Effort: S (< half a day), M (about a day), L (multi-day). No savings claims are made.

---

## 1. Findings — visual system

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| V1 | 38 inline `rgb(0x…)` literals across ~10 hard-coded hexes; no theme module, no shared constants. Palette: `0x111b28` bg, `0x1b2a3d` fields, `0x24364b` buttons/inactive tabs, `0x365679` hover+selection, `0xe6edf6` text, `0x9fb4c9`/`0x8fa3bb` muted, `0x71d7c5` accent, `0xffca76` warning, `0xff7a7a` error. | gpui_view.rs:528,537,542,561–566,587,608,616,621,625,653,667–676,702–703,725–726,766–767,784,796,839,844,855,904,923,938,967,972,977,998,1002,1006 | major | M | [V] |
| V2 | No light/dark or system-appearance handling at all; single fixed dark palette. | no appearance API anywhere in gpui_view.rs (grep-verified) | major | M–L | [V] |
| V3 | Code palette diverges from the measured design tokens (doc line 43 measured `tokens.css` pairs ≥5.928:1; code uses entirely different hexes). Contrast of the code palette is unmeasured. | doc line 43 vs V1 hexes | minor→major | S | [V] (divergence), [H] (actual ratios) |
| V4 | Base font 13 px, vs design spec 15 px system / 14 px technical text. | gpui_view.rs:727; doc line 41 | minor | S | [V] |
| V5 | No focus ring on any interactive element; only `.hover()` styles exist. | gpui_view.rs:566,608,653,671,703,767 (hover only); no `focus_ring` (grep-verified) | major | M | [V] |
| V6 | No pressed/active visual state on any control. | no `.active(` styling (grep-verified) | minor | S | [V] |
| V7 | No disabled state: Back/Forward/Reload/Stop/Pin render identically enabled even when the action is meaningless; `can_go_back`/`can_go_forward`/`is_loading` exist in `TabSummary` but the toolbar never reads them. | gpui_view.rs:815–823; state fields at tab_strip.rs:162–166 (fixture) | major | S–M | [V] |
| V8 | Hit targets ~26–29 px tall (`px_2`/`py_1` at 13 px text), below the ≥32×32 spec. | gpui_view.rs:526–527,559–560,649–651,662–663,697–699,764–765; doc line 41 | minor | S | [V] (padding), [H] (exact rendered px) |
| V9 | Layout alignment via string concatenation (`"{}   ·   {}"`, Debug-formatted permission dumps) instead of aligned columns/grids. | gpui_view.rs:867–884,949–953 | minor | S | [V] |
| V10 | No transitions/animations exist anywhere (compliant-with-reduced-motion by absence); the only timed behaviour is the 2 s zoom-label auto-hide. | gpui_view.rs:1090–1095 | — (guard) | — | [V] |

## 2. Findings — toolbar + omnibox

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| T1 | **No security indicator**: the omnibox renders the raw URL as plain text — no lock/scheme chip, no https vs http vs internal distinction. | gpui_view.rs:551 (`field.child(url)`) | **blocker** | S–M | [V] |
| T2 | No loading indicator in the toolbar; Stop is always shown/enabled. `is_loading` is available on the active tab. | gpui_view.rs:818,1156; tab_strip.rs:162 | major | S | [V] |
| T3 | Click-to-edit puts the caret at end without selecting; only Cmd-L selects all. No clear (×) button. | gpui_view.rs:112–118,439–457 | major | S | [V] |
| T4 | No keyboard selection extension (no Shift+Arrow), no Copy/Cut, no word-wise navigation; `EditKey` covers only SelectAll/Paste/Backspace/Delete/Left/Right/Home/End. | ui_state.rs:68–93 | major | M | [V] |
| T5 | Suggestions dropdown is **inline, not overlaid**: appended as a flex-column sibling, so opening it pushes all content below down (layout jump). | gpui_view.rs:572–579,629 | major | M | [V] |
| T6 | Hover and keyboard-selected suggestion rows share the same colour `0x365679` — indistinguishable. | gpui_view.rs:608 vs 625 | minor | S | [V] |
| T7 | No "search with engine" fallback: non-URL input is rejected outright (`"search terms"` → BLOCKED), so the omnibox cannot be used as a search box. | ui_state.rs:16–42,50–58 (test) | major | M | [V] |
| T8 | Dropdown truncation is char-count based (60/80), not width-based; markers are text glyphs ★/◷. | gpui_view.rs:592–622 | minor | S | [V] |
| T9 | Bookmark star, Go, and toolbar buttons are glyph/text-only with no tooltips. | gpui_view.rs:555–570,815–826 | minor | S | [V] |
| T10 | Custom span-based text editing with a block caret glyph `▏`; IME (marked text) behaviour through this path is unverified. GPUI itself exposes `marked_text_range` (doc line 51). | gpui_view.rs:530–549; doc line 51 | major (risk) | — | [V] (custom path), [H] (IME behaviour) |

## 3. Findings — tab strip

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| B1 | **No favicons** — text-only labels. | tab_strip.rs:101–121; gpui_view.rs:677–681 | major | M–L | [V] |
| B2 | Title truncation is Unicode-safe (char-based, grapheme-glue-aware) at 24 chars + 180 px `max_w` + `.truncate()`. Solid, but fixed char count rather than width. | tab_strip.rs:9,119,127–151; gpui_view.rs:664–665 | minor | S | [V] |
| B3 | Double status marker risk: the view prefixes `"Discarded · "` while `tab_label` already prefixes `"Resume "` for suspended tabs — a discarded suspended tab could read "Discarded · Resume Title". Relationship between `is_discarded` and `is_suspended` is outside read scope. | gpui_view.rs:677–681 vs tab_strip.rs:114–115 | minor | S | [V] (both prefixes), [H] (overlap) |
| B4 | Close button exists with hover, but no middle-click close and no tooltip. | gpui_view.rs:647–657 | minor | S | [V] |
| B5 | Pinned tabs are only a `"★ "` text prefix: no pinned-first ordering (`strip_rows` preserves shell order), no width collapse, no separate pinned region. | tab_strip.rs:85–96,111–113; gpui_view.rs:107,820–822 | minor–major | M | [V] |
| B6 | No audio badge (no audio state in `TabSummary`); loading badge is a text prefix `"Loading "`. Adding audio needs new plumbing. | tab_strip.rs:116–118; TabSummary fixture at 157–170 | minor | M–L | [V] |
| B7 | No drag-to-reorder (no drag handlers anywhere). | grep-verified both files | minor | L | [V] |
| B8 | Overflow uses `.overflow_x_scroll()` with no scroll affordance, no auto-scroll-to-active-tab. | gpui_view.rs:645 | minor | S–M | [V] |
| B9 | New-tab button exists (`+`) — good baseline; glyph-only. | gpui_view.rs:695–708 | minor | S | [V] |
| B10 | Keyboard support is good: Cmd-T/W, Cmd/Ctrl-Tab cycling, Cmd-1..9 ordinals (9 = last), all resolved against the live tab list. | tab_strip.rs:30–70; gpui_view.rs:345–381,424–437 | — (strength) | — | [V] |

## 4. Findings — panels (settings, extensions)

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| P1 | Settings render as a flat inline list in the scroll column: `label · value` text rows with a separate Toggle button, ◀/▶ for search engine, inline homepage editor. No grouping, no aligned columns, no reset-to-default, no saved-confirmation. Escape/Cmd-, shortcuts work. | gpui_view.rs:282–332,933–1005 | major | M | [V] |
| P2 | Extensions section renders raw Debug dumps (`{:?}` permissions, `serde_json` content-script strings) — reads like a debug console, not a panel. Approval flow itself is sound (two-step Review → Confirm, double-click guarded). | gpui_view.rs:852–922; double-click guard at 71–77,185–191 | major | M | [V] |
| P3 | Settings/extension errors share one amber/red text line; no inline field validation. | gpui_view.rs:997–1003 | minor | S | [V] |

## 5. Findings — new-tab page / empty state

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| N1 | **No new-tab page or empty state**: `Action::New` opens a tab with an empty omnibox edit; the homepage setting exists but is not loaded on new tab; no bookmarks/history start surface. | gpui_view.rs:91–94,212–228 | major | M–L | [V] |

## 6. Findings — error pages (offline, DNS, TLS, crash)

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| E1 | **No dedicated error surfaces**: navigation/submission errors collapse into one amber message line (or a one-line submission error), with no offline/DNS/TLS/crash distinction and no Retry. The design doc expects TLS errors to interrupt navigation with a safe return. | gpui_view.rs:838–851; doc line 23 | **blocker** | L | [V] (absence in view), [H] (what error detail CEF exposes to the shell) |

## 7. Findings — downloads shelf

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| D1 | Downloads are a mid-scroll section: localized status text + "Open as text" + "Show in Finder" + global Clear. No progress, no per-item cancel/remove, no badge, no bottom-docked shelf. | gpui_view.rs:1006–1014 | major | M | [V] |
| D2 | "Show in Finder" is macOS-specific — consistent with the macOS-only shell; fine, noted for portability. | gpui_view.rs:1011; tab_strip.rs:26 | — | — | [V] |

## 8. Findings — accessibility

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| A1 | One global focus handle for the whole window; every keydown goes through a single handler. The Tab key is tab cycling, so there is **no on-screen focus traversal** of buttons/fields; the design doc's F6/Shift-F6 region navigation is absent. | gpui_view.rs:717–718,1077,277,345–353; doc line 61 | **blocker** | M–L | [V] |
| A2 | No accessible names/roles/tooltips on glyph-only controls: ★/☆, ×, +, ◀/▶, block caret `▏`. | gpui_view.rs:537,555–570,647–657,695–708,992–993 | major | M | [V] |
| A3 | Keyboard shortcuts themselves are strong (omnibox arrows/Enter/Escape, suggestion navigation with stale-selection guard, tab ordinals). | gpui_view.rs:354–419,479–510 | — (strength) | — | [V] |
| A4 | Reduced motion: nothing to reduce today (V10); must stay true when animations are added. | — | — | — | [V] |
| A5 | Contrast of the shipped palette unmeasured (V3); design tokens were measured but are not the code colours. | doc line 43 | minor | S | [V]/[H] |

## 9. Findings — first-run onboarding

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| O1 | No onboarding, first-run detection, or shortcut discovery beyond one static hint line. | hint at gpui_view.rs:827; no first-run state in struct (25–38) | minor–major | M | [V] |

## 10. Findings — window behaviour

| # | Finding | Evidence | Sev | Eff | Label |
|---|---|---|---|---|---|
| W1 | Fixed 470×700 initial bounds; `WindowOptions` uses `..Default::default()` — no minimum size, no title configuration, no fullscreen handling; whole page scrolls vertically instead. | gpui_view.rs:1068–1073,715–724 | major | S–M | [V] |
| W2 | Diagnostics live in the chrome: the content-filter counter renders unconditionally at the top of the UI. | gpui_view.rs:731–735 | minor | S | [V] |
| W3 | A single shared message line for errors and notices, with no dismiss control (cleared only by the next action). | gpui_view.rs:80–86,841–851 | minor | S | [V] |

---

## Task slices

Each slice is sized for one delegated EVREN/Codex task touching at most 2–3 files. `gpui_view.rs` is a **conflict hotspot**: every slice below edits it, so slices must run **sequentially** in the given order (details in Ordering).

### S1 — Design tokens module
- **Files**: new `crates/rb-desktop-app/src/theme.rs` + `gpui_view.rs`.
- **Do**: centralize the V1 palette into named semantic constants (bg/surface/control/hover/selection/text/muted/accent/warning/error), spacing scale (4/8 base, 12/16/24/32), corner radius (8 px), font sizes (15/14/13 per doc line 41), a `focus_ring()` helper, and a `button()`/`ghost_button()` builder replacing the inline `button` closure (gpui_view.rs:758–772). Replace all 38 `rgb(0x…)` call sites. Keep the current dark palette values as the first token values (no visual redesign yet).
- **Acceptance**: zero inline hexes in gpui_view.rs; `cargo check` + existing tests pass; rendering unchanged (token-for-token swap).
- **Effort**: M. **Depends on**: nothing. Unblocks everything.

### S2 — Interaction states, focus ring, hit targets, window options
- **Files**: `gpui_view.rs` (+ `theme.rs`).
- **Do**: add pressed styles; disable Back/Forward/Stop/Pin from live `can_go_back`/`can_go_forward`/`is_loading`/`is_pinned` state with muted styling (V6/V7); apply the 2 px accent focus ring helper to all interactive divs (V5); raise hit targets to ≥32×32 (V8); set `window_min_size` and a saner default size in `WindowOptions`, plus a window title (W1).
- **Acceptance**: focus ring visible on every clickable element; disabled buttons visually distinct and non-interactive; window cannot be resized below min.
- **Effort**: M. **Depends on**: S1.

### S3 — Omnibox security indicator + loading state
- **Files**: `gpui_view.rs` + `ui_state.rs`.
- **Do**: add a scheme classifier in `ui_state.rs` (https / http / internal `about:blank` / editing) and render a lock-or-warning chip before the URL in the omnibox; emphasise origin (host) over path; show a loading spinner/Stop-enabled state tied to `active.is_loading` (T1/T2).
- **Acceptance**: https shows a secure marker, http a warning marker, internal pages a neutral one; Stop disabled unless loading.
- **Effort**: M. **Depends on**: S1, S2 (sequential in gpui_view.rs).

### S4 — Omnibox editing UX
- **Files**: `ui_state.rs` + `gpui_view.rs`.
- **Do**: click focuses and selects all (T3); add a clear (×) affordance while editing; extend `EditKey` with Shift+Left/Right selection and Copy/Cut (T4); keep the existing caret-span rendering.
- **Acceptance**: single click selects the full address; Shift+Arrow extends selection; Cmd-C/X work in the omnibox.
- **Effort**: M. **Depends on**: S3 (same files, sequential).

### S5 — Suggestions dropdown polish
- **Files**: `gpui_view.rs`.
- **Do**: render the dropdown as an overlay (or at minimum a bounded, scrollable, shadowed list) so it stops pushing page content (T5); give the keyboard-selected row a distinct style from hover (T6); add a "search with {engine}" fallback row when input is not a URL (T7 — needs a small `ui_state.rs` helper if slice stays ≤3 files); width-based eliding (T8).
- **Acceptance**: opening the dropdown causes no layout shift below it; typed non-URL text offers a search row that navigates to the engine.
- **Effort**: M. **Depends on**: S4.

### S6 — Tab strip: badges, pinned layout, marker fix, middle-click
- **Files**: `tab_strip.rs` + `gpui_view.rs`.
- **Do**: fix the Discarded/Resume double marker (B3 — single source of truth for the suspended state); pinned-first ordering plus collapsed pinned width (B5); middle-click closes a tab and tooltip/label on × (B4); auto-scroll the strip to keep the active tab visible (B8); reserve a favicon slot (empty placeholder glyph) so B1 becomes a drop-in later (B1).
- **Acceptance**: pinned tabs cluster first and shrink; middle-click closes; no doubled status prefixes.
- **Effort**: M. **Depends on**: S1 (tokens); sequential in gpui_view.rs.

### S7 — Error surfaces
- **Files**: `gpui_view.rs` + `ui_state.rs`.
- **Do**: replace the single amber line with a distinct, dismissible error banner carrying a Retry action where the error kind is known; classify error text into offline/DNS/TLS/other where the shell exposes it (E1; classification may be partial — [H] on available detail); stop sharing one line for notices and errors (W3).
- **Acceptance**: a failed navigation shows a clear error surface with retry; notices and errors never overwrite each other.
- **Effort**: L. **Depends on**: S1, S2.

### S8 — Downloads shelf
- **Files**: `gpui_view.rs`.
- **Do**: dock downloads at the bottom of the column as a shelf; per-item layout (name, status, progress/cancel where the download state exposes it — [H] on plumbing), per-item remove, and a badge/count when collapsed (D1).
- **Acceptance**: downloads appear in a fixed shelf, not mid-scroll; each item can be dismissed individually.
- **Effort**: M. **Depends on**: S1.

### S9 — Settings + extensions panels
- **Files**: `gpui_view.rs` + `ui_state.rs`.
- **Do**: settings: grouped sections, aligned label/value columns, toggle buttons rendered as switches, saved-confirmation, reset-to-default per row (P1/P3). Extensions: human-readable permission lists instead of `{:?}`/JSON dumps, per-extension layout with status badge, keep the two-step approval flow untouched (P2).
- **Acceptance**: no `{:?}` Debug output in the extensions section; settings rows align; toggling gives visible feedback.
- **Effort**: M. **Depends on**: S1.

### S10 — New-tab page / empty state + first-run onboarding
- **Files**: `gpui_view.rs` + `ui_state.rs`.
- **Do**: new tab shows an empty-state surface (bookmark shortcuts and/or homepage link) instead of a bare omnibox; optionally honour the homepage setting on new tab (N1); one-time first-run hint card listing core shortcuts (O1); move the content-filter counter out of the chrome into settings/diagnostics (W2).
- **Acceptance**: Cmd-T lands on a designed empty state; first launch shows the onboarding card once.
- **Effort**: M–L. **Depends on**: S1.

### S11 — Accessibility deep pass
- **Files**: `theme.rs` + `gpui_view.rs`.
- **Do**: accessible names/roles and tooltips for all glyph controls (A2); an explicit keyboard path between regions (F6/Shift-F6 or arrow navigation between toolbar/omnibox/strip/settings) that does not collide with Tab-cycling (A1); measure the final token palette's contrast pairs and record results (A5/V3); guard any new animation behind reduced-motion (A4).
- **Acceptance**: every control has a name a screen reader can announce; keyboard-only user can reach and activate every control; contrast pairs recorded.
- **Effort**: M–L. **Depends on**: S1–S10 largely landed (it polishes the final shapes).

### S12 — Tab drag reorder
- **Files**: `tab_strip.rs` + `gpui_view.rs`.
- **Do**: pointer drag-to-reorder with a drop indicator, persisted to the shell's tab order; keyboard reorder (e.g. Cmd-Shift-Arrow) as the accessible equivalent (B7).
- **Acceptance**: dragging a tab reorders it; keyboard reorder produces the same result.
- **Effort**: L. **Depends on**: S6.

---

## Recommended ordering and dependencies

`gpui_view.rs` is edited by **all twelve slices**, so the safe default is a strict serial chain in this order:

```
S1 tokens ──► S2 states/window ──► S3 omnibox security ──► S4 omnibox editing ──► S5 dropdown
      │                                                                    │
      └──────────────► S6 tab strip ──► S12 drag reorder (last, L)         ▼
      └──────────────► S7 error surfaces ──► S8 downloads ──► S9 panels ──► S10 NTP/onboarding ──► S11 a11y
```

- **S1 must land first**; every later slice consumes its tokens and builders.
- **Priority rationale**: blockers first (T1 security, A1 focus traversal starts in S2), then the omnibox cluster (S3→S4→S5 are one interaction area and share `ui_state.rs`, so keep them adjacent and sequential), then tab strip, then the trust surface (S7 errors), then content sections, with S11 a11y last-but-one because it polishes final shapes, and S12 drag reorder last because it is L-effort polish on an already-good strip (B10).
- **Parallelism**: as scoped, no two slices can safely run in parallel because they all touch `gpui_view.rs`. Two ways to unlock parallelism if desired: (a) after S1, extend it (or S5/S6/S9) to extract `address_field`, `tab_strip`, and the settings/extensions/downloads sections into sibling modules — later slices could then own separate files and run in parallel; (b) scope a slice to `tab_strip.rs` + `ui_state.rs` only (e.g. the pure-logic half of S6: pinned ordering and marker fix) so it can run alongside a `gpui_view.rs`-only slice. Without such rescoping, run everything sequentially.
- **Sequencing caution**: S3, S4, S5 all edit the omnibox region of `gpui_view.rs` and `ui_state.rs`; never run two of them concurrently even if file scopes are later separated.

## What only a human can validate (no screenshots possible in this sandbox)

Rendering, colour, motion, and input-feel properties are unverifiable here; the following require the owner's eyes on screen:

1. **Colour and contrast as rendered** — actual Retina rendering of the token palette, light/dark appearance if added, and whether muted text reads on field surfaces (V2/V3/A5).
2. **Focus ring visibility and traversal feel** — that the ring is visible on every control and region navigation (F6/arrows) feels natural alongside Tab-cycling (V5/A1).
3. **Hover/pressed/disabled states** — that they are distinguishable at a glance (V6/V7).
4. **Dropdown behaviour** — no layout jump, overlay click behaviour, selection vs hover distinctness (T5/T6).
5. **IME composition** — Japanese marked text and Turkish İ/ı through the custom span-based omnibox (T10; doc lines 51, 63 expect this).
6. **Tab strip ergonomics** — overflow scrolling with 15+ tabs, drag feel, middle-click on a real mouse, favicon rendering quality (B1/B7/B8).
7. **Real error paths** — offline, DNS failure, TLS failure, and crash recovery on a live network (E1).
8. **Window behaviour** — minimum size enforcement, resize, fullscreen transitions, title (W1).
9. **CEF↔GPUI focus handoff** — clicking into native web content and back to the companion, zero focus loss over the doc's 20-iteration loop (doc line 62).
10. **Onboarding impression and overall "finished browser" feel** (S10/S11 outcomes).

### Manual QA checklist for the owner

- [ ] Cmd-L → type → Escape restores the original address; single click selects all.
- [ ] https site shows the secure chip; http site shows the warning chip; about:blank shows neutral.
- [ ] Loading shows an indicator; Stop is disabled when not loading; Back/Forward disabled at history boundaries.
- [ ] Typing a non-URL offers a search row; Return on it searches.
- [ ] Suggestions dropdown overlays without shifting content; ↑/↓ + Return and click both navigate.
- [ ] 15+ tabs: pinned cluster first and collapsed, active tab auto-scrolled into view, middle-click closes, drag reorders.
- [ ] Kill the network → navigate → a distinct offline error with Retry appears.
- [ ] Download a file → shelf shows progress/complete; per-item remove and Clear both work.
- [ ] Settings: toggle rows align, changes persist across restart, homepage edit validates.
- [ ] Extensions: permissions read as prose; Review → Confirm approval still requires the two-step flow.
- [ ] Keyboard-only pass: every control reachable and operable; focus ring always visible.
- [ ] VoiceOver pass: every glyph control announces a name (doc line 61).
- [ ] Japanese IME and Turkish İ/ı: 20 omnibox edits with zero loss or double-submission (doc line 63).
- [ ] Resize to minimum, enter/leave fullscreen, verify no clipped controls at 200% zoom.
- [ ] First run shows the onboarding card exactly once.

## Not verified (out of scope)

Error detail available from CEF, download progress plumbing, favicon sourcing, `ui_state.rs` beyond line 120 (including `tab_command`'s full mapping), the referenced `design/tokens.css` and static screens, and any CEF-side UI. All such claims above are marked [H].
