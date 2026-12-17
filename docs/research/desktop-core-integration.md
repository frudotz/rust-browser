# Desktop ↔ permissive-core integration design

17 December 2026 · research + design note · **proposed**. Doc-only: no code, no
builds. Read at `develop` = `fd1533d9a`. Scope: how the Orbit-based `desktop/`
workspace (GPL-3.0-only) adopts the permissive core crates (`rb-governor`,
`rb-tab-governor`, `rb-net-proxy`, `rb-storage`, `rb-core`) for tab sleeping,
in-CEF subresource blocking, and storage. Claims cite file:line; anything not
verifiable from the repo is marked **UNVERIFIED**.

## 0. Top recommendations

1. **Keep Orbit's time/cap/archive loop; add the governor's protection
   vocabulary.** Hook `rb-tab-governor` (pure, `u64` tab ids) into
   `idle.rs` decisions; use `rb-governor`'s tri-state fail-closed probes.
2. **Port the in-CEF blocker into `gpui-cef` `page.rs`** next to
   `GpuiCefRequestHandler`, keeping the working `rb-desktop-app` opaque-context
   walk and IO-thread URL budget byte-for-byte — but **fail closed**, because
   `desktop/` has no `rb-net-proxy` underneath.
3. **Keep Orbit's bookmarks/history/settings.** Chromium is the desktop's
   history system of record and Spaces are its bookmarks; `rb-storage` stays
   with the companion-shell profile model.

## 1. Tab sleeping: `desktop/app/src/browser/idle.rs` vs the governors

### 1.1 How `idle.rs` works

- Per-window loop, one look every 60 s (`TICK`, idle.rs:23; `watch_idle_tabs`
  :116-124). Showing tabs get `last_used` refreshed each tick (:161-165).
- **Archive**: a non-private Today tab unused `today_archive_hours` (default
  12) moves to `archive.json` (:205-210, `to_archive` :78-84).
- **Sleep**: a loaded tab unused `tab_sleep_minutes` (choices 15-360, default
  60, settings.rs:34-35) sleeps (`to_sleep` :88-94), plus everything past the
  10 most-recently-used loaded tabs (`MOST_AWAKE` :30, `over_the_cap`
  :100-112). Sleeping drops the webview, keeping row/title/url; pinned tabs
  keep a `resume_url` (`sleep_tab` :270-293).
- **Stays awake** (`stays_awake` :65-67): `in_use` (showing, agent works in,
  dragging, floating video :131-136) `|| in_call` (camera/mic
  `media_access().any()` :138-141) `|| notifies` (notification permission
  granted :142-147) `|| crashed`.
- **Page ask**: before sleeping a loaded tab it evals `HAS_WORK_IN_IT`
  (:34-40) — playing `<audio>/<video>`, picture-in-picture, dirty
  `textarea/input`. An answer of `true` keeps it awake (:254-256); **no answer
  by the next tick counts as nothing to lose** (:166, :191-200). By design it
  ignores Web Audio, cross-origin iframes (module doc :10-13), memory
  pressure, WebSockets, and pending downloads.

### 1.2 Overlaps and gaps

| Signal / policy | Orbit `idle.rs` | `rb-governor` (lib.rs) | `rb-tab-governor` (lib.rs) |
| --- | --- | --- | --- |
| Idle threshold | `tab_sleep_minutes` 15-360 | none (budget-driven) | 600 s freeze, 3600 s discard (:88, :117-123) |
| Loaded-tab cap | fixed `MOST_AWAKE`=10 (:30) | hot pool 3/2/1 by pressure (:128-146) | none (`plan` cap arg) |
| Memory pressure | **gap** | Normal/Warn/Critical + 512 MiB budget + `queue_new_work` backpressure (:148-160, :222-230) | pressure ÷1/3/10 on thresholds (:103-109) + LowResource/Gaming modes |
| Per-tab footprint | **gap** | `footprint_mib` (caller-supplied) | `estimated_bytes` for ranking |
| Active / in use | showing, agent, drag, float | `is_active` probe | `State::Active` excluded |
| Pinned | cap-exempt; sleeps on time | `is_pinned` probe → protected | `pinned` protection |
| Media playing | `<audio>/<video>` via page ask | `media_playing` probe | `media_playing` |
| Web Audio | **gap** (doc :12) | `web_audio_active` probe | via `unknown_signal` |
| WebSocket | **gap** | `websocket_open` probe | via `unknown_signal` |
| Notifications | granted → never sleeps | `notifications_allowed` probe | — |
| Dirty forms | via page ask | `form_dirty` probe | `unsaved_input` |
| Pending download/upload | **gap** | — | `pending_download`/`pending_upload` |
| Camera/mic, WebRTC, capture | `in_call` only | — | `capture`, `web_rtc` |
| Agent session | `agent_works_in` | — | `agent_session_in_use` |
| Cross-origin frame work | excluded by design | `cross_origin_frame_work` probe | — |
| Crashed tab | never sleeps (:86-87) | — | — |
| Unmeasured signal | no answer ⇒ safe to sleep | **Unknown ⇒ protected** (:24-36) | **any set bit ⇒ protected** (:62-68) |
| Staging | single-step unload | single `EvictionPlan` | Freeze→Discard→Restore machine (:59-70) |
| Restore cost | — | — | `restore_ms` in ranking (:165-172) |

### 1.3 Where to hook our governor policy (minimal diff)

1. **Protections (small diff, idle.rs only).** Extend `TabUse` (:49-61),
   `tab_uses` (:126-152) and `stays_awake` (:65-67) with `pending_download`
   (from the downloads UI state) and keep `agent_works_in` mapped to
   `agent_session_in_use`. Map each field onto `rb_tab_governor::Protections`
   / `rb_governor::TabLiveProbe` at the `to_sleep`/`over_the_cap` call sites
   in `tend_idle_tabs` (:184-190): a tab may sleep only when every probe is
   verified `Inactive`. Keep the page ask as the `form_dirty`/`media_playing`
   probe mechanism, but bound its staleness: **one** unanswered cycle = treat
   those two as `Unknown` ⇒ protected (product decision; today "no answer ⇒
   nothing to lose" directly contradicts fail-closed).
2. **Memory pressure (one call site).** In `tend_idle_tabs` (:154) compute
   pressure once per tick. Cheapest source: `rb_governor::rusage` whole-process
   physical footprint (rusage.rs:3-16, macOS `ri_phys_footprint`) against
   Warn/Critical thresholds. Then either scale the cap like
   `ResourceGovernor::effective_keep` (:175-181) — 10 → 8/5/3 — or divide the
   sleep limit by `rb_tab_governor::pressure_factor` (1/3/10). Per-tab
   footprints need renderer PIDs the desktop does not track today —
   **UNVERIFIED** how to obtain per-browser child PIDs in Alloy/OSR mode.
3. **Planner ownership.** Recommend `rb-tab-governor` as the desktop's
   planner (pure, `#![forbid(unsafe_code)]`, `u64` ids match Orbit tab ids,
   caller-supplied snapshots fit `tab_uses`) and `rb-governor` for probe
   vocabulary + budget backpressure. Both are permissive; `rb-governor`
   pulls in `rb-core` — allowed direction (§4).

## 2. In-CEF subresource blocking in `desktop/crates/gpui-cef`

### 2.1 Where to add it

The desktop's CEF request handler is `GpuiCefRequestHandler`
(`wrap_request_handler!`, platform/cef/page.rs:383-581), instantiated in
`GpuiCefClient::build` (handlers.rs:1062). The `cef = "158"` crate the
desktop already uses ships `wrap_resource_request_handler!`,
`ImplRequestHandler::get_resource_request_handler` and
`ImplResourceRequestHandler::on_before_resource_load` (verified in the
registry source) — no new CEF glue is needed. Add:

- a `get_resource_request_handler` override on `GpuiCefRequestHandler`
  (page.rs) — it runs on the **browser-process IO thread**;
- a `wrap_resource_request_handler!` struct (e.g.
  `GpuiCefResourceRequestHandler`) whose `on_before_resource_load` returns
  `RV_CANCEL`;
- a process-wide `OnceLock` filter + decision function in a new
  `platform/cef/filter.rs`, mirroring `crates/rb-desktop-app/src/blocking.rs`
  (the working version, backed by `rb-net-proxy::filter::ContentFilter`);
- a `RuntimeOptions` field (options.rs) to install the filter at init.

`rb-net-proxy` becomes a `gpui-cef` dependency: permissive→GPL, allowed (§4).

### 2.2 What must stay identical to the working `rb-desktop-app` version

(cited: chrome_style_bridge.mm:310-339, :105-134; blocking.rs:36-44, :133-221)

- **Decide in `get_resource_request_handler`**, where `request_initiator` is
  available; only matched requests receive the immutable process-lifetime
  cancel handler (no per-request map, no tab lookup on IO).
- **Opaque-context handling**: initiator `""`/`"null"` ⇒ never borrow a
  parent URL as the source; walk the frame chain (≤64 frames), reject
  privileged schemes anywhere in it, require a web main frame, and treat the
  request as third-party-with-no-source only then (bridge :105-134).
- **IO-thread URL budget**: frame-chain reads gated by `rb_permit_frame_read`
  — 32 reads/s process-wide (blocking.rs:15, :36-44); padded-read counter for
  URLs ≥ 1 MiB (CEF copies the whole URL before prefix inspection); UTF-16
  decode bounded at url ≤ 16384 / origin ≤ 2048 / method ≤ 64 code units
  (blocking.rs:207-219).
- **Exemptions**: resource kinds 0 (main frame) and 19 (navigation preload)
  never filtered; non-web URL/origin schemes pass (blocking.rs:146-161) —
  the existing UI-thread `on_before_browse` gate (page.rs:392-420) keeps
  owning main-frame navigations.
- **Ref-count discipline**: `release()` every borrowed arg; `browser`/`frame`
  may be NULL (worker requests).
- **No main-thread state on the IO thread** (no `Rc<Shared>`, no tabs map);
  the `AUTH_ASKS` static-Mutex + `pump::schedule` pattern (page.rs:95,
  :459-486) is the only sanctioned IO→main handoff.

### 2.3 What must change for the desktop

- **Fail closed.** `rb-desktop-app`'s `guarded()` fails **open** on engine
  panic/error with an error counter (blocking.rs:183-193) — safe there only
  because `rb-net-proxy` enforces underneath. `desktop/` has no
  `rb-net-proxy` (verified: no reference in desktop/) and no adblock dep, so
  the port must fail closed or ship disabled until a proxy exists.
- **WebSocket coverage**: `ws://`/`wss://` are typed `"websocket"`
  (blocking.rs:159-161), but whether WS handshakes reach
  `OnBeforeResourceLoad` is a runtime question (n3-5 §8.2) — **UNVERIFIED**.
- Runtime unknowns from n3-5 §8 (error code seen by the renderer for
  `RV_CANCEL`, `fetch()` typing, extension-process requests) still apply.

## 3. Bookmarks / history / settings

| Desktop surface | What it is | `rb-storage` counterpart | Verdict |
| --- | --- | --- | --- |
| `app/src/history.rs` | In-memory frecency cache of **Chromium's** history (orbit-core hidden page); Chromium is the system of record | `history.rs` `HistoryStore` (first-party `history.json`, ≤50k) and `state.rs` `BrowsingStateStore` (HMAC-authenticated, ≤2000) | **keep Orbit's** — a first-party store would fork history away from Chromium |
| Bookmarks = pinned tabs in Spaces | `browser/folders.rs` tree; `prefs.rs` `SavedSpace`/`SavedFolder` → profile JSON | `bookmarks.rs` `BookmarkStore` (flat `folder` strings) / `state.rs` `StoredBookmark` | **keep Orbit's** — flat folders cannot model Spaces/pins |
| `app/src/settings.rs` | `orbit://settings`, per-field hostile validation, versioned JSON next to profile | `settings.rs` `SettingsStore` (homepage/search/blocking; per-field recovery) | **keep Orbit's** — schema superset; both already recover per-field |
| `app/src/archive.rs`, `restore.rs`, `session.rs` | `archive.json` ≤5000; spaces session restore | `session.rs` (Human-profile crash store, 3-crash breaker) | keep — different product models |
| `app/src/prefs.rs` | atomic tmp+fsync+rename, `.bak`, corrupt-move-aside | same atomic pattern in every `rb-storage` store | equivalent hygiene; nothing to adopt |
| Passwords (`keychain.rs`, gpui-cef `passwords.rs`) | macOS Keychain | `vault.rs` XChaCha20 vault + `os_key.rs` | optional future adoption for cross-platform secrets; not needed on macOS today |

**Recommendation: keep Orbit's.** Revisit only if the desktop moves to the
enforcement-proxy profile model, where `BrowsingStateStore`/`vault` are the
natural fit.

## 4. Licensing rule

Root workspace: `MIT OR Apache-2.0` (Cargo.toml:24). Desktop workspace:
`GPL-3.0-only` (desktop/Cargo.toml `workspace.package`). **The desktop (GPL)
may depend on permissive core crates; the reverse is forbidden** — a `crates/`
dependency on `desktop/` would drag GPL code into the permissive set and void
its label (license-architecture.md). Verified today: no `crates/*` path-dep
points into `desktop/`. Zed gpui is Apache-2.0 with the GPL `ztracing`
excluded via a no-op stub (THIRD_PARTY_LICENSES.md:20); `adblock-rust`
(MPL-2.0) is usable from the GPL desktop. Every new desktop→core edge must
keep the core GPL-free transitively (`cargo tree`/`cargo deny` gate, §5 WP5).

## 5. Ordered work packages

| # | Size | Package | Provider (per PROGRESS.md §8 policy) |
| --- | --- | --- | --- |
| 1 | S | `idle.rs` protection gaps: `pending_download` + agent mapping onto `Protections`; bound page-answer staleness | EVREN |
| 2 | M | Memory-pressure input via `rb-governor::rusage`; pressure-scaled cap/limits (`effective_keep` or `pressure_factor`) in `tend_idle_tabs` | EVREN; Codex review |
| 3 | M | Tri-state fail-closed probe bridge + product decision on "no answer ⇒ sleep" semantics | EVREN; **Codex security review (mandatory)** |
| 4 | L | Port in-CEF subresource blocking into `gpui-cef` page.rs (§2.1), identical opaque/budget handling, fail-closed; runtime gates from n3-5 §8 | **Codex** (CEF/FFI-sensitive) + independent Codex review |
| 5 | S | License-hygiene CI gate: `cargo tree`/`cargo deny` asserting zero GPL under `crates/` | deepseek-v4.1-flash (small, reliable) |
| 6 | S | Storage decision recorded (§3); revisit trigger documented | done in this note (EVREN) |

Provider rationale: EVREN-first; Codex for complex Rust/FFI/IPC and mandatory
security reviews; deepseek for small reliable tasks (PROGRESS.md §8).
