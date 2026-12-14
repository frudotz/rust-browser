# N2.3 — Safe background-tab memory reclamation in CEF 158 (research, docs only)

2026-12-14 · Research task N2.3. Question: which mechanisms could reclaim
background-tab memory in CEF 158.0.7 (Chromium 158) **without** weakening the
sandbox, site isolation or session isolation, and without losing downloads or
user state? This is a research document; it changes no code and reports no new
measurements. Every number quoted below is either from a cited external source
(marked as that source's claim) or from already-published repo evidence.

Scope anchor: the native bridge currently declines every discard at the final
veto point — `crates/rb-desktop-app/chrome_style_bridge.mm`, `rb_command`
op 8: *"CanClose is the last veto point. A download can still start before
OnBeforeClose, where teardown is irreversible. Until CEF provides an atomic
discard, decline without touching the window or downloads."* The opt-in
governor (PR #31: `crates/rb-tab-governor` + `rb-desktop-app/src/lifecycle.rs`)
therefore saves no memory today (also stated in
`crates/rb-desktop-app/README.md`).

Labels used below: **[V]** = verified from primary source cited in §7;
**[C]** = claim from a cited source, not independently verified by us;
**[H]** = hypothesis or repo-internal inference; **[R]** = verified repo fact
(file cited).

## 1. Executive summary

- Freezing via CDP `Page.setWebLifecycleState: frozen` is safe but reclaims
  essentially no RAM: it suspends JS tasks, not the heap. Our own Chrome 159
  experiment already measured a **−0.563% median net footprint difference**
  (balanced order, 19 frozen tabs of 20) while timers provably stopped
  **[R]** (`benchmarks/challenge/warm.csv`, `results.md`).
- Real memory wins require destroying the renderer, i.e. closing the
  `CefBrowser`. CEF 158's own download delegate documents that a download is
  owned by the **browser context (request context), not the browser**: when a
  browser is destroyed, *"we're not canceling the download so it will continue
  silently until it completes or until the associated browser context is
  destroyed"* **[V]**. The gap for us is observability, not survival: CEF
  routes `OnDownloadUpdated` through the destroyed browser's client, so our
  app would stop receiving progress/completion events, and our bridge today
  deliberately cancels a tab's downloads on close **[R]**.
- Recommended sequence: **(c) freeze-only first** (instrumentation, honest
  ~0% expectation, no teardown risk), then **(a) true discard gated on "zero
  downloads exist in the bridge at the final veto point"** plus a
  Rust-side staging watcher to catch silently-continued downloads — the first
  credible RAM win. **(b) handing downloads to a keeper browser** is
  security-neutral but the most expensive and only GET-faithful; defer it
  until (a)'s UX is measured. All behind `RB_TAB_DISCARD=1`, opt-in, fail
  closed **[H]**.
- None of the options touches `--no-sandbox`, site isolation flags, or the
  request-context/process model, so sandbox, site isolation and session
  isolation are unchanged by construction **[V]** (§3.3).

## 2. Page lifecycle freezing via DevTools/CDP

**Mechanism [V].** `Page.setWebLifecycleState` is implemented in
`content/browser/devtools/protocol/page_handler.cc` at Chromium
158.0.8127.108:

```cpp
if (state == Page::SetWebLifecycleState::StateEnum::Frozen) {
  web_contents->WasHidden();
  web_contents->SetPageFrozen(true);
  ...
if (state == Page::SetWebLifecycleState::StateEnum::Active) {
  web_contents->SetPageFrozen(false);
```

It requires a top-level active frame (inactive pages such as prerendered or
BFCache'd pages are rejected). CEF exposes raw CDP method calls without a
DevTools front-end via `CefBrowserHost::ExecuteDevToolsMethod` /
`SendDevToolsMessage` / `AddDevToolsMessageObserver` **[V]** (§3.1), so a
freeze-only path exists inside our app with no new CEF API.

**What freezing reclaims [V/C].** Per the Page Lifecycle documentation
(developer.chrome.com, updated 2026-10-16): in the *frozen* state *"the
browser suspends execution of freezable tasks in the page's task queues until
the page is unfrozen. This means things like JavaScript timers and fetch
callbacks don't run. Already-running tasks can finish."* Browsers freeze pages
*"to preserve CPU/battery/data usage"* — the stated goal is not memory, and no
heap release is described **[C]**. Our repo's experiment on Chrome
159.0.8154.59 confirms both halves: 19 hidden tabs frozen, timer ticks
38 → 0, but median net RAM difference −0.563% (balanced order; +0.506% in the
first series) and a ~1.6 s resume for 19 tabs **[R]**
(`benchmarks/challenge/freeze.py`, `warm.csv`, `results.md`). Those numbers are
the repo's own Chrome-stable measurements, not CEF 158 in-app results.

**What freezing keeps [V/C].** DOM, JS heap, WebSocket connections (stalled),
Web Locks and IndexedDB transactions remain held. Chrome's guidance says pages
should close IndexedDB/BroadcastChannel/WebRTC/WebSocket connections and
release Web Locks *before* freezing, because held locks can affect other
same-origin tabs **[C]**. Consequences for us: a frozen tab can keep a Web
Lock that blocks same-origin work in another tab; heartbeat-based app logic
diverges on resume; in-page `fetch()`-based transfers stall while frozen
(fetch callbacks don't run) **[C]**. Browser-process `DownloadManager`
downloads are not page tasks, so they are not suspended by page freeze — this
follows from the download living in the browser process (§3.2) **[H, inferred
from [V] architecture]**.

**Irrelevant:** `Emulation.setCPUThrottlingRate` only re-scales task
scheduling; it suspends nothing and reclaims nothing. Not source-verified
here; treated as out of scope for reclamation **[H]**.

## 3. CEF APIs for discard / renderer reuse / downloads

### 3.1 Close semantics [V]

`CefBrowserHost::CloseBrowser(force_close)` (include/cef_browser.h, CEF
158.0.7 commit `89004482e7003e…`): closing is a multi-stage process involving
`CefLifeSpanHandler::DoClose` (**Alloy style only** — not called for our
Chrome-style windows), `OnBeforeClose`, and the top-level window close handler
`CefWindowDelegate::CanClose`. `force=false` lets JS unload handlers run and
the close be delayed/canceled; `force=true` proceeds immediately (possibly
asynchronously). `TryCloseBrowser()`/`IsReadyToBeClosed()` exist for
window-close orchestration. This is why `CanClose` is our last veto point and
why the bridge cannot retract a close once `OnBeforeClose` starts **[R]**.

### 3.2 Download ownership, lifetime, transfer [V]

From `include/cef_download_handler.h` (same commit) and
`libcef/browser/download_manager_delegate_impl.cc` (same commit):

- `CanDownload`/`OnBeforeDownload`/`OnDownloadUpdated` are called on the
  browser-process UI thread; `OnDownloadUpdated` *"may be called multiple
  times before and after OnBeforeDownload()"*.
- If `OnBeforeDownload` returns true and the callback object is destroyed
  without executing, *"the download will be canceled"*. Returning false with
  Chrome style proceeds to *"default download handling with Chrome style"*
  (default Chrome download handling, not cancel); with Alloy style it cancels.
- CEF associates each `DownloadItem` with a **browser** via
  `content::DownloadItemUtils::GetWebContents(item)` →
  `CefBrowserHostBase::GetBrowserForContents` (an `item_browser_map_`). A
  download created with no associated browser is cancelled
  (`OnDownloadCreated` → `item->Cancel(true)`).
- **The decisive comment**, `CefDownloadManagerDelegateImpl::OnBrowserDestroyed`:
  *"Don't call back into browsers that have been destroyed. We're not canceling
  the download so it will continue silently until it completes or until the
  associated browser context is destroyed."* So in CEF 158 a download is tied
  to the **request context / browser context**, not to the tab's browser:
  closing the tab's browser does not kill the download, but the client's
  callbacks stop, so progress/completion become unobservable through CEF.
- There is **no API to re-parent** an in-flight `DownloadItem` to another
  browser; the only "transfer" available is cancel-and-reissue via
  `CefBrowserHost::StartDownload(url)` (*"Download the file at |url| using
  CefDownloadHandler"*; `CanDownload` is explicitly not called for such
  downloads) **[V]**. A reissue is GET-only: POST bodies, exact headers and
  the original `Content-Disposition` are not carried (only the suggested name
  and URL are available in `OnBeforeDownload`) **[H, inferred]**.

`CefBrowserHost::StartDownload` is also the primitive a "keeper" browser would
use (§5b).

### 3.3 Request context [V]

`include/cef_request_context.h`: *"Browser objects with different request
contexts will never be hosted in the same render process. Browser objects with
the same request context may or may not be hosted in the same render process
depending on the process model."* Our bridge passes `nullptr` to
`cef_browser_view_create`, i.e. every tab uses the **global** request context,
so all tabs already share one browser context and its `DownloadManager`
**[R]**. Keeping the same request context for any keeper/auxiliary browser
therefore cannot change render-process sharing or site-isolation behavior
**[V]**. The exact moment the global context is destroyed (which is when a
silently-continued download dies) is at CEF shutdown in our app — not verified
beyond the delegate comment **[H]**.

## 4. Chromium //chrome mechanisms and what CEF exposes

**Chrome's discard [V].** At Chromium 158.0.8127.108 the tab lifecycle code
lives in `chrome/browser/resource_coordinator/` (`tab_lifecycle_unit.cc`,
`tab_manager.cc`, `tab_lifecycle_unit_source.cc`,
`tab_lifecycle_unit_external.h`). `TabLifecycleUnit::Discard()` either:

- with `features::kWebContentsDiscard`: calls `web_contents()->Discard(...)`
  — a **WebContents-preserving** discard that tears down the frame tree /
  renderer and reloads on activation; or
- otherwise (`FinishDiscard`): creates a replacement `WebContents` with
  `desired_renderer_state = kNoRendererProcess`, copies navigation state
  (`CopyStateFrom`, `needs_reload=false`), swaps it in via
  `TabStripModel::DiscardWebContents`, then destroys the old contents —
  *"Discard the old tab's renderer."* Restore happens on focus
  (`SetFocused` → `MaybeLoad`), and the reloaded document sees
  `document.wasDiscarded`.

Discard reasons include `PROACTIVE` (Memory Saver), `URGENT` (memory
pressure), `EXTERNAL`, `FROZEN_WITH_GROWING_MEMORY`, `SUGGESTED` **[V]**.
This is exactly the "shell entry survives, renderer dies, reload on select"
model our controller already implements for `Command::Discard`
(`crates/rb-desktop-app/src/controller.rs`: discard → suspended shell entry in
the original session, restore reopens the validated URL) **[R]**.

**Memory Saver's live-state signals [V + gap].**
`components/performance_manager/public/decorators/page_live_state_decorator.h`
tracks per-page signals (capturing video/audio, mirroring, window/display
capture, USB/Bluetooth/HID/serial connections, auto-discardable, active tab,
pinned tab, DevTools open, background title/favicon updates). It has **no
download flag** at this layer, and the M158 `resource_coordinator/tab_helper.cc`
no longer tracks downloads either. I could not locate where (or whether)
"tab has an in-progress download" blocks discard/freeze at M158 — see §8.

**Can CEF reuse this?** No public CEF API exposes tab discard or
`WebContents::Discard`; the //chrome machinery is `TabStripModel`-driven,
while CEF Chrome-style apps create one browser per top-level window
(`cef_browser_view_create` + `cef_window_create_top_level` in our bridge)
**[R/V]**. CEF does patch //chrome (e.g. `patch/patches/alloy_tab_features.patch`,
`chrome_browser_browser.patch` in the CEF tree), but whether the
`resource_coordinator` lifecycle source is wired and active inside a CEF
Chrome-style build is unverified **[H]** — and even if it were, our
window-per-tab model does not give it a `TabStripModel` to manage. The
practical CEF-equivalent of Chrome's discard remains: close the browser, keep
the shell entry, reload on select — i.e. what the controller already does,
gated by the download veto **[R]**.

## 5. Design options, ranked

Ranked by (safety first, expected RAM benefit second). All stay opt-in behind
`RB_TAB_DISCARD=1` and fail closed; none changes sandbox, site-isolation or
session-isolation settings.

### (c) Freeze-only first — safest, ~0% RAM benefit

- Mechanism: `ExecuteDevToolsMethod("Page.setWebLifecycleState",
  {"state":"frozen"})` on hidden background tabs after the governor's 600 s
  idle threshold; `active` on focus. No teardown, no close, no download
  interaction in the browser process.
- Security impact: none identified — no process is destroyed or created; page
  remains in its sandboxed renderer with the same site instance **[V]**.
- Implementation cost: low. The governor already models
  `Background → Frozen` (`rb-tab-governor/src/lib.rs`); the bridge needs a
  CDP send only. Unknown protections (media/capture/WebRTC) matter less
  because nothing is destroyed, but frozen pages with held Web Locks can
  degrade *other* tabs **[C §2]** — keep freeze off for tabs with unknown
  signals until measured.
- UX risk: stalled heartbeats/timeouts; ~1.6 s resume for 19 tabs measured in
  Chrome **[R]**; in-page fetch transfers stall **[C]**.
- Expected benefit: timers stop (measured 38 → 0 ticks) but net RAM ≈ 0
  (measured −0.563% median) **[R]**. Do this first as an honest baseline and
  instrumentation gate, not as a savings claim.
- Must measure: paired footprint (§6), tick deltas, resume latency p95,
  Web-Lock cross-tab interference (fixture with `navigator.locks`).

### (a) Discard only when zero downloads exist, guarantee at the final veto point — first real RAM win

- Mechanism: replace the unconditional op-8 decline with: at `CanClose` (the
  final veto point), discard only if `active_downloads` is empty **for the
  whole bridge** (all tabs share one request context, so any in-flight
  download anywhere blocks discard — conservative and simple). Re-check at
  `OnBeforeClose`; if a download slipped in after `CanClose`, do **not**
  cancel it: let it continue silently (CEF-verified behavior, §3.2) and
  reconcile via a Rust-side watcher on the staging directory (final file
  rename/size check → `DownloadManager` notice). The controller already
  double-checks `pending_download` before `Command::Discard` **[R]**.
- Security impact: none by construction — the renderer is destroyed through
  the normal close path inside the sandbox; no flags; session isolation
  unchanged (shell entry stays in its session, validated-URL reopen) **[R/V]**.
- Residual risk (must be stated): the mid-teardown race is narrowed, not
  eliminated. A download started after the `OnBeforeClose` re-check continues
  with no CEF callbacks; the watcher observes the completed file but cannot
  observe CEF-side interruption states. A crash before completion leaves a
  partial staging file — count as lost unless bytes verify.
- Implementation cost: moderate (bridge op-8 gate + staging watcher + notice
  reconciliation; `defer_download_close` machinery already exists for the
  close path **[R]**).
- UX risk: discarded tab reloads on select (expected, matches Chrome discard
  UX); a silently-continued download has no live progress UI until it lands.
- Must measure: paired RAM savings per tab count; **download survival rate =
  1 − lost/started must be 1.0** (including the deliberate mid-teardown race
  fixture); restore latency p95; zero state loss per stage-N1 rules.

### (b) Hand downloads to a browser-process-level manager before close — best continuity, highest cost

- Mechanism: keep one hidden "keeper" browser per profile on the **same
  request context** that lives for the whole session. In `OnBeforeDownload`
  for a tab slated for discard, cancel the tab's download and re-issue it via
  the keeper's `CefBrowserHost::StartDownload(url)`; the keeper's client
  keeps receiving `OnDownloadUpdated`, so notices survive tab discard.
- Security impact: none — same request context means the same
  render-process-sharing rules (§3.3); the keeper is an ordinary sandboxed
  browser; `rb_allowed` URL checks still gate `OnBeforeDownload`
  **[R/V]**. One new surface: a long-lived hidden browser must be excluded
  from focus/tab accounting and from shutdown races (`rb_shutdown` already
  closes unassigned browsers **[R]**).
- Fidelity caveats: reissue is GET-only; POST bodies, exact request headers
  and cookies-at-the-moment differ (cookies are shared via the RC, so
  cookie-auth downloads generally survive); `Content-Disposition` suggested
  name is carried manually **[H]**. No re-parent API exists **[V]**.
- Implementation cost: highest — keeper lifecycle, transfer bookkeeping,
  duplicate-download avoidance, partial-file cleanup on failure.
- UX risk: lowest after landing (progress + notices keep working).
- Must measure: everything in (a) plus transfer fidelity (byte-identical
  files, name equality) and keeper's own memory cost (a hidden browser is not
  free — count it in the candidate arm, like the freeze experiment counts the
  Rust helper **[R]**).

### (d) Other options considered

- **In-place `WebContents::Discard`** (the M158 `kWebContentsDiscard` path,
  §4): cleanest UX (no window churn), but not exposed by CEF; would require
  patching CEF. Record as an upstream ask, not a near-term option **[V/H]**.
- **Renderer-process reuse / `--process-per-site`-style consolidation**:
  rejected — trading site-isolation granularity for RAM weakens isolation,
  which the task forbids **[H]**.
- **Hidden-window throttling** (bridge already hides inactive windows): no
  teardown, Blink-level timer throttling only; a complement, not a RAM
  mechanism **[R]**.

**Recommendation.** Ship (c) first as measurement infrastructure with an
explicit ~0% expectation; enable (a) behind `RB_TAB_DISCARD=1` once the
download-survival fixture proves 1.0 survival; keep (b) deferred unless (a)'s
silently-continued downloads prove unacceptable in use. File the CEF upstream
ask for an atomic/discard API (d) with the evidence from §3.2.

## 6. Measurement plan (N2.3)

Protocol discipline is inherited from the existing benchmark stack; nothing
new is invented. Top-level protocol: `docs/research/09-benchmark-methodology.md`;
pairing rules and eligibility: `benchmarks/stage_n1/README.md`; driver
conventions: `benchmarks/challenge/README.md`.

1. **Executor.** The browser (our desktop app) must be started by the
   orchestrator shell, not by this agent's tools: the measurement tool's
   shell stays inside the macOS seatbelt sandbox and cannot run the browser —
   documented limitation, not a browser finding (`benchmarks/challenge/README.md`,
   error log, 14.12.2026 N1.3 re-attempt) **[R]**. The agent may only prepare
   scripts and analyze the emitted JSONL/CSV.
2. **Arms.** Baseline: `RB_TAB_DISCARD` unset. Candidate: `RB_TAB_DISCARD=1`
   with the mechanism under test (c: freeze; a: gated discard; b: keeper).
   Exactly one candidate arm per comparison, because pair ids are keyed by
   repetition × tab count (`benchmarks/stage_n1/README.md`) **[R]**.
3. **Tab counts and repetitions.** 1/5/10/20/50/100 tabs, 5 repetitions per
   count, fresh `user_data_dir` per repetition (challenge convention). Fewer
   than 5 valid repetitions ⇒ exploratory only, no claim (Brave precedent in
   stage N1) **[R]**.
4. **Fixtures.** Same discipline as the challenge: data-URL / local fixtures,
   no network, no extensions, one visible tab; for download tests use the
   `sites.py`-style local 127.0.0.1 HTTP server pattern with known byte
   patterns **[R]**.
5. **Sampling and metrics.** `benchmarks/sample.py` over the app process tree
   (app + CEF helper PIDs); footprint = sum of per-process footprint at
   snapshot b (after load + ~1 s settle, mirroring the challenge); cpu_ticks
   with the Mach multiplier 125/3 from `timebase.c`. For freeze reps use the
   frozen/live window design from `freeze.py`: 2 s windows, order alternated
   by repetition (odd live→frozen, even frozen→live), a 6.5 s warm-up variant
   to control order effects, timer-tick deltas as the freeze-effect check,
   and `resume_ms` per batch **[R]**.
6. **Pairing and reporting.** Emit the normalized stage-N1 schema
   (`pair_id`, `role`, `tabs`, controls, `functional_equivalence`,
   `state_loss`, `value_bytes`) and run `benchmarks/stage_n1/compare.py`:
   savings = `100 * (1 - candidate/baseline)` per matched pair, median across
   eligible pairs, threshold counts at 40/50/56/70%. Any tab state loss on
   either side makes the pair ineligible and is reported, never folded into
   savings; state loss is counted per tab (marker + renderer continuity, N1.2
   definition — reuse the driver's `window.marker === i && 200 li` checks)
   **[R]**.
7. **Download-safety fixture (for (a)/(b) only).** Start downloads from
   background tabs, trigger discard, then verify: file exists in Downloads
   with byte-exact content, a `DownloadManager` notice exists, and no partial
   file remains in staging. Include a deliberate mid-teardown race case
   (download initiated in the same event-loop turn as the discard command).
   Metrics: `downloads_lost` (target 0), `notices_missing`, `bytes_mismatched`.
   `downloads_lost > 0` blocks the mechanism outright **[H]**.
8. **Restore-latency gate.** p95 select-to-visible for discarded tabs vs
   baseline; investigate >5% navigation/interaction regressions per the
   resource-efficiency decision rule (`docs/research/resource-efficiency.md`)
   **[R]**.
9. **No numbers in docs until run.** This document quotes only already
   published repo measurements and cites external claims as the source's.

## 7. Primary sources

All accessed 2026-12-14. CEF sources are at the repo's pinned version —
commit `89004482e7003e635a6178275ac8c294c1512103` ("Update to Chromium
version 158.0.8127.108", CEF `158.0.7+g8900448+chromium-158.0.8127.108`,
matching `SOURCE_PROVENANCE.md` / `pins.json`). Chromium sources are at the
tag `158.0.8127.108` (GitHub mirror commit
`5ff9b21a37fbc784561076fb23670ae4694bb605`). The Chromium and CEF source
trees are **not** available locally in this environment; all source reading
was done from the upstream repositories over the web.

| # | Source | Version / commit | URL |
| --- | --- | --- | --- |
| S1 | CEF `include/cef_browser.h` (CloseBrowser/TryCloseBrowser/IsReadyToBeClosed, ExecuteDevToolsMethod, StartDownload, WasHidden) | 158.0.7, `89004482e7003e…` | https://github.com/chromiumembedded/cef/blob/89004482e7003e635a6178275ac8c294c1512103/include/cef_browser.h |
| S2 | CEF `include/cef_download_handler.h` (CanDownload/OnBeforeDownload/OnDownloadUpdated semantics) | same | https://github.com/chromiumembedded/cef/blob/89004482e7003e635a6178275ac8c294c1512103/include/cef_download_handler.h |
| S3 | CEF `include/cef_request_context.h` (render-process sharing per request context, cache path) | same | https://github.com/chromiumembedded/cef/blob/89004482e7003e635a6178275ac8c294c1512103/include/cef_request_context.h |
| S4 | CEF `libcef/browser/download_manager_delegate_impl.cc` (item→browser association via WebContents; no-browser downloads cancelled; `OnBrowserDestroyed` continues downloads until browser-context destruction; Chrome-style default handling) | same | https://github.com/chromiumembedded/cef/blob/89004482e7003e635a6178275ac8c294c1512103/libcef/browser/download_manager_delegate_impl.cc |
| S5 | Chromium `content/browser/devtools/protocol/page_handler.cc` (`SetWebLifecycleState` → `WasHidden` + `SetPageFrozen`) | 158.0.8127.108, `5ff9b21a…` | https://github.com/chromium/chromium/blob/5ff9b21a37fbc784561076fb23670ae4694bb605/content/browser/devtools/protocol/page_handler.cc |
| S6 | Chromium `chrome/browser/resource_coordinator/tab_lifecycle_unit.cc` (`Discard`, `FinishDiscard`, `FinishDiscardAndPreserveWebContents`, `MaybeLoad`, discard reasons) | same | https://github.com/chromium/chromium/blob/5ff9b21a37fbc784561076fb23670ae4694bb605/chrome/browser/resource_coordinator/tab_lifecycle_unit.cc |
| S7 | Chromium `chrome/browser/resource_coordinator/tab_lifecycle_unit_external.h` (discard control surface outside resource_coordinator) | same | https://github.com/chromium/chromium/blob/5ff9b21a37fbc784561076fb23670ae4694bb605/chrome/browser/resource_coordinator/tab_lifecycle_unit_external.h |
| S8 | Chromium `chrome/browser/resource_coordinator/tab_helper.cc` (M158 helper no longer tracks downloads) | same | https://github.com/chromium/chromium/blob/5ff9b21a37fbc784561076fb23670ae4694bb605/chrome/browser/resource_coordinator/tab_helper.cc |
| S9 | Chromium `components/performance_manager/public/decorators/page_live_state_decorator.h` (live-state signals; no download flag) | same | https://github.com/chromium/chromium/blob/5ff9b21a37fbc784561076fb23670ae4694bb605/components/performance_manager/public/decorators/page_live_state_decorator.h |
| S10 | Page Lifecycle API documentation (frozen/discarded semantics, developer recommendations) | updated 2026-10-16 | https://developer.chrome.com/docs/web-platform/page-lifecycle-api |
| S11 | Repo evidence: `crates/rb-desktop-app/chrome_style_bridge.mm` (op-8 veto, download staging/deferral/cancel), `crates/rb-desktop-app/src/controller.rs` (discard path, `pending_download` re-check), `crates/rb-desktop-app/src/lifecycle.rs` (unknown-signal veto), `crates/rb-tab-governor/src/lib.rs` (Freeze/Discard staging), `crates/rb-desktop-app/README.md`, `benchmarks/challenge/{freeze.py,freeze_report.py,warm.csv,results.md,README.md,sample.py}`, `benchmarks/stage_n1/README.md`, `docs/research/09-benchmark-methodology.md`, `docs/research/resource-efficiency.md` | at this commit | this repository |

## 8. What could not be verified

1. **Chrome's own download-aware discard rule at M158.** I could not locate
   the code that blocks discarding/freezing a tab with an in-progress
   download in 158.0.8127.108: `PageLiveStateDecorator` (S9) has no download
   flag and the M158 `resource_coordinator/tab_helper.cc` (S8) no longer
   observes the `DownloadManager`. The historical protection may have moved
   into a `performance_manager` policy I did not find, or may no longer exist
   as a tab-level rule (Chromium downloads are per-profile, so a discard may
   simply not endanger them). Unverified.
2. **Whether //chrome's TabManager/TabLifecycleUnit machinery is compiled and
   active inside CEF 158 Chrome-style builds.** CEF patches //chrome
   (`alloy_tab_features.patch`, `chrome_browser_browser.patch`), but the
   wiring of the lifecycle source into CEF's window-per-tab model is
   unverified, and CEF exposes none of it as API.
3. **Runtime behavior of "download survives browser destruction" in our
   app.** Verified only as a source comment in CEF's delegate (S4). Our
   bridge currently cancels a tab's downloads on close by design (S11), so
   this path has never been exercised. Must be proven by the §6.7 fixture
   before any gate is relaxed.
4. **CDP `Page.setWebLifecycleState` through CEF's `ExecuteDevToolsMethod`.**
   The handler exists in content (S5) and CEF documents raw method execution
   (S1), but the end-to-end call in our app has not been tested.
5. **Applicability of the Chrome-159 freeze measurements to CEF 158.** The
   −0.563% / tick measurements are Chrome stable 159.0.8154.59 on macOS
   arm64, not our CEF build; treat transfer to CEF 158 as a hypothesis until
   the §6 freeze rep runs.
6. **`Emulation.setCPUThrottlingRate` irrelevance** is asserted from the task
   framing, not source-verified here.
7. **Exact global-request-context destruction timing** (when a
   silently-continued download would be killed) — inferred to be CEF
   shutdown; not verified.
