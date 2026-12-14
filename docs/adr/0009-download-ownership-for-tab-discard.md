# ADR-0009: Download Ownership for Tab Discard

- **Status:** PROPOSED (Docs-only decision record; no runtime change, no memory-saving claim)
- **Date:** 2026-12-14
- **Related:** [ADR-0008](0008-stage-d-chrome-style-and-gpui-architecture.md), [N2.3 Safe Discard/Freeze Research](../research/n2-safe-discard-freeze.md), [N2.4 Download Survival Fixture](../../benchmarks/n2_download_survival/README.md), [N2.5 Veto Rationale in `crates/rb-desktop-app/README.md`](../../crates/rb-desktop-app/README.md)

## 1. Context

Real background-tab memory reclamation in CEF 158 requires destroying the
renderer, i.e. closing the tab's `CefBrowser` while keeping the shell entry
(the controller's discard model). The bridge currently declines **every**
discard at the final veto point: `chrome_style_bridge.mm` op 8 — *"CanClose is
the last veto point. A download can still start before OnBeforeClose, where
teardown is irreversible. Until CEF provides an atomic discard, decline
without touching the window or downloads."* **[V]** (verified in
`crates/rb-desktop-app/chrome_style_bridge.mm:500-504`). The N2.5 note merged
in PR #35 records why: Chrome-style `CanClose` cannot atomically exclude
pending download starts, and `OnBeforeClose` only reports already-irreversible
teardown. **[V]** (`crates/rb-desktop-app/README.md`, "Why native discard stays
disabled (N2.5)").

Measured consequence (CEF 158.0.7, macOS, N2.4 fixture): a download started in
a tab does **not** survive `CloseBrowser(true)` of that tab as a correctly
published download — 0/10 when the owner was closed after progress began, 0/10
when closed immediately after continuing `OnBeforeDownload` (0/20 combined);
closing a sibling tab kept it 10/10. **[V]** (recorded in the merged README
above; the raw `results.jsonl` is run-local and not committed, per the
fixture's README). The fixture's pass bar is strict — expected SHA-256 in the
**published** file, the app's `0083;…;RustBrowser;` quarantine xattr, exactly
one app notice, no extra entries, clean shutdown; *"a complete staged file
alone is an orphan."* **[V]** (`benchmarks/n2_download_survival/README.md`).

This ADR decides: **how can downloads be owned by something that outlives any
tab, so a background tab can be discarded without ever racing a download
start?**

Labels: **[V]** = verified by this ADR from repo files or from the N2.3
research doc's pinned-commit source citations (CEF `158.0.7` /
`89004482e7003e…`); **[C]** = claim cited from the N2.3 research doc or its
external sources, not independently re-verified here (no web access in this
task); **[H]** = hypothesis or inference. This ADR makes **no memory-saving
claim**; every number is an already-published repo measurement, restated.

## 2. Verified ownership facts (CEF 158)

1. A `DownloadItem` is associated with a **browser** via its WebContents
   (`item_browser_map_` in CEF's download manager delegate); a download created
   with **no** associated browser is cancelled. **[C]** (N2.3 §3.2, citing CEF
   `libcef/browser/download_manager_delegate_impl.cc` at the pinned commit).
2. When a browser is destroyed, CEF deliberately stops calling into it: *"we're
   not canceling the download so it will continue silently until it completes
   or until the associated browser context is destroyed."* So the download's
   true lifetime owner is the **browser/request context**, not the tab's
   browser — but observability (progress, completion, the app's publish,
   quarantine and notice path) dies with the tab's client callbacks. **[C]**
   (same source). This is exactly what N2.4 measured as orphaning: context-level
   survival exists, user-visible survival does not (0/20). **[V]** (fixture
   result; byte-level completion of the staged file is recorded separately in
   the run-local JSON and is **unknown** from committed data).
3. All our tabs share one request context: the bridge passes `nullptr` as the
   request context to `cef_browser_view_create`. **[V]**
   (`chrome_style_bridge.mm:450`). Browsers with the same request context may
   share render processes; different contexts never do. **[C]** (N2.3 §3.2,
   citing `include/cef_request_context.h`).
4. There is **no CEF API to re-parent** an in-flight `DownloadItem` to another
   browser; the only transfer primitive is cancel-and-reissue via
   `CefBrowserHost::StartDownload(url)`, which takes only a URL and explicitly
   skips `CanDownload`. **[C]** (N2.3 §3.2, citing `include/cef_browser.h`).
5. Our bridge already gates downloads with `rb_allowed` URL checks at
   `OnBeforeDownload`, defers closes on pending downloads
   (`defer_download_close`), cancels a closing tab's downloads
   (`cancel_tab_downloads`), and publishes through the Rust
   `DownloadManager`/`save_quarantined_download` path with bounded reads.
   **[V]** (`chrome_style_bridge.mm:15,245,266,508-510`,
   `crates/rb-desktop-app/src/downloads.rs`).
6. The bridge tracks `unassigned_browsers` and shuts CEF down via
   `rb_shutdown`. **[V]** (`chrome_style_bridge.mm:18,29,191-223,54`). A
   long-lived auxiliary browser must be accounted for here or it will be torn
   down / reaped as unassigned. **[H]** (interaction not yet exercised).

## 3. Options

### Option 1 — Hidden "download keeper" browser on the same request context

One hidden `CefBrowser` per profile on the **same (global) request context**,
living for the whole session. On `OnBeforeDownload` for a tab slated for
discard (or on main-frame download-navigation interception), cancel the tab's
download and re-issue it from the keeper via `StartDownload(url)`; the
keeper's client keeps receiving `OnDownloadUpdated`, so progress, publish,
quarantine and notices survive tab discard.

- **Security:** same request context ⇒ same render-process sharing rules, no
  new process model. **[C]** (fact 3). `rb_allowed` still gates the hand-off.
  **[V]** (fact 5). The keeper is an ordinary sandboxed Chrome-style browser —
  no flag changes, no sandbox weakening. **[H]** (by construction; must be
  re-verified at implementation). `rb-net-proxy` SSRF posture is untouched:
  it binds loopback only, blocks special-purpose ranges, and dials
  pre-validated pinned IPs; a keeper changes **who** initiates, not the network
  policy. **[V]** (`crates/rb-net-proxy/src/lib.rs:4,20,132-140`). New
  surfaces: keeper must be excluded from focus/tab accounting and from the
  `unassigned_browsers` shutdown path (fact 6); a re-issued `StartDownload`
  skips `CanDownload`, so the bridge must re-run `rb_allowed` itself before
  re-issuing. **[H]**.
- **Fidelity limits:** see §4 matrix. The reissue is GET-only; POST bodies,
  exact headers and referrer are not carried; `blob:` URLs cannot be reissued
  from the keeper (page/origin-scoped). **[C]/[H]** (N2.3 §3.2 marks the
  GET-only inference [H]; `StartDownload`'s URL-only signature is [C]).
- **Cost:** one extra hidden browser = at least one renderer process for the
  whole session; "small" is **unmeasured**. It must be counted in the candidate
  arm like the freeze experiment counts its Rust helper. **[H]**. For scale:
  the stage-D Chrome-style proof measured a 327.54 MiB tree across 9 processes;
  per-renderer split not published there. **[C]** (stage-D results JSON via
  ADR-0008).

### Option 2 — Browser-process download manager via `CefDownloadHandler` alone (re-parenting)

Dead end in CEF 158: there is no re-parent API (fact 4), no-browser downloads
are cancelled (fact 1), and `OnBrowserDestroyed` deliberately stops callbacks
(fact 2). A "manager" cannot adopt an in-flight item; it can only observe
items whose associated browser still lives. Making this work requires patching
CEF (context-level download callbacks or item re-parenting) — an upstream ask,
not an app-side option. **[C]** (facts 1, 2, 4).

### Option 3 — Keep the veto, rely on freeze only

Mechanism: `Page.setWebLifecycleState: frozen` via
`ExecuteDevToolsMethod` on hidden tabs. Safe (no teardown) but the measured
ceiling is the repo's Chrome-159 freeze experiment: **−0.563% median net
footprint difference** (balanced order, 19 of 20 tabs frozen; timers 38 → 0;
extra Rust helper 1.172 MiB; +0.506% in the first series). **[V]**
(`benchmarks/challenge/results.md`, `warm.csv`; Chrome stable 159, not our CEF
158 build — transfer to CEF 158 is itself a hypothesis). This is a CPU/timer
win and an instrumentation gate, not a RAM mechanism.

### Option 4 — Other

- **In-place `WebContents::Discard`** (Chrome's M158 `kWebContentsDiscard`
  path): cleanest UX, not exposed by CEF; upstream ask. **[C]** (N2.3 §4-5).
- **Chrome-style Memory Saver as evidence ceiling:** in the repo's own paired
  protocol, Chrome's Memory Saver never reached 40% in 30 paired observations;
  at 100 tabs the interval was −4.66% … +0.37%. **[V]**
  (`benchmarks/challenge/results.md`). Even a working discard is not a
  guaranteed large win in this protocol.

## 4. Keeper hand-off fidelity matrix

| Aspect | Survives cancel-and-reissue? | Basis |
| --- | --- | --- |
| Plain GET http/https URL | Yes | `StartDownload(url)` re-fetches **[C]** |
| POST body | **No** | URL-only primitive; body not carried **[H]** (N2.3 inference) |
| Exact request headers | **No** | same **[H]** |
| Referrer | **No** (not a `StartDownload` parameter) | **[C]** on signature; **[H]** on consequence |
| Cookie auth | Generally yes | cookies shared via the request context **[H]**; untested |
| `blob:` URL | **No** | page/origin-scoped resource; keeper has no such blob **[H]** |
| `data:` URL | Theoretically re-issuable | size/practicality untested **[H]** |
| Redirects | Followed by the fresh GET | **[H]**; final URL may differ from the tab's |
| `Content-Disposition` filename | Carried manually (suggested name from `OnBeforeDownload`) | **[H]** |
| Resume/Range of an interrupted transfer | **No** | restarts from byte 0 **[H]** |

Bottom line: the keeper can only own **re-issuable** downloads. Everything
else (POST, blob:, unknown) must still block discard of its tab — i.e. the
keeper narrows the veto, it cannot remove it. **[H]**.

## 5. Decision (recommendation)

1. **Keep the unconditional veto today.** Nothing measured or source-verified
   gives an app-side way to make a download's observability survive its tab's
   `CloseBrowser` atomically. **[V]** (facts 1-4, N2.4 0/20).
2. **Ship freeze-only first** as instrumentation with an explicit ~0% RAM
   expectation (Option 3's measured ceiling), behind `RB_TAB_DISCARD=1`,
   fail-closed, per N2.3 §5(c). **[V]/[H]**.
3. **Relax the veto only after a race-free ownership mechanism exists.**
   The unconditional decline may be replaced only if **one** of the following
   is established first: (a) an upstream CEF race-free primitive — an atomic
   discard / in-place `WebContents::Discard` exposure, or browser-context-level
   download callbacks with teardown accounting — or (b) a verified
   keeper-browser hand-off with its
   [fidelity matrix](#4-keeper-hand-off-fidelity-matrix) measured. Either must
   be proven by `benchmarks/n2_download_survival` with new variants in which a
   download start races the final close decision, **N ≥ 20** per variant, and
   `downloads_lost = 0` (published SHA-256, quarantine xattr, one notice, no
   extras, clean shutdown). A zero-`active_downloads` gate at the final veto
   point plus a Rust staging watcher is **explicitly not sufficient** on its
   own: N2.5 shows the check cannot atomically exclude a pending start and
   `OnBeforeClose` is irreversible. **[V]** (N2.5) / **[H]** (no such
   mechanism or proof exists yet).
4. **Defer the keeper (Option 1)** unless it is the mechanism used to satisfy
   (3); if built, scope it to re-issuable GET downloads only and keep the veto
   for everything else. It is the only option that gives downloads an
   observable owner that outlives any tab, but it is fidelity-limited,
   highest-cost, and adds a long-lived renderer. **[H]**.
5. **File the CEF upstream ask** for (i) an atomic discard / in-place
   `WebContents::Discard` exposure, (ii) browser-context-level download
   callbacks or item re-parenting, with the N2.3 §3.2 evidence and the N2.4
   0/20 measurement attached. **[H]**.

## Update after N2.5

The merged N2.5 note (PR #35) — see the
[`crates/rb-desktop-app` README, "Why native discard stays disabled (N2.5)"](../../crates/rb-desktop-app/README.md#why-native-discard-stays-disabled-n25)
and the [N2.4 survival fixture README](../../benchmarks/n2_download_survival/README.md)
— corrects the original step 3 and its gate:

- CEF 158.0.7 Chrome-style `CanClose` cannot atomically exclude pending
  download starts. UI-thread serialization orders callbacks but does not
  guarantee that a pending attachment response has already produced its
  callback when the window is checked. **[V]** (N2.5 note).
- `OnBeforeClose` only reports already-irreversible teardown, so it cannot
  restore a live tab or serve as a post-check repair point. **[V]** (N2.5
  note).
- Tracking unresolved `OnBeforeDownload` calls misses the interval between the
  final check and teardown; download updates can precede or follow
  `OnBeforeDownload`, and `StartDownload` skips `CanDownload`. **[V]** (N2.5
  note).
- Download ownership follows the item's associated WebContents, so a popup
  opened via `window.open` or an action in another tab cannot be classified by
  the initiating tab alone, and there is no earlier barrier for `blob:` or
  `data:` URLs. **[V]** (N2.5 note).
- Measured cost: closing the owner with `CloseBrowser(true)` yielded 0/10
  successful downloads after progress and 0/10 immediately after continuing
  `OnBeforeDownload`; closing a sibling yielded 10/10. The note concludes that
  the veto must stay until the host can atomically exclude new starts and
  account for pending and active downloads through teardown, or guarantee safe
  completion independent of the closing browser. **[V]** (N2.5 note and
  fixture README).

Consequence: a zero-`active_downloads` check at the final veto point plus a
Rust staging watcher could **not** be shown to be race-free, and the veto was
retained. §5 step 3 is rewritten accordingly; the gate alone is explicitly
not a sufficient exit condition. **[V]** (N2.5) / **[H]** (any replacement
mechanism remains to be built and proven).

## 6. Risks

- **Silent continuation without callbacks** (gate path): a download that slips
  past the re-check lands as a staged orphan; the watcher sees the file but not
  CEF-side interruption states; a crash leaves a partial file counted as lost
  unless bytes verify. **[C]** (N2.3 §5a residual risk).
- **Keeper re-issue is not the same download**: double-charge on metered links,
  server-side one-time tokens, expiring signed URLs, POST-only endpoints —
  re-issue can fail where the original would have succeeded. **[H]**.
- **Keeper lifecycle races**: shutdown (`rb_shutdown`,
  `unassigned_browsers`), focus/tab accounting, duplicate-download avoidance,
  partial-file cleanup. **[H]** (fact 6 surfaces exist but interaction is
  unexercised).
- **Quarantine/publish integrity**: today the publish path (quarantine xattr,
  notice) runs only through the owning tab's callbacks; any new owner must
  reproduce it exactly or downloads land unquarantined. **[V]** (fixture pass
  bar) / **[H]** (implementation).
- **Freeze side effects**: held Web Locks/IndexedDB degrade *other* tabs;
  ~1.6 s resume for 19 tabs (Chrome 159). **[C]** (N2.3 §2).

## 7. Test plan (extends `benchmarks/n2_download_survival`)

Reuse the existing runner, server and pass bar (published SHA-256 + quarantine
xattr + one notice + no extras + clean shutdown). New variants:

1. **`keeper`** — download starts in a background tab, hand-off to the keeper
   at `OnBeforeDownload`, then `CloseBrowser(true)` of the owner. Expect 10/10
   published, byte-identical, notice present.
2. **`race`** — download initiated in the same event-loop turn as the discard
   command (deliberate mid-teardown race), under the gated-discard arm.
   Metrics: `downloads_lost` (target 0), `notices_missing`, `bytes_mismatched`.
3. **`gate`** — zero downloads at the veto point, discard proceeds; plus the
   staging-watcher reconciliation case (a silently-continued download must
   become a notice). Diagnostic only: the gate cannot satisfy the exit criteria
   on its own. **[V]** (N2.5).
4. **`fidelity`** — POST-triggered download (expect: hand-off declined, tab
   protected), redirect chain, `Content-Disposition` filename equality,
   cookie-required loopback URL, `blob:` URL (expect: hand-off declined).
5. **`keeper_cost`** — paired footprint with/without the keeper browser
   (challenge pairing rules; keeper counted in the candidate arm), 5 reps per
   tab count per `benchmarks/stage_n1/README.md`; fewer than 5 valid reps ⇒
   exploratory only.
6. Paired RAM per tab count, restore-latency p95, zero state loss per stage-N1
   rules, >5% navigation/interaction regression blocks per
   `docs/research/resource-efficiency.md`. **[V]** (protocol requirements).

### Exit criteria to relax the veto

The unconditional op-8 decline may be replaced only when **all** hold:

0. A race-free mechanism from §5 step 3 exists (an upstream CEF primitive or a
   keeper hand-off with measured fidelity). The zero-`active_downloads` gate
   plus staging watcher alone does **not** qualify. **[V]** (N2.5 facts) /
   **[H]** (mechanism still to be built).
1. `downloads_lost = 0` across every variant above **including `race`**
   (survival rate 1.0, N ≥ 20 for the final-close race), `notices_missing = 0`,
   `bytes_mismatched = 0`.
2. Every published download carries the quarantine xattr and exactly one
   notice; no staged orphans remain.
3. Zero tab state loss per stage-N1 rules; restore p95 within the
   resource-efficiency regression rule.
4. For the keeper (if used): hand-off fidelity matrix measured, non-re-issuable
   downloads still protected, keeper RAM counted and net savings still
   positive.
5. Independent security review sign-off (repo norm; PR #35 requested one for
   the veto rationale itself).

If any criterion fails, the veto stays. **[H]** (criteria are this ADR's
proposal).

## 8. What is unknown (stated plainly)

- Whether the staged bytes of an owner-closed download actually complete: the
  run-local JSON records both hashes, but it is not committed; re-run to know.
  **Unknown.**
- Whether `StartDownload` re-issue preserves cookie-authenticated transfers,
  redirect targets, or `Content-Disposition` names in practice. **Unknown.**
- The RAM cost of one hidden keeper browser in our build. **Unknown.**
- Whether CEF 158's freeze behaves like Chrome 159's (−0.563% transfer).
  **Unknown.**
- Whether Chrome/CEF has any tab-level download-discard protection at M158 —
  N2.3 §8 could not locate it. **Unknown.**
- The exact destruction moment of the global request context (when a silently
  continued download dies). Inferred to be CEF shutdown; not verified.
  **Unknown.**

## 9. Is the 50% RAM target plausible with discard blocked?

**No.** Using only repo data:

- With the veto retained, the only in-app reclamation mechanism is freeze,
  measured at **−0.563% median net** (Chrome 159; sign of the first series was
  positive). **[V]** (`benchmarks/challenge/results.md`).
- The resource-efficiency decision rule requires the resampled 95% CI lower
  bound of the paired difference to be ≥ 50% before declaring the main target,
  and states the theoretical ceiling as (R−H)/(F+L+R): if ~60% of the footprint
  is mandatory, 50% is impossible. **[V]** (`docs/research/resource-efficiency.md`).
- Background renderers are ≈ 71.5% of the 100-tab footprint — the pool only
  renderer teardown reaches; with discard blocked, that pool stays resident.
  **[V]** (`benchmarks/challenge/results.md`).
- Even Chrome's own Memory Saver never reached 40% in this repo's paired
  protocol (100-tab interval −4.66% … +0.37%), and the HTTP-fixture
  optimization experiment measured a 0.476% median paired difference with an
  unstable sign. **[V]** (same file).

So with discard blocked the target is **not plausible** — no measured or
hypothesized in-repo mechanism reaches even 1%. Even after relaxing the veto,
the 50% target remains unproven by existing data and must be re-verified
against the CI-lower-bound rule before any claim. This ADR makes no
memory-saving claim.
