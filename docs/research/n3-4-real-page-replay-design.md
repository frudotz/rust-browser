# N3.4 — Real ad-heavy page replay: measurement design

14 December 2026 · research note · **proposed, not run** · Question: how can the
N3 blocking A/B be extended from the synthetic fixture to real ad-heavy pages in
a reproducible and honest, legally safe way, without overclaiming?

**Labels:** [V] verified by quotation from one of the three read files, cited
inline. [H] hypothesis, design proposal or general engineering knowledge —
requires validation before use. **No savings claim is made or implied here.**
Companion to [n3-native-content-blocking.md](n3-native-content-blocking.md) §3.

Predecessor context: the synthetic fixture measures a *mechanism*, not real
savings — "Synthetic mechanism check only. Not a real-world savings claim" [V,
`benchmarks/n3_blocking/results/README.md`]. Its ~88 % byte drop exists because
"the synthetic blocked resources are most of the bytes" and it explicitly says
"Real pages with heavy ad scripts, iframes and video may behave differently;
this experiment cannot say how. Needs recorded real-page replay (N3 backlog)"
[V, same file]. This note designs that replay.

---

## 1. Record-and-replay options

The goal [H]: serve the *same* page on both arms from local bytes, so the only
difference between arms is the filter decision, and the replay does not itself
change the DOM or the byte count between arms.

### (a) CDP `Network` capture → HAR + bodies, local replay server

- Capture via Chrome DevTools Protocol: `Network.enable`, listen to
  `requestWillBeSent` / `responseReceived` / `loadingFinished`, call
  `Network.getResponseBody` per request, and write a HAR plus a content-addressed
  body store. [H, general knowledge]
- Replay by serving a local HTTP origin that maps absolute URL → stored
  response, byte-identical, `Cache-Control: no-store` (the fixture precedent is
  `sites.py` no-store [V, n-native-content-blocking.md §3 item 2]). Preserve
  original absolute URLs by mapping hosts to loopback with
  `--host-resolver-rules` (the synthetic fixture already reaches fake hosts
  that way [V, `benchmarks/n3_blocking/README.md`]).
- Fidelity: good for static scripts/images/CSS/fonts. **Poor** for anything
  that depends on live auction state, server-side A/B, time, geo or cookies
  [H]. One-shot response bodies may not match what the page re-requests on
  reload (rotating ad calls) [H].
- Dynamic auctions / time-dependent content: an ad slot may be empty or
  different on record vs replay, so the *rendered* page differs between the
  capture and every replay, and possibly between arms if any request escapes
  the replayer [H]. Mitigation: replayer must be the *only* network — unknown
  URLs are answered deterministically (e.g. 204) rather than reaching the
  internet, and the *same* stored response is served to both arms [H].
- TLS: replayed content must be served over the origin the page expects.
  Options [H]: (i) terminate TLS locally with a generated CA trusted only by the
  benchmark profile; (ii) serve `http://` and rely on `--host-resolver-rules`
  plus `--ignore-certificate-errors` scoped to the benchmark profile; (iii)
  rewrite scheme to http in a *replay-only* copy. Each changes browser security
  state and must be identical across arms; (ii) is riskiest for realism because
  mixed-content and secure-context rules differ [H].
- Cookies/consent: a consent banner captured mid-state may re-appear, blocking
  the content behind it and changing the measured DOM [H]. Record after
  consenting, persist the consent cookie in the captured profile, and serve a
  replay-time cookie store identical for both arms [H].
- Determinism: high for bytes, medium for script timing, low for anything
  network-time dependent [H].
- Storage size: large. A single ad-heavy article can be tens of MB of bodies
  once video/creative assets are included; ~10 pages × several states is
  hundreds of MB to low GB [H]. Keep bodies out of git (see §2).

### (b) mitmproxy-style intercept-and-replay

- Capture with a transparent/forward proxy (mitmproxy, or the repo's own
  `rb-net-proxy` with a recording sink [H]) and replay with the same proxy
  serving stored responses.
- Advantage: the proxy already sits in the request path and sees CONNECT hosts;
  the block decision and the replay live at the same layer, which matches the
  planned architecture (block *before* replay [V, n-native-content-blocking.md
  §3 item 2]).
- Limitation: inside an HTTPS CONNECT tunnel the proxy sees only `host:port`, so
  path-level capture/replay needs MITM TLS termination [H; consistent with the
  hostname-only limitation noted at n-native-content-blocking.md §1.2/§2]. That
  means a local CA and a profile that trusts it, identical on both arms.
- Fidelity is otherwise similar to (a); the same auction/time/cookie caveats
  apply [H].

### (c) WARC

- Capture to WARC (e.g. via a browser automation that writes WARC, or a proxy
  that does) and replay with a WARC server (pywb/webrecorder-style) [H].
- Advantage: standard, self-describing, deduplicated record format; good
  archival hygiene and content hashing [H].
- Disadvantage: heavier tooling, and WARC replay stacks often rewrite URLs or
  inject a banner, which would violate the "byte-identical serving on both
  arms" requirement [V, n-native-content-blocking.md §3 item 2] unless the
  rewrite is disabled [H]. Less direct control over per-request block timing.

### Cross-option requirements (all [H])

- **Block-before-replay:** `rb-net-proxy` makes the block decision on the
  *original* URL, then the replayer answers only allowed requests. Otherwise
  blocking can never fire, because the replayer would serve the ad body.
- **Same bytes both arms** when the list is empty; verify by hashing the
  response stream per arm.
- **No internet escape:** network namespace/firewall or `~NOTFOUND` resolver
  rules so a missed URL cannot fetch the live auction.
- **Frozen bundle:** hash the bundle (URL list + body digests) at capture and
  pin it in a manifest, the way the synthetic manifest is pinned with
  `MANIFEST.sha256` [V, `benchmarks/n3_blocking/README.md`].

**Recommended for the first milestone** [H]: (a) CDP→HAR + local replay server,
because it gives the tightest control over per-URL responses and is
scriptable without a new TLS stack; fall back to (b) if TLS/CONNECT fidelity
proves necessary.

---

## 2. Legal and privacy

- Recorded third-party content (ad creatives, scripts, fonts, images) is
  copyrighted by third parties and may carry personal data (cookies, device
  fingerprints, geo). It **must not** be committed to the public repo [H;
  general legal reasoning]. This is a policy requirement, not a legal opinion;
  treat it as a hard gate.
- Local-only cache: store bodies under an untracked, git-ignored directory
  (e.g. `benchmarks/n3_blocking/real_pages/.cache/`) and add it to
  `.gitignore` in the same change [H].
- Commit only:
  - the URL list and capture recipe / selectors (no bodies),
  - SHA-256 hashes of each bundle and of the filter list,
  - aggregate metrics (request counts, bytes, timing summaries) — never raw
    response bodies or raw HARs containing `Set-Cookie`/auth headers [H].
- Scrub captured headers before any derived artifact: drop `Cookie`,
  `Set-Cookie`, `Authorization`, and identify the capture profile as synthetic
  [H].
- Capture under a dedicated, logged-out-ish benchmark profile; avoid personal
  accounts, and note that consent state is itself a personal-data artifact [H].
- Publication review: a maintainer checks the committed artifacts contain no
  bodies/cookies before merge [H].

---

## 3. Page selection protocol (~10 sites, no cherry-picking)

1. **Commit the list before measuring.** The URL list and its categories are
   committed and hashed in a first commit; the measurement run is a later
   commit referencing that hash [H]. This makes post-hoc selection visible.
2. **Categories** (target ~10, one or two per category) [H]:
   news (national + tabloid), portal/homepage, sports, tech review, forum/
   comment-heavy, recipe/lifestyle, finance, video-heavy article, long-form
   magazine, e-commerce category page. The point is to span ad density and
   script weight, not to pick only the heaviest.
3. **Selection rule:** rank candidate URLs by an *a priori*, published proxy for
   ad density (e.g. number of third-party hosts seen in a fixed-time capture),
   then take a fixed count per category by a seeded rule; document any
   replacement and its reason [H].
4. **Consent/geo:** fix an explicit consent choice (e.g. reject-all where the
   banner allows, or accept-all consistently) and a fixed locale/timezone;
   record it in the manifest [H]. Pages that hard-block content without consent,
   or that are geo-fenced to a region we cannot serve, are excluded *by rule*
   before measuring, with the rule stated [H].
5. **Stability:** prefer canonical article URLs over live homepages for the
   replay tier; homepages change minute to minute [H]. A small live tier may
   use homepages but only for breakage sampling (n≥20, order-balanced), never
   the headline medians [V, n-native-content-blocking.md §3 item 2].

---

## 4. Breakage measurement beyond DOM markers

DOM markers alone can pass while the page is visually broken or unusable [H].

- **Visible-content check:** compare rendered text area / element count / key
  heading presence via a screenshot or accessibility-tree snapshot; a blocked
  ad must not blank the article body [H]. Record layout shifts as a qualitative
  note, not a saving [V, n-native-content-blocking.md §2 notes].
- **Interaction smoke:** for each page, run scripted scroll, click a nav link,
  open a comment section, and type into a search/form if present; fail the page
  if the interaction does not complete within a timeout [H].
- **Key-element assertions** per bundle (the `sites.py` style), plus the
  driver's per-tab 200-item DOM/marker/visibility checks [V,
  n-native-content-blocking.md §3 item 6].
- **Honest reporting:** breakage is reported as a separate rate per page and
  per category, never folded into a saving; a page that breaks is excluded from
  the paired performance pair and *counted*, not silently dropped [H; consistent
  with "never folded into a saving" at §3 item 6].
- **Human spot check:** one screenshot review pass per bundle before the run is
  accepted [H].

---

## 5. Bias controls and the noise floor

- **Order balancing:** strictly alternate A→B / B→A per repetition; the
  synthetic runner already alternates the first arm with the repetition [V,
  `benchmarks/n3_blocking/README.md`]. Order swings of ±4–5 % were the reason a
  earlier CPU claim was withheld [V, n-native-content-blocking.md §3 item 5].
- **Warm vs cold cache:** define one cache policy and hold it constant. Fresh
  profile per repetition [V, `benchmarks/n3_blocking/README.md`], and either
  explicitly cold (clear cache before each arm) or explicitly warm (identical
  warm-up load before sampling); never mix [H]. Replayed bundles make cold
  feasible, which is a reason to prefer replay over live pages [H].
- **A/A control runs:** run off-vs-off (both arms empty list) at the same rep
  count to estimate the noise floor; any A/B effect smaller than the A/A
  spread is not reportable [H]. This is the honest way to answer "is the
  difference real".
- **Repetition count for an interval:** 5 reps per cell (the synthetic
  precedent [V, `benchmarks/n3_blocking/results/README.md`]) is too few for a
  confidence interval; target a number chosen from the A/A spread so the
  paired-difference CI excludes zero only when the effect is larger than noise —
  e.g. enough reps that the half-width is smaller than the effect you would act
  on [H]. The synthetic results explicitly did not compute a CI, 5 reps per
  cell [V, same file]; do not repeat that gap.
- **Uncontrolled noise:** the owner's daily browser being open is a known
  uncontrolled source [V, `benchmarks/n3_blocking/results/README.md`: "the
  owner's daily Chrome was open: an uncontrolled noise source"]. Keep the
  `memory_pressure -Q ≥ 20` gate [V, `benchmarks/n3_blocking/README.md`], log
  whether the daily browser was open, and prefer to run with it closed for the
  headline series [H].
- **Contamination:** no builds/downloads during a series; one orchestrator
  shell; record all of the above in the raw record so a reviewer can disqualify
  a series [H].

---

## 6. Acceptance criteria and delegated task breakdown

### Acceptance criteria (all must hold before any number is reported) [H]

1. Manifest verified: bundle hashes and filter-list hash match a pinned
   committed manifest [V pattern, `benchmarks/n3_blocking/README.md`].
2. Both arms served byte-identical bodies for allowed URLs (hash equal).
3. Candidate arm shows per-page blocked-request count > 0 on every selected
   page [V, n-native-content-blocking.md §3 item 2].
4. All other controls equal, `adblock` the only differing control; otherwise
   the pair is ineligible [V, n-native-content-blocking.md §3 item 6].
5. State loss or breakage makes the pair ineligible and is counted, not hidden.
6. A/A runs reported alongside A/B; any effect within the A/A noise floor is
   reported as "within noise".
7. No third-party bodies, cookies, or auth headers in the committed tree
   (checked by a reviewer and a grep/scan).
8. No savings claim; only paired medians, threshold counts and breakage rate.

### Delegated task breakdown [H]

- **T1 (sandbox, no browser):** tooling to validate/replay a bundle offline —
  hash manifest, URL→body map, deterministic fallback response — and unit
  tests. Sandbox-measurable per [V, n-native-content-blocking.md §3 item 8].
- **T2 (sandbox, no browser):** capture post-processing: HAR scrub, body
  content-addressing, URL-list + hash commit, `.gitignore` for the cache.
- **T3 (sandbox, no browser):** analysis: `compare.py` extension for paired
  medians, A/A vs A/B spread, intervals, breakage-rate tables. Runs on
  collected JSONL [V, §3 item 8].
- **T4 (orchestrator only):** capture the ~10 committed pages with a real
  browser and produce the frozen bundles. **Only the orchestrator shell may run
  browsers** — "a delegated sandboxed shell **must not** launch the browser"
  [V, n-native-content-blocking.md §3 item 8].
- **T5 (orchestrator only):** run the replay A/B (+A/A) with order balancing,
  memory gate, fresh profiles; collect raw JSONL.
- **T6 (shared):** breakage/visibility/interaction review and the final report,
  explicitly labelled and without a savings claim.

Definition of done: T1–T3 merged with tests; T4–T5 run by the orchestrator and
raw records committed hash-pinned or referenced; T6 report merged with the
breakage table and the A/A noise floor stated.

---

## 7. Open unknowns [H]

- Replay fidelity for rotating ad auctions — unknown until measured.
- TLS/consent strategy realism and its effect on measured bytes.
- Bundle size and whether 10 pages fit a practical cache budget.
- Whether 5 reps can ever yield a usable interval, or more are required.
- Browser/CEF build drift between capture and run (the synthetic results note
  Chrome "may have auto-updated between runs, unverified" [V,
  `benchmarks/n3_blocking/results/README.md`]) — pin the binary for replay.
