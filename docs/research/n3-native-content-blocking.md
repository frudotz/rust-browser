# N3 — Native content/ad blocking: feasibility and measurement design

14 December 2026 · research note · **proposed**. Question: can native content/ad
blocking deliver a *measurable, equivalent-functionality* RAM/CPU/network
saving for our CEF 158.0.7 browser, and how would we measure it without
overclaiming? Execution: EVREN (research). Protocol parents:
[09-benchmark-methodology.md](09-benchmark-methodology.md) ·
[debloat-vs-rebuild.md](debloat-vs-rebuild.md) ·
[resource-efficiency.md](resource-efficiency.md) ·
[stage_n1/README.md](../../benchmarks/stage_n1/README.md).

**Labels:** [V] verified in this repository or fetched from the cited primary
source during this research (fetch date 2026-12-14). [C] cited claim, source
named but not fetched. [H] hypothesis requiring measurement. **No savings
claim is made anywhere in this document.**

## 0. Answer in one paragraph

The blocking *capability* already exists in this repository at two layers
(`adblock-rust` 0.13.7 inside `rb-net-proxy` and `rb-cdp`), but it ships with
**zero real filter rules**, is **not wired into the Human desktop profile by
default**, and has **no cosmetic (element-hiding) path at all**; the
`benchmarks/challenge` "max" arm changed only Memory-Saver/network-prediction
prefs and contained **no blocking**, and its fixture cannot measure blocking
by construction. Whether blocking yields an equivalent-functionality saving
is therefore **unmeasured** [V]. Recommendation: measurement-first milestone
(N3.1–N3.4 below) using the existing `adblock-rust` engine at the
`rb-net-proxy` layer with a frozen, hash-pinned filter list, replayed
ad-bearing page bundles, paired per stage_n1 rules, run by the orchestrator.
Every number stays NOT RUN until then.

## 1. Inventory — what exists today (all [V] unless noted)

### 1.1 Engine dependency

- Workspace dependency: `adblock = { version = "0.13", default-features = false, features = ["embedded-domain-resolver", "full-regex-handling"] }` — [Cargo.toml:38](../../Cargo.toml). Lockfile pins `adblock 0.13.7` (registry checksum `6c8c9cc9…`) with transitive deps `addr, arrayvec, base64, bitflags, flatbuffers, idna, itertools, memchr, percent-encoding, regex, rustc-hash, seahash, serde, serde_json, thiserror` — [Cargo.lock:54-74](../../Cargo.lock).
- License posture: `MPL-2.0`, file-level copyleft, **allowed with obligation** (preserve notices, share modified MPL files, link source in About) — [THIRD_PARTY_LICENSES.md:12](../../THIRD_PARTY_LICENSES.md), [THIRD_PARTY_LICENSES.md:22](../../THIRD_PARTY_LICENSES.md), [SOURCE_PROVENANCE.md:35](../../SOURCE_PROVENANCE.md) ("quarterly crate bump; signed filter lists"), `deny.toml` permits `MPL-2.0` and forbids GPL/AGPL — [deny.toml:21](../../deny.toml). Zero GPL/AGPL transitive deps claimed — [SOURCE_PROVENANCE.md:35](../../SOURCE_PROVENANCE.md) [V, repo claim].
- Upstream health (fetched 2026-12-14 from `https://crates.io/api/v1/crates/adblock` and `https://raw.githubusercontent.com/brave/adblock-rust/master/README.md`): newest = max stable = **0.13.7**, released 2026-12-10 (0.13.6 on 2026-11-17), ~1.61 M downloads, license `MPL-2.0` in both crates.io metadata and the repo `LICENSE`; self-described as "the engine powering Brave's native adblocker", with **network blocking, cosmetic filtering, resource replacements, hosts syntax, uBO syntax extensions, iOS content-blocking conversion**; cargo features include `css-validation`, `content-blocking`, `embedded-domain-resolver`, `resource-assembler`, and default-on `single-thread` (disabling it makes the engine `Send + Sync`). [V-fetched]
- Our workspace sets `default-features = false`, so `single-thread` is **off** and the engine is `Send + Sync` — consistent with sharing one `ContentFilter` across proxy connection threads [V from Cargo.toml:38 + fetched README].
- Cosmetic-filtering API names on `docs.rs/adblock` could not be extracted (JS-rendered page) — **unverified**; only `check_network_request` usage is verified in our code.

### 1.2 rb-net-proxy (network-level blocking, implemented)

- `ContentFilter` wraps `adblock::Engine`: `from_rules` (EasyList/uBO rule strings), `empty()`, `is_blocked(url, source_url, request_type, method)` → `engine.check_network_request(&req).should_block()`; **fails closed** (returns `true`) when rules are active and the URL cannot be parsed — [crates/rb-net-proxy/src/filter.rs:1-59](../../crates/rb-net-proxy/src/filter.rs) (fail-closed at lines 43–56; unit test 66–91).
- Enforcement points: Class K-Filter check **before DNS resolution** on every outbound path, 403 response tagged `X-RB-Blocked-By: adblock`, `blocked_adblock` atomic counter — [crates/rb-net-proxy/src/lib.rs:21](../../crates/rb-net-proxy/src/lib.rs), [:124](../../crates/rb-net-proxy/src/lib.rs), [:1184-1190](../../crates/rb-net-proxy/src/lib.rs), [:1596-1604](../../crates/rb-net-proxy/src/lib.rs), [:1796-1797](../../crates/rb-net-proxy/src/lib.rs); integration test asserts the header [:2324](../../crates/rb-net-proxy/src/lib.rs).
- Scope limits [V, from the same file's CONNECT handling]: inside an HTTPS CONNECT tunnel the proxy sees only `host:port`, so path-level rules (`/ads/banner.js`) cannot match HTTPS subresources; hostname rules (`||domain^`) can. There is **no byte-transferred counter** — only a blocked-request count — so network-savings measurement needs a small counter addition.

### 1.3 rb-cdp (browser-side blocking for agent-managed Chromium, implemented)

- `CdpLaunchConfig.adblock_rules: Vec<String>` (EasyList/uBO rules, `FunctionalClass::ClassKFilter`), **default empty** — [crates/rb-cdp/src/lib.rs:456-457](../../crates/rb-cdp/src/lib.rs), [:470](../../crates/rb-cdp/src/lib.rs).
- Two `ContentFilter`s are built from the same rules: one for the proxy, one for browser-side `Fetch.requestPaused` enforcement, which covers **decrypted subresources inside HTTPS tunnels** (full-URL check, `resource_type` mapped from CDP) — [crates/rb-cdp/src/lib.rs:790-791](../../crates/rb-cdp/src/lib.rs), [:974](../../crates/rb-cdp/src/lib.rs), [:1054-1068](../../crates/rb-cdp/src/lib.rs); blocked counter [:539](../../crates/rb-cdp/src/lib.rs). Consumers: `rb-agent-daemon` managed/agent Chromium launches — [crates/rb-agent-daemon/src/workflow.rs:6](../../crates/rb-agent-daemon/src/workflow.rs), [:242](../../crates/rb-agent-daemon/src/workflow.rs). The `Fetch.requestPaused` adblock path is exercised end-to-end in [crates/rb-agent-daemon/tests/b1_security_suite.rs:1046-1057](../../crates/rb-agent-daemon/tests/b1_security_suite.rs) with a synthetic rule (`/ads/banner.js`, :994).

### 1.4 Desktop (CEF 158) wiring — partial

- Non-Human (`Agent`/`Ephemeral`) profiles **require** a live `rb-net-proxy` enforcement proxy and get the full lockdown argv (`--proxy-server=http://127.0.0.1:{port}`, `--proxy-bypass-list=<-loopback>`, `--disable-quic`, `--host-resolver-rules=MAP * ~NOTFOUND`, WebRTC policy, DoH off, `--disable-extensions`) — [crates/rb-desktop/src/launch.rs:38-39](../../crates/rb-desktop/src/launch.rs), [:373-389](../../crates/rb-desktop/src/launch.rs).
- `Human` profiles get the proxy **only optionally** (`if let Some(port) = proxy_port`) and keep extensions; they do **not** get `--disable-quic` — [crates/rb-desktop/src/launch.rs:349-353](../../crates/rb-desktop/src/launch.rs). The CEF host binds the proxy credentials for the browser — [crates/rb-desktop-app/src/cef_host.rs:390-398](../../crates/rb-desktop-app/src/cef_host.rs).
- **No CEF C++ request interception exists anywhere in the repo**: `poc/gpui-cef/cef_host/main.mm` (267 lines) has no `CefResourceRequestHandler`/`OnBeforeResourceLoad`; a repo-wide grep finds none. The CEF API itself does provide `CefRequestHandler::GetResourceRequestHandler` → `CefResourceRequestHandler::OnBeforeResourceLoad` (verified 2026-12-14 in upstream headers `include/cef_request_handler.h:141` and `include/cef_resource_request_handler.h:58,91` on `chromiumembedded/cef` master; presence in the 158 branch assumed but **unverified**) [V-fetched / C].
- No cosmetic filtering anywhere: no call to any `adblock` cosmetic API, no content-script/DOM-injection path in the repo (grep) [V].

### 1.5 What is NOT there

- **No shipped filter lists**: `adblock_rules` defaults empty; the only rules in the tree are synthetic test rules. No EasyList download, pinning, hashing, or update mechanism exists (grep; `pins.json` records only the crate version) [V].
- `rb-governor` is a memory-aware eviction/backpressure governor, not content blocking — [crates/rb-governor/src/lib.rs:1-9](../../crates/rb-governor/src/lib.rs).
- `rb-extensions` provides CRX3/manifest/registry plumbing (`crates/rb-extensions/src/{crx3,manifest,registry,cri}.rs`) with `ExtensionRuntimeMode::CefChromeStyleNative` for Human profiles — a possible carrier for a declarativeNetRequest extension, but no DNR ruleset or converter exists [V].

### 1.6 The challenge "max" arm — exactly what changed, and blocking status

- `benchmarks/challenge/driver.mjs:28-29`: `const optimized = arm === 'max'`. The only behavioral difference is the `settings()` call — [driver.mjs:34](../../benchmarks/challenge/driver.mjs).
- `benchmarks/challenge/prefs.mjs:5-16` flips, via `chrome.settingsPrivate` on `chrome://settings/performance`: `performance_tuning.high_efficiency_mode.state = 2` (Memory Saver on), `performance_tuning.high_efficiency_mode.aggressiveness = 2`, `net.network_prediction_options = 2` (no prefetch). The two Safe Browsing prefs are **read but never written** (`value === null` skips `setPref`), and the driver **asserts** `safebrowsing.enabled` stays `true` and `safebrowsing.enhanced` is unchanged — [driver.mjs:36-37](../../benchmarks/challenge/driver.mjs).
- **Blocking: none.** No filter list, no extension, no adblock engine, no Brave-shields toggle. The protocol states "no personal extension, external filter or ad request", and that fixture pages are `data:` URLs, so "network preloading, real origin distribution and the content-blocking gain are not measured" — [benchmarks/challenge/README.md:26](../../benchmarks/challenge/README.md). The stage_n1 adapter accordingly carries `adblock: false` on every sample — [benchmarks/stage_n1/README.md:33](../../benchmarks/stage_n1/README.md).
- The Brave arm ran Brave 1.101.63 with default shields on, and "Brave's built-in shield cost cannot be disaggregated" — [README.md:26](../../benchmarks/challenge/README.md); exploratory stock-vs-Brave medians (+17.9 % at 1 tab down to +4.2 % at 100 tabs, n=3 reps only, 0/18 pairs at threshold) are confounded and under-powered — [benchmarks/stage_n1/README.md:184-190](../../benchmarks/stage_n1/README.md).
- The local-HTTP control (`sites.py`, three `*.localhost` origins, 7 articles/7 forms/6 JS apps) serves **no ads** and "equal fixtures on both Chrome arms"; paired median +0.476 % with sign flipping across reps — [benchmarks/challenge/sites.py:1-2](../../benchmarks/challenge/sites.py), [results.md:30](../../benchmarks/challenge/results.md).
- Existing result: stock-vs-max medians −0.66 %…+0.50 %, overall −0.148 %, 0/30 pairs at every threshold — [benchmarks/stage_n1/README.md:135-150](../../benchmarks/stage_n1/README.md).

## 2. Options and trade-offs

| | (a) `adblock-rust` in-process (CEF `OnBeforeResourceLoad` via FFI) | (b) Chromium `declarativeNetRequest` extension | (c) `adblock-rust` at `rb-net-proxy` (ship today) | (d) None |
| --- | --- | --- | --- | --- |
| Status in repo | engine vendored; **CEF hook absent** [V] | extension runtime exists; **no DNR ruleset/converter** [V] | **implemented** (list empty) [V] | — |
| Sees HTTPS paths | yes (browser process, decrypted) [C] | yes (network service, decrypted) [C] | **no** — hostname-only inside CONNECT [V §1.2]; rb-cdp adds path visibility only for agent-managed Chromium [V §1.3] | — |
| Cosmetic filters | needs renderer/DOM work either way; engine supports it upstream [V-fetched] | needs content scripts | needs renderer/DOM work | — |
| Security | in-process C++ FFI on the browser IO thread; fails-closed semantics already ours [V filter.rs:43] | Chromium-enforced; extension attack surface (ADR-0007 governance applies); Human profiles only [V launch.rs:377] | already security-reviewed (B1 suite); QUIC/WebRTC leak vectors must be closed for Human profiles (Human argv lacks `--disable-quic` today) [V §1.4] | baseline |
| Upstream maintenance | we maintain the gpui-cef fork C++ surface (already carry the CEF 158 upgrade — [license-architecture.md:23](license-architecture.md)) | we maintain an EasyList→DNR converter; uBOL's converter is GPL-3.0 [C, unverified license] — derivation risk | smallest delta: quarterly crate bump policy already documented [SOURCE_PROVENANCE.md:35] [V] | none |
| License | MPL-2.0, cleared with obligations [V] | engine side is Chromium (BSD-3); list/converter licenses unverified [H] | MPL-2.0, cleared [V] | — |
| Matcher RAM/CPU | engine cost in browser process — **unmeasured** [H]; `single-thread` optimizations forgone by our feature set [V] | Chromium C++ matcher, engine cost externalized — **unmeasured** [H] | engine cost in proxy process — **unmeasured** [H] | — |
| Breakage risk | full uBO/EasyList semantics incl. exceptions | DNR semantics differ from uBO; rule-count limits per extension [C, unverified] | hostname-only HTTPS matching under-blocks path rules → less breakage, less blocking [H] | none new |
| Measurement fit | needs new C++ work before any A/B | needs converter + extension load | **can be A/B-tested immediately** with list toggle | — |

Notes: (b) extensions are forbidden on `Agent`/`Ephemeral` profiles, so a DNR
extension could never cover the agent path that (a)/(c) already cover [V
launch.rs:377]. Cosmetic filtering (element hiding) is renderer-side work in
**every** option; none of the three delivers it today, so "functional
equivalence" in a network-only milestone must be defined as *request-blocking
equivalence with the same allowed content*, with layout blanking recorded as
a qualitative observation, not silently ignored.

## 3. Measurement design (reuses challenge + stage_n1)

Principle: **one browser binary, one profile policy, one toggle** — the filter
list — so the pair isolates blocking, not build differences (the Brave-arm
lesson) and not proxy overhead (the stock arm must also traverse the proxy
with an empty list).

1. **Arms.** baseline = browser → `rb-net-proxy` with `ContentFilter::empty()`;
   candidate = same argv → `rb-net-proxy` with the frozen list. Optional third
   arm (no proxy) to quantify proxy overhead itself. Human-profile-equivalent
   argv on both arms; QUIC disabled on both so the proxy sees all traffic [V
   leak vector §1.4].
2. **Pages.** The current fixture cannot measure blocking by construction (data:
   URL, §1.6). Build **recorded ad-bearing page bundles**: HAR + response
   bodies of N real ad-heavy pages (news, portals), replayed locally with
   original absolute URLs preserved (replayer keyed by URL, served by the
   benchmark HTTP server; `rb-net-proxy` performs the block decision *before*
   replay). Requirements: per-page blocked-request count > 0 on the candidate
   arm; byte-identical serving on both arms when the list is empty;
   `Cache-Control: no-store` like `sites.py`. A small **live-page tier** (n≥20
   pages) runs order-balanced for external validity and breakage sampling
   only, never for the headline medians [H: replay fidelity is itself a risk,
   see unknowns].
3. **Metrics.** All challenge metrics unchanged: `idle`, `a`/`b` process-tree
   footprint (sum of `SystemInfo.getProcessInfo` + `sample.py`), `loads` per
   tab, `cpu_ms` (b−a, with the documented disappeared-PID caveat —
   [challenge README.md:28](../../benchmarks/challenge/README.md)); plus new:
   **request count, bytes transferred, bytes blocked** at the proxy (needs a
   byte counter next to `blocked_adblock` [V §1.2]), and page-load complete
   events. RAM metric stays `b`-snapshot footprint as in stage_n1.
4. **Ladder & reps.** Tabs 1/5/10/20/50/100 × 5 repetitions, fresh user dir
   per rep, identical CDP attachment on both arms (attached CDP changes
   auto-discard behavior — [challenge README.md:28]). Pair identity =
   rep × tab count, one candidate arm per adapter run — [stage_n1/README.md:48-49](../../benchmarks/stage_n1/README.md), [:128-131](../../benchmarks/stage_n1/README.md).
5. **Order effects.** The freeze experiment found ±4–5 % RAM swings by run
   order (+3.37…+4.92 % live-first vs −4.77…−4.50 % frozen-first) and withheld
   its CPU claim because of it — [results.md:35](../../benchmarks/challenge/results.md);
   its remedy (odd rep A→B, even rep B→A, longer warm-up, 3+3 balanced second
   series — [README.md:30](../../benchmarks/challenge/README.md)) applies here:
   strictly balanced AB/BA per repetition, warm-up window before first sample,
   `memory_pressure -Q` ≥ 20 gate [V driver.mjs:80-81], no concurrent
   downloads/builds during a series (interference noted in
   [results.md:40](../../benchmarks/challenge/results.md)).
6. **Controls & eligibility.** Feed `compare.py` with `adblock: false` vs
   `true` as the only differing control; all other controls equal, else the
   pair is ineligible [V stage_n1 README.md:56-70]. Functional equivalence on
   both sides: the driver's per-tab 200-item DOM, marker, doc-number and
   visibility checks [V driver.mjs:71-73] + per-bundle key-element checks in
   the `sites.py` style; any state loss makes the pair ineligible [V
   stage_n1 README.md:79-84]. Breakage sample on the live tier: scripted
   key-element checks + screenshot review, reported as a separate breakage
   rate, **never folded into a saving**.
7. **Reporting.** Median paired saving per tab count and threshold counts
   (≥40/50/56/70 %) exactly as stage_n1 does; below-threshold results are
   reported as below-threshold. No extrapolation to daily use without the
   [resource-efficiency.md](resource-efficiency.md) time-integral protocol.
8. **Sandbox limits.** A delegated sandboxed shell **must not** launch the
   browser: no CEF/Chrome process tree, no CDP pipes, no `memory_pressure`,
   no profile dirs — browsers are run by the orchestrator. Sandbox-measurable
   (no browser): engine micro-benchmarks (build time, engine RSS, p50/95/99
   `check_network_request` latency vs rule count), list pinning/hashing,
   bundle preparation and validation, `compare.py` on collected JSONL, unit
   tests. Not sandbox-measurable: every metric in items 3–6.

## 4. Recommendation

**Proceed measurement-first with (c): ship the already-integrated
`adblock-rust` at `rb-net-proxy` behind a frozen, hash-pinned list, wired as
the default for a benchmark Human-profile argv (with QUIC closed), and run the
N3 A/B before any product commitment.** Rationale: zero new engine code [V
§1.2], license already cleared [V §1.1], smallest upstream surface [V
SOURCE_PROVENANCE], immediately measurable with the existing challenge +
stage_n1 machinery, and reversible (list toggle). Defer (a) in-process CEF
`OnBeforeResourceLoad` until after the proxy-layer numbers exist — it adds
C++-fork maintenance and an FFI security review for path-level HTTPS rules
whose incremental blocking value is unmeasured [H]. Keep (b) DNR as a
comparison arm candidate only; its converter license is unverified and it
cannot cover agent profiles [V/C §2]. Cosmetic filtering is out of scope for
the first milestone in every option [V §1.5]. No savings claim is made or
implied; the prior arms measured ≈0 % (max) and confounded positives
(Brave) [V §1.6].

## 5. Next task list

| ID | Task | Sandbox? | Acceptance criteria |
| --- | --- | --- | --- |
| N3.1 | Acquire + pin filter list snapshot (EasyList or curated subset) into repo assets | yes | SHA256 + source URL + license determination recorded (pins.json-style); rule count and byte size reported; no runtime network fetch; license compatible with our MPL-2.0 obligations or rejected with reasons |
| N3.2 | Engine micro-benchmark harness for the frozen list | yes | CI-runnable std/criterion bench reporting engine build time, engine RSS, p50/95/99 `check_network_request` latency; runs without any browser; results JSON committed |
| N3.3 | Page-bundle recorder/replayer (ad-bearing) | build yes; recording orchestrator | ≥10 bundles with per-page blocked-request count > 0 on candidate; byte-identical replay on both arms with empty list; no-store; bundle hashes pinned |
| N3.4 | Orchestrator-run A/B (browsers by orchestrator) | no | 30 eligible pairs (6 tab counts × 5 reps) in `compare.py` with only `adblock` differing; functional-equivalence gates pass; balanced order documented; byte/request counters added to rb-net-proxy; report published with medians + threshold counts, claims only what thresholds support |
| N3.5 | Cosmetic-filtering + CEF hook spike (doc-only) | yes | Verified API surface of `CefResourceRequestHandler` in our CEF 158 branch headers; adblock-rust cosmetic API list from docs.rs; effort + breakage-risk estimate; no implementation |

## 6. Top unknowns

1. **CEF 158 hook surface** [C]: `GetResourceRequestHandler`/`OnBeforeResourceLoad` verified on upstream master headers, not on our 158 fork; whether the gpui-cef fork can host it is unverified (N3.5).
2. **Replay fidelity** [H]: recorded ad bundles freeze one day's ad inventory; today's live blocking ratio and byte mix may differ materially — live tier exists precisely to bound this.
3. **Engine cost in our build** [H]: RSS/latency of `adblock 0.13.7` with a full list under our feature set (no `single-thread`) is unmeasured; also DNR rule-count limits and uBOL converter license are unverified citations.

## 7. Sources

Fetched 2026-12-14: crates.io API `adblock`; `brave/adblock-rust` master
`README.md` + `LICENSE`; `chromiumembedded/cef` master
`include/cef_request_handler.h`, `include/cef_resource_request_handler.h`;
`bokuweb/gpui-cef` main `README.md`. Everything else is repo-internal with
file:line citations above. Not fetched (marked [C] or unverified):
docs.rs adblock API pages, CEF 158 branch headers, DNR rule-limit docs, uBOL
license text.
