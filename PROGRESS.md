# Project Progress Tracker

Centralized, public-safe status tracker for **rust-browser**. This file is the
single source of truth for stage progress, active work, CI/CRI/security gates,
blockers, provider routing and the next ready backlog.

> Scope note: this tracker intentionally excludes credentials, secrets,
> machine-local filesystem paths, private security findings, cache directories
> and Obsidian Vault contents.

---

## 1. Last Updated

**2026-12-15** (UTC)

---

## 2. Active Stage

**Product-first N3 follow-ups (direction change 2026-12-14).**

## 3. Latest Checkpoint & Base Commit

- **C30** — `develop@775a6e82` includes #45–#54: the N3.4/N3.5 docs, opt-in CEF
  subresource blocking, and the first product-first daily-use features.
- **#45 (N3.5)** — CEF request-handler feasibility doc. **#46 (N3.4)** —
  real-page replay design doc.
- **#47** — opt-in CEF subresource blocking (`RB_CEF_FILTER_LIST`, default OFF).
  Four independent Codex security review rounds ended APPROVE; native smoke with
  the filter on and off passed; WebSocket traffic is **NOT** blocked. Renderer net
  error behaviour, I/O latency, and extension/worker coverage remain unmeasured.
- **#48** — bookmarks and history stores in `rb-storage`.
- **#49** — engine router policy in `rb-core` (Tier0/1/2; never downgrades
  capability). **#50** — `rb_engine_route` MCP tool (Blitz hard-disabled).
- **#51** — settings store. **#52** — omnibox suggest function.
- **#53** — controller wiring of the stores (ephemeral mode writes no disk).
- **#54** — omnibox suggestion dropdown and bookmark toggle; native smoke passed,
  dropdown rendering not visually verified.
- **Direction change 2026-12-14** — product-first allocation: 45% daily-use
  features / 30% adaptive engine / 15% security / 10% research.
- **RAM goal** — the 50% daily RAM goal remains an **UNVERIFIED** research
  target. Measured so far: synthetic content blocking **+1.218%** median paired
  footprint, memory saver ~0%, freeze ~0%.
- **C29** — `develop@a703e831` includes the N2.3–N2.6 safety research and the N3
  synthetic content-blocking measurement chain (#33–#43).
- **N2.3 (#33)** — research doc
  `docs/research/n2-safe-discard-freeze.md`.
- **N2.4 (#34)** — feature-gated, test-only download-survival fixture (CEF
  158.0.7 macOS): a download started in a tab does **not** survive closing that
  tab (0/10 closed during transfer, 0/10 closed at start); closing a sibling tab
  keeps it (10/10).
- **N2.5 (#35)** — the native discard veto is **RETAINED**: a zero-downloads gate
  at the final close decision could not be shown race-free (Chrome-style
  `CanClose` cannot atomically exclude pending download starts; `OnBeforeClose`
  is irreversible).
- **N2.6 (#36)** — ADR-0009 (**PROPOSED**): download ownership for tab discard;
  the veto relaxes only once a race-free mechanism exists.
- **N3.1 (#37)** — research doc
  `docs/research/n3-native-content-blocking.md`.
- **N3.2a (#38)** — synthetic fixture server plus frozen URL list.
  **N3.2b-1 (#39)** — `adapt_n3.py` adapter; **N3.2b-2 (#41)** — `run_ab.py`
  orchestrator; **N3.2c (#42)** — `treatment: adblock` rule in `compare.py`.
- **N3.3 (#40)** — `rb-net-proxy` example `n3_proxy`, independently
  security-reviewed and approved.
- **N3 results (#43)** — 5 reps x tabs 1/5/10/20/50/100 on Chrome 158.0.8127.108:
  30/30 pairs eligible, 0 state loss. Median paired footprint difference
  **+1.218%** (per tab count 0.42%–1.40%); 0/30 pairs reach 40/50/56/70%. Bytes
  fell ~88% by construction of the fixture. This is a **synthetic mechanism
  check only**, not a real-world claim. The owner's daily Chrome was open
  (uncontrolled noise).
- **Measured mechanisms so far** — Chrome built-in memory saver ~0% (−0.148%),
  freeze ~0% (−0.563%), native discard disabled for download safety, synthetic
  blocking ~1%. The 50% daily RAM goal is **NOT** validated and no measured path
  to it exists yet; it stays a research target.
- **Next** — N3.4 real-page recorded replay (fidelity unknown) and N3.5 CEF
  resource-request-handler feasibility in our fork, plus an upstream CEF request
  for atomic discard / context-level download callbacks.
- **C28** — `develop@b0ebfc26` includes N1.3 (#27), provider policy docs (#28),
  the N2.1 tab governor core (#29), the M2.2 GPUI tab strip (#30) and N2.2
  desktop wiring (#31).
- **N1.3 (#27)** — Brave reps 1–2 could not be measured; rep 1 hung at
  `Target.getTargets` across two unsandboxed attempts (cause unknown). Stock vs
  Brave stays exploratory at 3/5 reps: 18 pairs, +12.173% median, 0/18 reach
  40/50/56/70%. Chrome stock vs max remains 30/30 pairs, −0.148% median, no
  threshold met.
- **N2.1 (#29)** — new `rb-tab-governor` crate provides a deterministic tab
  lifecycle policy core with 6 tests and protections for media, capture,
  downloads, unsaved input, prompts, agent sessions and pinned tabs. It was
  independently reviewed. Memory savings remain unmeasured.
- **M2.2 (#30)** — GPUI tab strip with Cmd/Ctrl+T/W/Tab/1–9 shortcuts, 29 lib
  and 12 integration tests; native macOS smoke passed.
- **N2.2 (#31)** — the governor is wired into `rb-desktop-app` behind an opt-in
  setting (default OFF). The adapter treats every unobserved protection signal
  as PROTECTED, and native discard is currently vetoed unconditionally in the
  CEF bridge (fail closed, because CEF cannot guarantee download survival), so
  no memory saving exists yet. Three independent Codex review rounds, 50 tests,
  native smoke passed.
- **Known open items** — the macOS bundle permission warning, Linux/Windows
  live renderer evidence, physical mouse extension confirmation and branch
  protection remain open.
- **C27** — N1.2 (#25): state loss is counted per tab via the driver's
  tab-to-PID mapping. The 5-tab PID loss was a non-tab renderer being replaced
  (verified on all 78 records); every tab renderer survived. Stock vs max: 30/30
  eligible pairs, −0.148% median, no threshold met.
- **C26** — `develop@f58c215e` includes M2.1 GPUI address editing (#22) and the
  N1.1 paired comparison tool (#23). Pairs with state loss on either side are
  ineligible for equivalent-functionality savings. On existing Chrome evidence,
  stock vs max gives a −0.133% median over 25 eligible pairs and reaches no
  40/50/56/70% threshold. All 5-tab pairs are excluded for one-PID loss in every
  repetition on both arms; the cause is an open hypothesis.
- **C25** — `develop@91038f18` includes the Stage M1 extension confirmation flow.
- The Stage L source tree passed 131 local tests including the live Chrome test,
  workspace Clippy, the repository contract and the 642-package license check.
  Native macOS navigation, download, tab and shutdown smoke checks passed.
  A macOS bundle permission warning remains under investigation.
- **Next** — research and design the N2.3 safe discard/freeze mechanism; the tab
  governor currently provides no measured memory saving.
- Public readiness remains conditional. See the [audit](docs/security/public-repository-readiness.md).

---

## 4. Completed Milestones (Merged into `develop`)

| PR | Commit | Stage | Summary |
| --- | --- | --- | --- |
| #1 | `03a7d0c` | C | Core workspace: 7 crates + CI + Dependabot |
| #2 | `924dfd4` | B | B1 #2/#5 SSRF proxy (`rb-net-proxy`) & dual-layer OOPIF eviction probes (`rb-cdp`) |
| #3 | `93ac76f` | D | CEF 158.0.7 Chrome Style + GPUI 0.3 coexistence (`ADR-0008`) & `rb-extensions` |
| #4 | `32fbc05` | D.2 | CRX3 verification, v2 registry lockfile, `rb-desktop` launch bridge |
| #5 | `eb152db` | E | `rb-storage` encrypted credential vault, history/bookmarks, quarantined downloads (macOS xattr + Windows NTFS ADS) |
| #6 | `15b7bc0` | F | `rb-updater` M-of-N P-256 signed updates & 3-crash `SafeModeLazyRestore` |
| #7 | `5ef1516` | G | Linux/macOS parser OS sandboxes, macOS Data Protection Keychain & Windows DPAPI, unified `DesktopBrowserRuntime` |
| #8 | `fb6e98b` | H | Windows ephemeral zero-capability AppContainer + Job Object parser sandbox (3/3 Tier-1 sandboxes) & live macOS ARM64 CEF 158.0.7 renderer Seatbelt proof (4/4 renderers, 7/7 helpers) |
| #9 | `37e04a8` | I | Linux Secret Service D-Bus keystore (3/3 Tier-1 OS keystores) |
| #10 | `ad4f7d0` | J | Windows Protected Named Pipe daemon IPC (3/3 Tier-1 authenticated daemon IPC) |
| #11 | `75751e9` | K | B4 Tier-1 OS-sandboxed offline HTML5 reader sanitizer, `rb_sanitize_reader` MCP tool, `rb-cli reader-sanitize` & `desktop-session` |
| #17 | `dad3f2d` | — | Centralized public-safe `PROGRESS.md` status tracker |
| #18 | `4c7c105` | — | Deterministic public-repository readiness audit & checkpoint (`CONDITIONAL PUBLIC READY`) |
| #20 | `6abfd96` | — | License and public repository hygiene |
| #15 | `c430fb4` | L3 | Renderer sandbox proof tooling (#14). Live parity remains open. |
| #19 | `35f259df` | L2 | Agent workflow and daemon integration (#13) |
| #16 | `fe6db2d8` | L1 | Desktop app shell (#12) |
| #21 | `91038f18` | M1 | Version-bound extension confirmation |
| #22 | `b2ab000` | M2.1 | GPUI address editing |
| #23 | `f58c215e` | N1.1 | Paired benchmark comparison tool |
| #25 | `af8ed500` | N1.2 | Tab-level benchmark state loss |
| #27 | `662e3442` | N1.3 | Brave memory challenge reps (exploratory) |
| #28 | `2770af66` | — | Provider policy docs |
| #29 | `48ff8e8e` | N2.1 | `rb-tab-governor` deterministic tab lifecycle policy core |
| #30 | `37e46367` | M2.2 | GPUI tab strip with keyboard shortcuts |
| #31 | `b0ebfc26` | N2.2 | Tab governor wired into desktop app (observe-only; native discard vetoed) |
| #33 | `92cc46e1` | N2.3 | Research doc: safe discard/freeze mechanisms for CEF 158 |
| #34 | `5f7c6a99` | N2.4 | Download-survival fixture (feature-gated, test-only) |
| #35 | `7cce04f2` | N2.5 | Native discard veto retained; no race-free zero-downloads gate |
| #36 | `2cee9f45` | N2.6 | ADR-0009 (proposed): download ownership for tab discard |
| #37 | `1225b29e` | N3.1 | Research doc: native content-blocking feasibility |
| #38 | `32fd4352` | N3.2a | Synthetic fixture server and frozen URL list |
| #39 | `2518070a` | N3.2b-1 | `adapt_n3.py` blocking adapter |
| #40 | `1a923a8c` | N3.3 | `rb-net-proxy` example `n3_proxy` (security-reviewed, approved) |
| #41 | `74e8b9be` | N3.2b-2 | `run_ab.py` synthetic A/B orchestrator |
| #42 | `086574c7` | N3.2c | `treatment: adblock` rule in `compare.py` |
| #43 | `a703e831` | N3 | First N3 synthetic content-blocking results |
| #45 | `e2c1b82d` | N3.5 | CEF request-handler feasibility doc |
| #46 | `b637209b` | N3.4 | Real-page replay design doc |
| #47 | `117495163` | — | Opt-in CEF subresource blocking (`RB_CEF_FILTER_LIST`, default OFF) |
| #48 | `ee800a73` | — | Bookmarks and history stores in `rb-storage` |
| #49 | `3a70fe27` | — | Engine router policy in `rb-core` (Tier0/1/2) |
| #50 | `0a28a1ec` | — | `rb_engine_route` MCP tool (Blitz hard-disabled) |
| #51 | `cbdbdd84` | — | Settings store |
| #52 | `ad9bca32` | — | Omnibox suggest function |
| #53 | `eae29ee5` | — | Controller wiring of stores (ephemeral = no disk) |
| #54 | `775a6e82` | — | Omnibox suggestion dropdown and bookmark toggle |

## 5. Active Tasks & GitHub Issues

| Status | Stage | Work | Provider |
| --- | --- | --- | --- |
| DONE | M1 | Version-bound confirmation (#21) | Codex |
| DONE | M2.1 | GPUI address editing (#22) | EVREN + Codex |
| DONE | N1.1 | Paired benchmark comparison (#23) | EVREN + Codex + Claude |
| DONE | N1.2 | Tab-level state loss (#25) | Claude + EVREN review |
| DONE | M2.2 | GPUI tab strip (#30) | EVREN (orchestrator ran the native smoke) |
| DONE | N2.1 | Tab lifecycle governor core (#29) | EVREN + Codex |
| DONE | N2.2 | Desktop governor wiring; native discard vetoed (#31) | EVREN + Codex |
| DONE | N2.3 | Safe discard/freeze mechanism research (#33) | — |
| DONE | N2.4 | Download-survival fixture (#34) | — |
| DONE | N2.5 | Native discard veto retained (#35) | — |
| DONE | N2.6 | ADR-0009 download ownership, proposed (#36) | — |
| DONE | N3.1 | Native content-blocking feasibility research (#37) | — |
| DONE | N3.2 | Synthetic fixture server, adapter, orchestrator, comparison rule (#38, #39, #41, #42) | — |
| DONE | N3.3 | `n3_proxy` example, security-reviewed (#40) | — |
| DONE | N3 | First synthetic results, no real-world claim (#43) | — |
| DONE | N3.5 | CEF request-handler feasibility doc (#45) | — |
| DONE | N3.4 | Real-page replay design doc (#46) | — |
| DONE | — | Opt-in CEF subresource blocking, security-reviewed (#47) | — |
| DONE | — | Bookmarks/history stores (#48), engine router policy (#49), `rb_engine_route` (#50) | — |
| DONE | — | Settings store (#51), omnibox suggest (#52), controller store wiring (#53) | — |
| DONE | — | Omnibox suggestion dropdown and bookmark toggle (#54) | — |
| READY | N3 follow-up | Upstream CEF request for atomic discard / context-level download callbacks | — |
| READY | N3 nits | Example port-comparison mutation test; wildcard listener bind test; DNS-before-filter ordering test; stats-file overwrite guard | — |
| BLOCKED | L3 follow-up | Live renderer evidence on Linux and Windows | Platform testing |

---

## 6. CI, CRI & Security Gates Status

### CI Matrix

PR #19 at `5216656c` and PR #16 at `e384a539` each passed 5/5 checks
including Ubuntu, macOS, Windows and lint/contract/license scanning.
Both received independent Codex approval before merge.

### Public Repository Readiness

| Item | Status | Notes |
| --- | --- | --- |
| Full-history secret scan | **PASS** | 779 blobs, 0 credentials |
| Machine-path hygiene | **PASS** | 0 real `/Users/<user>` paths at `HEAD`; artefacts use the placeholder |
| Permissive licensing | **PASS** | Root `LICENSE-MIT` + `LICENSE-APACHE`; `NOTICE` finalised (on `docs/license-and-public-hygiene`) |
| Branch protection / rulesets | **BLOCKED (B1)** | Public repo, `rulesets: []`; owner action in GitHub Settings |
| Repository contract check | **ADDRESSED (B3)** | `benchmarks/check.py` fix in **PR #15**; verified on a clean integrated archive |

### Security Gates

| Gate | Status | Notes |
| --- | --- | --- |
| `b1_network_ssrf_closed` | **VERIFIED** | SSRF surface closed |
| `b1_eviction_signals_closed` | **VERIFIED** | Eviction signals covered |
| `zero_alloy_permission_broadening` | **VERIFIED** | No permission broadening |
| `zero_gpl_in_permissive_core` | **VERIFIED** | 642 locked packages checked against the license policy |
| `profile_isolation_verified` | **VERIFIED** | 3/3 OS sandboxes, 3/3 OS keystores, 3/3 daemon IPC |
| `seatbelt_sandbox_100pct` | **OPEN / `false`** | macOS verified 4/4 renderers; Linux & Windows live CEF renderer sandbox proofs tracked in Stage L3 / Issue #14 |

### Research targets

Daily RAM savings of 50% and advanced savings of 70% remain unverified.
This checkpoint did not measure CRI or token efficiency.

---

## 7. Open Blockers

- **Linux & Windows live CEF 158 renderer sandbox verification**
  (`seatbelt_sandbox_100pct` gate). Actively tracked in **Stage L3 / Issue #14**.


- **Public-readiness blockers** — **B1** branch protection/rulesets is still absent on
  a public repository (owner-only GitHub Settings action); **B3** is addressed by
  **PR #15**. Licences and machine-path redactions are resolved on
  `docs/license-and-public-hygiene`. Details and remediation checklist:
  [public-repository-readiness.md](docs/security/public-repository-readiness.md).

---

## 8. Quota-Aware Provider Routing

EVREN-first. Codex takes complex Rust/FFI/IPC and mandatory security reviews while quota allows; automatic fallback to EVREN when its limit is hit (see knowledge/13 - Resource Usage/Providers.md). Claude coordinates only.

Current observations: EVREN glm-5.3 timed out repeatedly on multi-file tasks; deepseek-v4.1-flash is reliable on small tasks; Codex is used for CEF/SSRF-sensitive work with independent review.

---

## 9. Next Ready Backlog (Stage M+ — Auto-prioritized)

| Status | Item |
| --- | --- |
| `READY` | Wire settings to content-blocking init |
| `READY` | Settings page UI |
| `READY` | Session restore UI |
| `READY` | Agent route integration in desktop shell |
| `READY` | N3 nits: example port-comparison mutation test, wildcard listener bind test, DNS-before-filter ordering test, stats-file overwrite guard |
| `READY` | End-to-end GPUI desktop UX polish & extension store quarantine flow |
| `BACKLOG` | Download-state handoff or alternative so discard can be enabled |
| `BACKLOG` | Adaptive engine memory/RAM benchmark harness (50% daily / 70% research target validation) |
| `BACKLOG` | Packaged release artifacts & signed updater live end-to-end rollout test |

---
