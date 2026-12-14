# Project Progress Tracker

Centralized, public-safe status tracker for **rust-browser**. This file is the
single source of truth for stage progress, active work, CI/CRI/security gates,
blockers, provider routing and the next ready backlog.

> Scope note: this tracker intentionally excludes credentials, secrets,
> machine-local filesystem paths, private security findings, cache directories
> and Obsidian Vault contents.

---

## 1. Last Updated

**2026-12-14** (UTC)

---

## 2. Active Stage

**Stage N2.3** — safe discard/freeze mechanism research and measurement design.

## 3. Latest Checkpoint & Base Commit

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

## 5. Active Tasks & GitHub Issues

| Status | Stage | Work | Provider |
| --- | --- | --- | --- |
| DONE | M1 | Version-bound confirmation (#21) | Codex |
| DONE | M2.1 | GPUI address editing (#22) | EVREN + Codex |
| DONE | N1.1 | Paired benchmark comparison (#23) | EVREN + Codex + Claude |
| DONE | N1.2 | Tab-level state loss (#25) | Claude + EVREN review |
| DONE | M2.2 | GPUI tab strip (#30) | EVREN + Codex |
| DONE | N2.1 | Tab lifecycle governor core (#29) | EVREN + Codex |
| DONE | N2.2 | Desktop governor wiring; native discard vetoed (#31) | EVREN + Codex |
| READY | N2.3 | Safe discard/freeze mechanism research and measurement design | — |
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

---

## 9. Next Ready Backlog (Stage M+ — Auto-prioritized)

| Status | Item |
| --- | --- |
| `READY` | N2.3: safe discard/freeze mechanism research and measurement design |
| `READY` | End-to-end GPUI desktop UX polish & extension store quarantine flow |
| `BACKLOG` | Download-state handoff or alternative so discard can be enabled |
| `BACKLOG` | Adaptive engine memory/RAM benchmark harness (50% daily / 70% research target validation) |
| `BACKLOG` | Packaged release artifacts & signed updater live end-to-end rollout test |

---
