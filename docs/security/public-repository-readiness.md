# Public Repository Readiness Audit

- **Date:** 2026-12-13 (UTC)
- **Repository:** `https://github.com/frudotz/rust-browser`
- **Observed visibility:** **`public`** (via unauthenticated GitHub REST API: `private: false`, `visibility: "public"`; default branch `main`; created `2026-12-13T01:39:50Z`)
- **Revision audited:** `dad3f2d` (`docs/public-repo-readiness-audit`, from `develop`)
- **Remediation branch:** `docs/license-and-public-hygiene` (root `LICENSE-MIT` /
  `LICENSE-APACHE`, `NOTICE` finalised, `/Users/<user>` placeholders in benchmark
  artefacts) — B2 and A2 resolved there; B3 tracked in PR #15.
- **Scope:** every ref known locally — 32 local branches, 18 `origin/*` branches, **0 tags**, **389 commits** / **1,980 objects** / **779 blobs** reachable from `--all`; 92 commits / 1,464 objects reachable from `--remotes`; 307 tracked files at `HEAD`
- **Verdict:** **`CONDITIONAL PUBLIC READY`**

> **Premise discrepancy — read first.** This audit was requested as a *pre-publication*
> check, but the GitHub API reports the repository as **already public**. The agent
> did **not** change visibility and must not change it. The verdict is therefore
> re-based: the repository is acceptable to **remain** public — no credential leak or
> licence contamination was found that would justify an emergency re-privatisation —
> but the conditions below are now **live obligations**, not pre-flip gates.

### Verdict semantics

| Verdict | Meaning |
|---|---|
| `PUBLIC READY` | No blocking findings; safe to publish/keep public as-is. |
| **`CONDITIONAL PUBLIC READY`** | No secret or licence-leak emergency; safe to remain public **only if** the blocking remediations in §6 are completed and the advisories in §7 are accepted. |
| `NOT PUBLIC READY` | Live credential exposure or legally incompatible content; requires immediate withdrawal. |

`CONDITIONAL PUBLIC READY` was chosen because: (a) a full-history scan of all 779
blobs found **zero** credentials, private keys or provider tokens; (b) the permissive
core has **zero** GPL/AGPL-only dependencies per `deny.toml` + `Cargo.lock`; but
(c) the repository is already public while having **no root `LICENSE` file**, **no
branch protection or rulesets**, and a **deterministically failing** repository
contract check.

---

## 1. Executive Summary

A deterministic, CLI-driven scan of the complete reachable Git history — every
branch, every reachable blob, commit metadata, workflow definitions, provenance
files and the live GitHub surface — found **no leaked API keys, tokens, private
keys, `.env` files or signing material**. The repository is already public, so the
residual risk is legal/procedural rather than credential exposure.

Three items were **blocking** for a public repository: the missing root licence
file, the absent branch protection/rulesets on a now-public repo, and the failing
`benchmarks/check.py` contract gate. Since this audit, **B2 (licences)** and
**A2 (machine paths)** are resolved on `docs/license-and-public-hygiene`, **B3**
is fixed in **PR #15**, and **B1** remains a repository-settings action only the
owner can perform. Five further items are **advisories** to accept
or clean up (historical `knowledge/` notes, unverified `cargo metadata`, red
Actions runs, large JSON profiles, and the Actions billing/permission state that
cannot be read unauthenticated).

---

## 2. Summary Matrix

| # | Audit Area | Status | Deterministic Evidence |
|---|---|---|---|
| 1 | Secrets, API keys & credentials (full history) | **PASS** | 779/779 blobs scanned; **0** hits for `ghp_`, `gho_`, `github_pat_`, `sk-`, `AKIA`, `AIza`, `-----BEGIN … PRIVATE KEY-----`, `Bearer `, Slack/npm tokens, `.env` files. |
| 2 | `.env` / signing keys / keystores in history | **PASS** | `git rev-list --objects --remotes \| grep -Ei '\.env\|\.pem\|id_rsa\|\.p12\|\.pfx\|secret'` → only source files whose *names* contain "secret" (e.g. `linux_secret_service.rs`); no key material. |
| 3 | Obsidian vault / cache / build output | **CONDITIONAL (A1)** | `knowledge/` tracked at `HEAD`: **0**; present on **no** remote tip; exists only in history — **82 objects / 49,336 bytes**, containing **0** paths, **0** emails, **0** secret patterns. `.cache/`, `target/`, `.obsidian/` tracked: **0**. |
| 4 | Commit metadata & machine paths | **PASS (A2 resolved on this branch)** | 3 author identities; `frudotz@mac.frudotz.net` remains in historical commit metadata. The two tracked artefacts that leaked the developer's home path are now redacted to the neutral placeholder `/Users/<user>`: `benchmarks/phase02/cef_seatbelt_negative.log` (160 occurrences) and `benchmarks/raw/queue-failed.txt` (2). **0** real machine-username paths remain at `HEAD`. Historical commits still contain 364 occurrences; a noreply address / mailmap is recommended for future commits. `C:\Users\{runner,dev}` appears **16×** only as generic sandbox fixtures in `crates/rb-parser-worker/src/win_sandbox.rs`. |
| 5 | Open-source licensing & provenance | **PASS (B2 resolved on this branch)** | Workspace declares `MIT OR Apache-2.0` (`Cargo.toml:22`, inherited by 11 crates). Root `LICENSE-MIT` and `LICENSE-APACHE` now exist with copyright `2026 rust-browser contributors`; `NOTICE` no longer carries provisional wording. `deny.toml` allowlist = Apache-2.0 (+LLVM exception), BSD-2/3, BSL-1.0, CC0-1.0, ISC, MIT, MPL-2.0, Unicode-3.0, Zlib; explicitly forbids GPL-3.0/AGPL-3.0. `Cargo.lock`: 179 packages, 167 checksummed (untouched). `docs/research/sbom-phase03.json` present. |
| 6 | GPL/AGPL contamination in permissive core | **PASS** | No GPL/AGPL-only dependency in the lockfile; `deny.toml` denies them; CI "License & Secret Scan" job enforces the policy. `cargo metadata` **could not be executed here** (see A3). |
| 7 | MASTER_BRIEF integrity | **PASS** | `sha256(MASTER_BRIEF.md)` = `3e6d22fa8b4a5c678f41de796bacd066ad9960e746beda17d25960970f375b57` (expected value matched). |
| 8 | Repository contract check | **ADDRESSED (B3, PR #15)** | `python3 benchmarks/check.py` fails deterministically on the `../../knowledge/00%20-%20Home/Home.md` link target (gitignored vault). The fix is in flight in **PR #15**; this audit branch carries only the path redactions and licence files. |
| 9 | Sensitive directories at `HEAD` | **PASS** | Tracked `knowledge/`, `.cache/`, `target/`, `.obsidian/` = **0**. `.gitignore` excludes all four plus raw benchmark logs. |
| 10 | Oversized blobs | **ADVISORY (A4)** | Exactly **2** blobs > 1 MB: `benchmarks/phase01/renderer_profile_headed.json` (3,035,732 B) and `renderer_profile_headless.json` (3,008,257 B). Plain benchmark JSON; no secrets. |
| 11 | GitHub Actions & workflow hardening | **PASS** | `ci.yml` / `cef-watch.yml` pin every third-party action to a 40-char SHA (`actions/checkout@11d5960`, `dtolnay/rust-toolchain@d915a31`, `Swatinem/rust-cache@d1527c8`), declare `permissions: contents: read`, use no `pull_request_target`, no repository secrets, no self-hosted runners. `.github/dependabot.yml` present. |
| 12 | GitHub plan / platform security features | **BLOCKED (B1)** | Repo is **public** but `rulesets` → `[]`, branch protection on `main`/`develop` → `401` unauthenticated, `security_and_analysis` → `null`. Secret scanning, push protection, CodeQL and branch rules are therefore **not evidenced as enabled**. |
| 13 | Published artefacts / releases | **PASS** | `releases` → **0** entries; Actions artefacts → `total_count: 0`. No binary, codec, DRM or Widevine payload is published. |
| 14 | CI health on audited branches | **ADVISORY (A5)** | Last 100 workflow runs: 59 success, 39 failure, 2 cancelled. Latest failure `49149165390` on `feat/stage-l1-desktop-app-shell` (`d2ac477`); all 4 jobs (Lint/Contract/License/Secret, ubuntu, macos, windows) failed with empty step conclusions. Actions permissions API → `401` unauthenticated (A6). |
| 15 | Security disclosure surface | **PASS** | `docs/reports/` **does not exist** in this checkout (the audit-scope item is vacuous). `docs/security/` contains this audit only. No unclosed vulnerability is described with an exploitable live deployment; the remaining sandbox gap is tracked publicly in Issue #14 / Stage L3. |
| 16 | Secrets inside PR/issue text | **PASS** | 14 PRs (#1–#11 closed, #15 open, #16 draft, #17 merged) and 3 open issues (#12–#14) reviewed via API; no credential material. |

---

## 3. Method & Reproduction

All findings are reproducible from a clean checkout of the audited revision:

```bash
git fetch --all --prune
git rev-list --all --count                     # 389
git rev-list --objects --all | wc -l           # 1980
git rev-list --objects --remotes | awk 'NF==1{print $1}' \
  | git cat-file --batch-check='%(objectname) %(objecttype)' \
  | awk '$2=="blob"' | wc -l                   # remote-reachable blobs
```

Full-history blob scan (regex set: `ghp_`, `gho_`, `github_pat_`, `sk-`, `AKIA`,
`AIza`, PEM private keys, `Bearer `, Slack/npm tokens, `.env`, `token=`,
`/Users/`, `/home/`, `C:\Users\`, `.t3/worktrees/`, `.cache/`) was executed over
every blob reachable from `--all`; the scanner and its JSON output are kept outside
the repository so the scan itself does not re-introduce findings.

Targeted checks:

```bash
git grep -c -I '/Users/' HEAD -- .                 # 4 files; every match is /Users/<user>
git grep -o -I '/Users/<user>' HEAD -- . | wc -l   # placeholder occurrences; 0 real usernames
shasum -a 256 MASTER_BRIEF.md                      # matches expected digest
python3 benchmarks/check.py                        # exits non-zero (see B3)
curl -s https://api.github.com/repos/frudotz/rust-browser
curl -s https://api.github.com/repos/frudotz/rust-browser/rulesets
curl -s https://api.github.com/repos/frudotz/rust-browser/actions/artifacts
```

---

## 4. Blocking Findings

### B1 — Repository is already public with no branch protection or rulesets

- **Evidence:** API `private: false`, `visibility: "public"`; `rulesets` → `[]`;
  `branches/main/protection` and `branches/develop/protection` → `401`
  (unauthenticated; absence of rulesets independently confirms no org rules apply).
- **Risk:** force-pushes, history rewrites and unreviewed merges are unrestricted on
  a public repository; secret-scanning push protection is not evidenced.
- **Owner action:** in GitHub → Settings, add a ruleset on `main` and `develop`
  (require PR, ≥1 review, required status checks, block force-push/deletion), and
  enable Secret Scanning + Push Protection + CodeQL. Confirm the Actions billing
  state (A6) so required checks can actually run.

### B2 — No root `LICENSE` file while the repository is public — **resolved on this branch**

- **Evidence (as audited at `dad3f2d`):** `find . -iname 'LICENSE*'` → only
  `docs/research/license-architecture.md`; GitHub `license: null`; `Cargo.toml`
  declares `MIT OR Apache-2.0` while `NOTICE` said "subject to final user confirmation".
- **Risk:** a public repository without licence text is "all rights reserved" by
  default; downstream use is legally ambiguous and contradicts the declared
  permissive intent.
- **Remediation (this branch):** root `LICENSE-MIT` and `LICENSE-APACHE` added
  verbatim (standard MIT / Apache-2.0 texts, copyright `2026 rust-browser
  contributors`); `NOTICE` updated to state the dual licence without provisional
  wording. GitHub will report the SPDX licence once this branch lands on the default
  branch.

### B3 — `benchmarks/check.py` fails deterministically — **addressed in PR #15**

- **Evidence:** exit non-zero with
  `AssertionError: (PosixPath('docs/research/00-executive-summary.md'), '../../knowledge/00%20-%20Home/Home.md')`.
- **Cause:** the executive summary links into the gitignored `knowledge/` vault, so
  the link checker cannot resolve it in a clean checkout.
- **Status:** the link-target fix is in flight in **PR #15**; it is not part of this
  audit/hygiene branch. Until #15 lands, `python3 benchmarks/check.py` still reports
  this single known failure, and no other failure is introduced by the redactions
  here.

---

## 5. Advisories (accept or clean up)

| ID | Finding | Recommendation |
|---|---|---|
| **A1** | `knowledge/` vault exists in history (82 objects, 49,336 bytes; 0 secrets, 0 paths, 0 emails) but on no remote tip. | Accept, or authorise a history filter if the notes must not be public at all. |
| **A2** | `/Users/<user>` appeared 162× at `HEAD` in `benchmarks/phase02/cef_seatbelt_negative.log` (160) and `benchmarks/raw/queue-failed.txt` (2); `frudotz@mac.frudotz.net` in historical commit metadata. | **Redacted on this branch:** both artefacts now use the neutral `/Users/<user>` placeholder; 0 real usernames remain at `HEAD`. Adopt a `mailmap`/noreply address for future commits. |
| **A3** | `cargo`, `rustc`, `rustup` are absent from the audit environment, so `cargo metadata` was **not** executed. | Licence conclusions rest on `Cargo.lock`, `deny.toml` and CI; re-run `cargo metadata` + `cargo deny check licenses` in a Rust-equipped environment to close the gap. |
| **A4** | 2 blobs > 1 MB (≈3 MB each) of renderer profiling JSON. | Acceptable; move to a release artefact or LFS if clone size matters. |
| **A5** | 39/100 recent workflow runs failed; latest on `feat/stage-l1-desktop-app-shell` (`d2ac477`). | Triage the L1 branch failures before merging PR #16. |
| **A6** | `actions/permissions` → `401` unauthenticated; billing/plan state unconfirmed. | Verify with an authenticated token; Actions quota is a known project blocker. |

---

## 6. Remediation Checklist

**Blockers — complete before treating the repository as intentionally public**

- [ ] **B1** Enable rulesets on `main` and `develop`; enable Secret Scanning, Push
      Protection and CodeQL; confirm Actions billing.
- [x] **B2** Commit `LICENSE-MIT` + `LICENSE-APACHE`; finalise `NOTICE` — done on
      `docs/license-and-public-hygiene`.
- [ ] **B3** Fix the `knowledge/` link target in `docs/research/00-executive-summary.md`
      or in `benchmarks/check.py`; get `python3 benchmarks/check.py` to exit `0`
      (in flight in **PR #15**).

**Advisories — accept explicitly or schedule**

- [ ] **A1** Decide on historical `knowledge/` notes.
- [x] **A2** Redact `/Users/<user>` from the two benchmark artefacts — done; adopt a
      noreply email for future commits.
- [ ] **A3** Run `cargo metadata` + `cargo deny check licenses` where Rust is installed.
- [ ] **A4** Optionally relocate the two >1 MB profiling JSON files.
- [ ] **A5** Triage failing Actions runs on `feat/stage-l1-desktop-app-shell`.
- [ ] **A6** Confirm Actions permissions/billing with an authenticated call.

---

## 7. Audit Limitations

1. **Repository already public** — visibility was neither changed nor verified against
   a pre-audit snapshot; the audit observes the current public state.
2. **No GitHub write/authenticated access in the audit environment** — `gh` is
   unusable (config directory permission denied) and git has no stored credentials,
   so branch-protection, Actions-permission and billing details are unauthorised
   (`401`) and were inferred from public endpoints only.
3. **No Rust toolchain** — `cargo metadata` was not executed; see A3.
4. **`docs/reports/` absent** — the disclosure-surface item in the brief has no
   target directory in this checkout.

---

_Generated deterministically by EVREN (`evren/deepseek-v4.1-flash`) from CLI output on 2026-12-13. No repository visibility, billing, or secret material was modified._
