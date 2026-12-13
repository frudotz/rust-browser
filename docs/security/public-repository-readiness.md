# Public Repository Readiness Audit

- **Date:** 2026-12-13
- **Repository:** `https://github.com/frudotz/rust-browser` (currently **`private`** — visibility NOT changed by agent)
- **Branches Audited:** `main`, `develop`, `research/phase-0`, `feat/phase1-core-agent` (`12` branch-reachable commits, `319` reachable blobs audited as of `939eaf5`)
- **Final Verdict:** **`CONDITIONAL PUBLIC READY`**

---

## 1. Executive Summary

Automated and independent Codex inspection of all reachable Git blobs (`319` blobs across `12` branch-reachable commits), commit metadata, workflows, provenance files, and security invariants found **zero leaked API keys, tokens, private keys, or credentials** in the repository history. However, **four concrete conditions** must be reviewed or accepted by the repository owner before flipping visibility from `private` to `public`.

---

## 2. Audit Matrix

| Audit Area | Status | Evidence & Findings |
|---|---|---|
| **1. Secrets, API Keys & Credentials** | **PASS** | Regex scan across all `12` reachable commits (`319` blobs) found `0` GitHub PATs (`gh*_`), `0` OpenAI/Anthropic keys (`sk-*`), `0` AWS keys (`AKIA*`), `0` Google API keys (`AIza*`), and `0` PEM private keys. No `.env` or signing keys exist in history. |
| **2. Obsidian Vault & Cache Exclusion** | **CONDITIONAL (P1)** | `.gitignore` cleanly excludes `knowledge/` and `.cache/` from HEAD (`0` tracked files). **Historical note:** `6` historical snapshots on `research/phase-0` prior to `73c8d63` contained earlier Markdown notes under `knowledge/` (zero secrets detected inside them). Because rewriting history requires explicit user approval, those historical notes remain reachable in Git history unless the owner accepts them or authorizes a history squash/filter. |
| **3. Commit Metadata & Local Machine Paths** | **CONDITIONAL (P2)** | Commits record local author/committer metadata (`frudotz <frudotz@mac.frudotz.net>`). Local filesystem paths (`/Users/<local-user>/...`) appear in `benchmarks/raw/queue-failed.txt` and `benchmarks/phase02/cef_seatbelt_negative.log`, and local hardware specs appear in `benchmarks/environment.txt`. No credentials exposed; owner should confirm comfort with exposing username/machine metadata. |
| **4. Open Source Licensing, Provenance & SBOM** | **CONDITIONAL (P3)** | `0` lines of `GPL-3.0-only` code from Orbit/Stanene are committed. Stage C workspace (`98` lockfile packages after audited crypto migration) has `0` GPL/AGPL-only dependencies. `SOURCE_PROVENANCE.md`, `THIRD_PARTY_LICENSES.md`, `NOTICE`, `deny.toml`, and `docs/research/sbom-phase03.json` are present. **Action needed before public release:** commit root `LICENSE` file(s) (`LICENSE-MIT` / `LICENSE-APACHE`) once owner confirms final licensing. |
| **5. Patent / Codec / DRM Distribution Rights** | **PASS (Pre-Release)** | No proprietary FFmpeg H.264/AAC or Widevine binaries are committed or published; public distribution of those remains explicitly blocked in [license-architecture.md](../research/license-architecture.md). |
| **6. Unclosed Security Blockers Disclosure** | **PASS (Zero Live Exposure)** | No public binary releases exist yet. All unclosed security boundaries (`B1 #2` untrusted external Chromium nav, `B1 #5` unmeasured browser signals, `B2` K2, `B3` E3, `B4` network Blitz, Alloy shim extensions) are explicitly **fail-closed / disabled** in code and documented transparently. |
| **7. Test Profiles & Accounts** | **PASS** | All benchmarks and tests use synthetic localhost fixtures and ephemeral temp profiles destroyed after execution; zero real user credentials or cookies exist. |
| **8. GitHub Actions & Workflow Security** | **PASS** | `.github/workflows/ci.yml` and `cef-watch.yml` pin every third-party Action to an immutable 40-char commit SHA, declare least-privilege `permissions: contents: read`, use zero `pull_request_target`, zero secrets, and zero self-hosted Mac mini runners. `.github/dependabot.yml` is configured. |
| **9. GitHub Plan Security Features** | **CONDITIONAL (P4)** | On the current free **private** repository plan, GitHub `security_and_analysis` (`secret_scanning`, `push_protection`, `codeql`) and private branch protection rulesets are unavailable (`security_and_analysis: null`). If flipped to **public**, immediately enable Branch Protection / Rulesets on `main` and `develop` (require CI + review), Secret Scanning, Push Protection, and CodeQL. |

---

## 3. Recommended Pre-Public Checklist (For Repository Owner)

1. Confirm whether historical `knowledge/` research notes prior to `73c8d63` and local metadata (`mac.frudotz.net`, `/Users/...` in two log files) are acceptable to keep in public Git history, OR authorize a clean squash/redaction before publishing.
2. Confirm final permissive root license files (`LICENSE-MIT` + `LICENSE-APACHE`) for the core workspace.
3. Flip repository visibility to `public` manually in GitHub Settings (never automated by agent), then immediately enable GitHub Rulesets on `main`/`develop`, Secret Scanning, Push Protection, and CodeQL.
