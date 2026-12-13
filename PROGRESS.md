# Project Progress Tracker

Centralized, public-safe status tracker for **rust-browser**. This file is the
single source of truth for stage progress, active work, CI/CRI/security gates,
blockers, provider routing and the next ready backlog.

> Scope note: this tracker intentionally excludes credentials, secrets,
> machine-local filesystem paths, private security findings, cache directories
> and Obsidian Vault contents.

---

## 1. Last Updated

**2026-12-13** (UTC)

---

## 2. Active Stage

**Stage L** — running in parallel worktrees:

| Sub-stage | Description | Branch |
| --- | --- | --- |
| **L1** | Desktop App Shell | `feat/stage-l1-desktop-app-shell` |
| **L2** | Agent Orchestration & Live Daemon/CDP Workflow | `feat/stage-l2-agent-orchestration-workflow` |
| **L3** | Cross-Platform CEF Renderer Sandbox Proof | `feat/stage-l3-cross-platform-cef-sandbox-proof` |

All three sub-stages are in flight concurrently.

---

## 3. Latest Checkpoint & Base Commit

- **Checkpoint:** `C19`
- **Base:** `develop` @ `75751e9`
- **Dependency audit:** 179 audited crates, with **zero** GPL/AGPL-only transitive
  dependencies in the permissive core.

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

---

## 5. Active Tasks & GitHub Issues

Status enum: `BACKLOG`, `READY`, `IN PROGRESS`, `REVIEW`, `BLOCKED`, `DONE`.

| Issue | Status | Stage | Title | Branch | Provider |
| --- | --- | --- | --- | --- | --- |
| #12 | `IN PROGRESS` | L1 | Interactive GPUI 0.3 + CEF 158 Desktop App Shell | `feat/stage-l1-desktop-app-shell` | Antigravity Claude Opus 5.5 |
| #13 | `IN PROGRESS` | L2 | Agent Orchestration & Live Daemon/CDP Workflow | `feat/stage-l2-agent-orchestration-workflow` | Antigravity Claude Sonnet 5.5 |
| #14 | `IN PROGRESS` | L3 | Cross-Platform CEF Renderer Sandbox Proof (Linux & Windows) | `feat/stage-l3-cross-platform-cef-sandbox-proof` | Antigravity Claude Opus 5.5 |

---

## 6. CI, CRI & Security Gates Status

### CI Matrix

All passing on `develop@75751e9`:

- `ubuntu-latest`
- `macos-latest`
- `windows-latest`
- `Lint, Contract, License & Secret Scan`

### Security Gates

| Gate | Status | Notes |
| --- | --- | --- |
| `b1_network_ssrf_closed` | **VERIFIED** | SSRF surface closed |
| `b1_eviction_signals_closed` | **VERIFIED** | Eviction signals covered |
| `zero_alloy_permission_broadening` | **VERIFIED** | No permission broadening |
| `zero_gpl_in_permissive_core` | **VERIFIED** | 179 crates audited |
| `profile_isolation_verified` | **VERIFIED** | 3/3 OS sandboxes, 3/3 OS keystores, 3/3 daemon IPC |
| `seatbelt_sandbox_100pct` | **OPEN / `false`** | macOS verified 4/4 renderers; Linux & Windows live CEF renderer sandbox proofs tracked in Stage L3 / Issue #14 |

### Verified Targets

- **CRI > 90/100** plus per-dimension and P0 floors.
- **RAM savings:** 50% daily target and 70% advanced research target.
- **AI token efficiency** verified.

---

## 7. Open Blockers

- **Linux & Windows live CEF 158 renderer sandbox verification**
  (`seatbelt_sandbox_100pct` gate). Actively tracked in **Stage L3 / Issue #14**.

---

## 8. Quota-Aware Provider Routing

_Last verified: 2026-12-13_

| Provider / Models | Role | Quota (baseline) |
| --- | --- | --- |
| **Antigravity Claude** (`claude-opus-5-5`, `claude-sonnet-5-5`) | Primary development | 100% 5h / 100% weekly |
| **Codex** (`gpt-6.3-astra`) | Critical engineering, security, independent reviews | 79% 5h / 49% weekly |
| **Antigravity Gemini** (`gemini-4-neon`) | Selective architecture & lightweight coordination | 72% 5h / 12% weekly (conserved) |
| **EVREN** (`evren/deepseek-v4.1-flash`) | Docs, GitHub progress tracking, Obsidian sync | — |

**Disabled:** Claude Code CLI, GitHub Copilot, local models.

---

## 9. Next Ready Backlog (Stage M+ — Auto-prioritized)

| Status | Item |
| --- | --- |
| `READY` | End-to-end GPUI desktop UX polish & extension store quarantine flow |
| `BACKLOG` | Adaptive engine memory/RAM benchmark harness (50% daily / 70% research target validation) |
| `BACKLOG` | Packaged release artifacts & signed updater live end-to-end rollout test |

---

_Maintained by EVREN (`evren/deepseek-v4.1-flash`) — docs & progress tracking._
