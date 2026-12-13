# Stage K Report: B4 Tier-1 OS-Sandboxed Offline Reader Sanitizer & Unified Desktop Session CLI

## Executive Summary

Stage K delivers the **B4 Tier-1 Offline Reader / Document HTML Sanitizer** running strictly inside the 3/3 Tier-1 OS-sandboxed `rb-parser-worker` binary (macOS Seatbelt, Linux seccomp-bpf/Landlock, Windows ephemeral zero-capability AppContainer + Job Object), exposes it through the fail-closed `rb_sanitize_reader` MCP tool and `rb-cli reader-sanitize`, and wires `rb-cli desktop-session` to the unified `DesktopBrowserRuntime` coordinator — all with **zero new external crates** (`Cargo.lock` remains at 179 audited crates, zero GPL/AGPL-only dependencies).

## B4 Security Architecture (`rb-parser-worker::reader`)

1. **Mandatory 3/3 OS Kernel Sandbox with Live Runtime Proof (Zero In-Process Fallback)**:
   - Production callers (`run_sandboxed_reader_sanitize`, `McpServer::rb_sanitize_reader`, `rb-cli reader-sanitize`) fail closed if the sibling `rb-parser-worker` binary is missing, reject oversized serialized requests (`> 5 MiB`) BEFORE launching the worker, enforce bounded wall-clock timeout (`5s`), reserve `5 MiB` stdout headroom above the `2 MiB` sanitized HTML cap for JSON escaping + metadata, and fail closed if the worker does not confirm active kernel isolation.
   - `policy_proof.os_sandbox` is **live-verified inside the worker process** (never a compile-time target label):
     - **Linux**: populated from the live in-process `enter_linux_worker_sandbox()` installation (`seccomp-bpf` + optional Landlock).
     - **macOS**: verified via live kernel denials (`ErrorKind::PermissionDenied`, covering `EPERM`/`EACCES`, on both `/etc/passwd` open and `127.0.0.1:0` bind); returns `None` when invoked directly outside `sandbox-exec`.
     - **Windows**: verified via `OpenProcessToken` + `GetTokenInformation(TokenIsAppContainer)`; returns `None` when invoked directly outside an AppContainer.
2. **Namespace-Aware HTML5 Tokenization & Subtree Isolation**:
   - Uses `html5ever` with `TokenSinkResult::RawData` (`ScriptData`, `Rawtext`, `Rcdata`) and `TokenSinkResult::Plaintext` applied **only in HTML namespace** (never inside foreign `<svg>` / `<math>` subtrees).
   - Non-void HTML elements (`<form/>`, `<template/>`, `<script/>`) never self-close per WHATWG HTML5 rules, while XML self-closing syntax IS honored inside foreign `<svg>` / `<math>` content so `<svg><style/>...</svg>` never swallows following prose.
   - `<noscript>` subtrees are unconditionally dropped in B4 offline reader mode as conservative defense-in-depth against JS-enabled vs JS-disabled parser mXSS divergence.
3. **Zero Active Content, Zero Inline CSS, Zero Automatic Subresources**:
   - Strict static allowlist of non-rawtext prose/typography tags (`article`, `section`, `h1`–`h6`, `p`, `blockquote`, `pre`, `ul`/`ol`/`li`, `table`/`tr`/`th`/`td`, `a`, inline formatting, and void `br`/`hr`/`wbr`).
   - Completely drops forbidden subtrees (`script`, `style`, `noscript`, `iframe`, `svg`, `math`, `template`, `object`, `form`, `canvas`, `audio`, `video`, `picture`, etc.) and void resource tags (`img`, `link`, `meta`, `base`, `embed`, `input`, `source`, `track`).
   - Strict per-tag attribute allowlist strips all `on*`, `style`, `id`, `class`, `src`, `srcset`, `data-*`, and `target`. URL attributes (`a[href]`, `blockquote[cite]`, `q[cite]`) are validated via `NetworkPolicy::validate_url_syntax`, checked against `MAX_URL_ATTR_BYTES` (`2,048`) **after** WHATWG canonicalization/percent-encoding, escaped **without truncation**, and forced to `rel="noopener noreferrer"` on links.
   - `MAX_READER_LINKS` (`2,000`) is enforced on total emitted `<a href>` attributes (both distinct and repeated URLs) so both emitted hyperlinks and the deduplicated `links` inventory are strictly bounded.
4. **Synchronized Depth, Strict LIFO Balancing, CR Normalization & Incremental Budgets**:
   - `open_stack` and `emitted_stack` are strictly synchronized (closing any stripped ancestor unwinds nested allowed descendants in LIFO order) with independent `MAX_READER_DEPTH` (`64`) checks on both stacks.
   - CR/CRLF (`\r`, `\r\n`) is normalized to `\n`, guaranteeing strict pure-HTML idempotence (`sanitize(sanitize(x)) == sanitize(x)`).
   - Hard quotas cover input (`4 MiB`), output (`2 MiB`, catching entity expansion amplification), nodes (`50,000`), per-tag/total attributes (`64` / `100,000`), depth (`64`), links (`2,000`), and incremental character budgets for `title` and `plain_text_preview`.

## Unified Desktop Session CLI (`rb-cli desktop-session`)

- Wires `DesktopBrowserRuntime::boot_human_session` + `shutdown_cleanly` into `rb-cli desktop-session <profiles_root> <profile_name> [--os-key] [--safe-mode]`.
- Uses stable redacted error categories (never echoing raw unknown flags, invalid profile identifiers, or raw storage errors), enforces `ProfileKind::Human` + exclusive `ActiveSessionLease` + 3-crash `SafeModeLazyRestore`, fails closed on authenticated store tampering while preserving dirty-exit crash semantics, and prints a redacted runtime JSON snapshot only after clean shutdown.

## Verification Coverage (Executed on CI Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest`)

- `rb_parser_worker::reader::tests`: adversarial XSS/mXSS/rawtext/foreign-namespace/CSS/subresource/SSRF suite, `<form/>`/`<template/>`/`<svg><style/>` semantics, nested same-named tag preservation (`<div><div><div>x</div>tail</div></div>`), CR normalization, pure-HTML & escaped-`<title>` idempotence, misnested stripped-ancestor unwinding, post-canonical URL length rejection, distinct & repeated link-quota enforcement, and depth/per-tag/aggregate-attribute/output-amplification quotas.
- `rb_mcp_server::tests::mcp_fails_closed_when_worker_missing_and_blocks_ssrf`: verifies `rb_sanitize_reader` fails closed when `worker_bin` is `None`.
- `crates/rb-agent-daemon/tests/b1_security_suite.rs`: executes `run_sandboxed_reader_sanitize` and `McpServer::serve_stdio` `rb_sanitize_reader` inside the live OS kernel sandbox on macOS Seatbelt, Linux seccomp-bpf, and Windows AppContainer.
- `crates/rb-cli/tests/reader_and_session_cli.rs`: end-to-end CLI & worker tests for `rb-cli reader-sanitize` (live OS sandbox, SSRF URL rejection, oversized & invalid-UTF-8 rejection, Unix symlink/FIFO & Windows reparse-point rejection, negative direct-worker `os_sandbox: null` check on macOS/Windows) and `rb-cli desktop-session` (normal boot + clean shutdown, `--safe-mode`, redacted error output, tampered authenticated store fail-closed).
