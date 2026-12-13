# Stage K Report: B4 Tier-1 OS-Sandboxed Offline Reader Sanitizer & Unified Desktop Session CLI

## Executive Summary

Stage K delivers the **B4 Tier-1 Offline Reader / Document HTML Sanitizer** running strictly inside the 3/3 Tier-1 OS-sandboxed `rb-parser-worker` binary (macOS Seatbelt, Linux seccomp-bpf/Landlock, Windows ephemeral zero-capability AppContainer + Job Object), exposes it through the fail-closed `rb_sanitize_reader` MCP tool and `rb-cli reader-sanitize`, and wires `rb-cli desktop-session` to the unified `DesktopBrowserRuntime` coordinator — all with **zero new external crates** (`Cargo.lock` remains at 179 audited crates, zero GPL/AGPL-only dependencies).

## B4 Security Architecture (`rb-parser-worker::reader`)

1. **Mandatory 3/3 OS Kernel Sandbox (Zero In-Process Fallback)**:
   - Production callers (`run_sandboxed_reader_sanitize`, `McpServer::rb_sanitize_reader`, `rb-cli reader-sanitize`) fail closed if the sibling `rb-parser-worker` binary is missing and execute `--reader-sanitize` strictly inside the active OS sandbox with bounded wall-clock timeout (`5s`), bounded stdin (`5 MiB`, rejecting oversized inputs rather than truncating), and bounded stdout (`2 MiB`).
   - `policy_proof.os_sandbox` is populated **only** by the live sandboxed worker binary (remains `None` for direct in-process unit helper calls).
2. **WHATWG HTML5 Tokenizer with Genuine Rawtext/Script/RCDATA State Transitions**:
   - Uses `html5ever` with `TokenSinkResult::RawData` (`ScriptData`, `Rawtext`, `Rcdata`) and `TokenSinkResult::Plaintext` for `<script>`, `<style>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<textarea>`, `<title>`, and `<plaintext>`, keeping stack tracking and tokenizer states synchronized even on self-closing rawtext tricks (`<script/>alert(1)</script>`).
3. **Zero Active Content, Zero Inline CSS, Zero Automatic Subresources**:
   - Strict static allowlist of non-rawtext prose/typography tags (`article`, `section`, `h1`–`h6`, `p`, `blockquote`, `pre`, `ul`/`ol`/`li`, `table`/`tr`/`th`/`td`, `a`, inline formatting, and void `br`/`hr`/`wbr`).
   - Completely drops forbidden subtrees (`script`, `style`, `noscript`, `iframe`, `svg`, `math`, `template`, `object`, `form`, `canvas`, `audio`, `video`, `picture`, etc.) and void resource tags (`img`, `link`, `meta`, `base`, `embed`, `input`, `source`, `track`).
   - Strict per-tag attribute allowlist strips all `on*`, `style`, `id`, `class`, `src`, `srcset`, `data-*`, and `target`. URL attributes (`a[href]`, `blockquote[cite]`, `q[cite]`) are validated via `NetworkPolicy::validate_url_syntax` (blocking `javascript:`, `vbscript:`, `data:`, `blob:`, `file:`, userinfo, loopback, RFC1918, and IMDS `169.254.169.254`), emitted in canonical serialized form, and force `rel="noopener noreferrer"` on links.
4. **Strict LIFO Balancing, Idempotence & Hard Quotas**:
   - Explicit `emitted_stack` closes misnested and EOF-unclosed tags in exact LIFO order, producing well-formed, strictly idempotent HTML (verified by re-sanitizing output and asserting identical HTML and canonical SHA-256).
   - Enforces hard limits on input (`4 MiB`), output (`2 MiB`, catching entity expansion amplification), nodes (`50,000`), nesting depth (`64`), and links (`2,000`).

## Unified Desktop Session CLI (`rb-cli desktop-session`)

- Wires `DesktopBrowserRuntime::boot_human_session` + `shutdown_cleanly` into `rb-cli desktop-session <profiles_root> <profile_name> [--os-key] [--safe-mode]`.
- Rejects unknown CLI flags with exit code 2, enforces `ProfileKind::Human` + exclusive `ActiveSessionLease` + 3-crash `SafeModeLazyRestore`, fails closed on any authenticated store integrity error, and prints a secret-redacted runtime status JSON snapshot.

## Verification Coverage (Executed on CI Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest`)

- `rb_parser_worker::reader::tests`: adversarial XSS/mXSS/rawtext/CSS/subresource/SSRF suite, `<script/>` rawtext synchronization, strict idempotence (`&` query param & `<title>` preservation), depth/source-URL/output-amplification quotas.
- `rb_mcp_server::tests::mcp_fails_closed_when_worker_missing_and_blocks_ssrf`: verifies `rb_sanitize_reader` fails closed when `worker_bin` is `None`.
- `crates/rb-agent-daemon/tests/b1_security_suite.rs`: executes `run_sandboxed_reader_sanitize` and `McpServer::serve_stdio` `rb_sanitize_reader` inside the live OS kernel sandbox on macOS Seatbelt, Linux seccomp-bpf, and Windows AppContainer.
- `crates/rb-cli/tests/reader_and_session_cli.rs`: end-to-end CLI tests for `rb-cli reader-sanitize` (live OS sandbox, SSRF URL rejection, extra-arg exit 2, symlink rejection) and `rb-cli desktop-session` (normal boot + clean shutdown, `--safe-mode`, unknown-flag exit 2).
