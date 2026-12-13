# Stage L2: Agent orchestration workflow

## Implemented scope

The daemon now exposes authenticated `reader.sanitize` and `workflow.run` RPC methods over the existing local Unix socket and protected Windows named-pipe transports. Both methods require their own IPC capabilities and use the existing bounded framing, peer-identity checks, bearer-token authentication, and fail-closed worker launch path.

`workflow.run` validates the target URL against the default network policy, rejects non-ephemeral profile kinds and caller-supplied profile paths, creates an isolated ephemeral profile, then either fetches HTTPS through the authenticated `rb-net-proxy` or processes supplied bounded HTML. The proxy pins and checks resolved destinations; the system HTTPS client is run with a hard 4 MiB response cap, a 15-second timeout, and HTTPS-only redirects. Missing client binaries fail closed. Semantic extraction and B4 reader sanitization run in separate OS-sandboxed parser-worker invocations, and both results require live worker sandbox proof. A cleanup guard removes the profile on success and error. The result reports `pipe` only after a verified IPC CDP frame exchange, or `tier0_only` when no CDP pipe is attached. Redacted audit categories and byte-count metrics remain bounded; the compression ratio is `(semantic JSON bytes + sanitized reader HTML bytes) / raw HTML bytes`.

An attached CDP pipe is an explicit RPC attachment with an `pipe` transport and an IPC socket endpoint confined to the daemon runtime's `cdp-pipes` directory. The workflow performs typed NUL-framed `rb-cdp` commands to enumerate and attach to the page target, navigate, and evaluate a DOM location response. TCP URLs, `tcp://` endpoints, `http://`/`https://` pipe endpoints, and `--remote-debugging-port` text fail closed. The implementation never launches Chromium with a TCP remote-debugging port.

The parser worker now includes a live OS-sandbox proof in semantic results, and the sandbox runner rejects semantic output without that proof. The MCP server exposes `rb_workflow_run` with stable error categories. The CLI supports authenticated daemon execution and `--ephemeral-local`, which starts a one-request daemon endpoint and still executes through authenticated local IPC.

## Security properties

- The workflow never launches Chromium with a TCP debugging port. `cdp_mode` is `pipe` only after a verified typed pipe exchange and otherwise `tier0_only`; the existing CDP adapter continues to use its private pipe transport.
- URL syntax and scheme policy is checked before work starts. Remote fetches use a per-run authenticated local proxy with default policy and no loopback allowlist; curl environment and user config are disabled, and proxy credentials travel only over its standard input.
- HTML is capped at 4 MiB before worker invocation. Semantic extraction and reader sanitization both run through the OS-sandboxed worker runners; missing or absent sandbox proof fails closed.
- The workflow profile root is separate from the daemon's ordinary profiles namespace, and the request cannot select a profile path.
- Audit events contain only fixed stages, allow/deny state, and fixed categories; they do not contain URLs, HTML, bearer tokens, or secrets.

## Verification evidence

The Stage L2 integration test exercises authenticated IPC, rejects an invalid bearer token, invokes both new RPC methods, checks live sandbox proofs and XSS stripping, validates semantic output and metrics, checks deterministic profile cleanup, and rejects SSRF/scheme/Human-profile/oversized requests. A separate Unix IPC mock CDP responder verifies both `tier0_only` and `pipe` workflows and rejects TCP/CDP-port endpoint forms. The net-proxy fixture test exercises bounded success and verifies loopback, metadata-address, and `file://` requests remain fail-closed under default policy. MCP and CLI tests cover the tool round trip and the one-shot authenticated IPC path.

## Open follow-ups

- CDP pipe attachment is currently implemented for Unix IPC transports; Windows named-pipe parity remains an integration follow-up.
- The existing IPC frame cap is smaller than the workflow's 4 MiB HTML cap. Caller-supplied HTML larger than the frame limit is rejected before `workflow.run`; daemon-fetched HTML can use the full 4 MiB bound. Increasing the global pre-authentication allocation bound requires a separate resource-budget review.
- Collect Windows/macOS/Linux CI evidence for the end-to-end real HTTPS fetch and parser pipeline.
