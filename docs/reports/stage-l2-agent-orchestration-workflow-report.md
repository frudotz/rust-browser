# Stage L2: Agent orchestration workflow

## Implemented scope

The daemon now exposes authenticated `reader.sanitize` and `workflow.run` RPC methods over the existing local Unix socket and protected Windows named-pipe transports. Both methods require their own IPC capabilities and use the existing bounded framing, peer-identity checks, bearer-token authentication, and fail-closed worker launch path.

`workflow.run` validates the target URL against the default network policy, rejects non-ephemeral profile kinds and caller-supplied profile paths, creates an isolated ephemeral profile, then either fetches HTTPS through the authenticated `rb-net-proxy` or processes supplied bounded HTML. The proxy pins and checks resolved destinations; the system HTTPS client is run with a hard 4 MiB response cap, a 15-second timeout, and HTTPS-only redirects. Missing client binaries fail closed. Semantic extraction and B4 reader sanitization run in separate OS-sandboxed parser-worker invocations, and both results require live worker sandbox proof. A cleanup guard removes the profile on success and error. The result reports `pipe` only after the hardened CDP adapter verifies the committed main frame and a policy-approved final URL; workflows without a registered CDP session report `tier0_only`. Redacted audit categories and byte-count metrics remain bounded; the compression ratio is `(semantic JSON bytes + sanitized reader HTML bytes) / raw HTML bytes`.

CDP is available only through a daemon-owned session registered against the exact reserved ephemeral `ProfileHandle`. Callers can supply only its opaque session ID; socket paths, TCP/HTTP endpoints, and extra browser arguments are rejected. The session must be launched by the hardened `rb-cdp` adapter with its private pipe transport and mandatory local enforcement proxy, and the request additionally requires `Capability::CdpNavigate`. The adapter verifies the committed frame and policy-checks the final evaluated URL before the workflow can report `pipe`.

The parser worker now includes a live OS-sandbox proof in semantic results, and the sandbox runner rejects semantic output without that proof. The MCP server exposes `rb_workflow_run` with stable error categories. The CLI supports authenticated daemon execution and `--ephemeral-local`, which starts a one-request daemon endpoint and still executes through authenticated local IPC.

## Security properties

- The workflow cannot attach to a caller-selected endpoint or a Human profile. CDP navigation requires both `WorkflowRun` and `CdpNavigate`, uses the exact reserved ephemeral profile through the hardened private-pipe adapter and local proxy, and is reported as `pipe` only after committed-frame and final-URL verification.
- URL syntax and scheme policy is checked before work starts. Remote fetches use a per-run authenticated local proxy with default policy and no loopback allowlist; curl environment and user config are disabled, and proxy credentials travel only over its standard input.
- CDP exchanges enforce absolute deadlines, NUL framing, and cumulative frame/byte budgets. Unix IPC frame reads also use an absolute deadline; workflow and reader work are admitted through bounded daemon capacity, and successful responses are size-checked before success auditing.
- HTML is capped at 4 MiB before worker invocation. Semantic extraction and reader sanitization both run through the OS-sandboxed worker runners; missing or absent sandbox proof fails closed.
- The workflow profile root is separate from the daemon's ordinary profiles namespace, and the request cannot select a profile path.
- Redirected fetches return the validated effective URL for parser attribution; its logged form is redacted. Audit events contain only fixed stages, allow/deny state, and fixed categories; they do not contain URLs, HTML, bearer tokens, or secrets.

## Verification evidence

The Stage L2 integration tests exercise authenticated IPC, reject invalid bearer tokens and caller-selected endpoints, check live sandbox proofs and XSS stripping, validate semantic output and metrics, check deterministic profile cleanup, and reject SSRF/scheme/Human-profile/oversized requests. CDP unit tests use a mocked pipe exchange to cover NUL framing, protocol errors, frame and time budgets, and disallowed final URLs; this is mocked protocol coverage, not a live-browser CDP run. The test-only fetch fixture exercises bounded fixture data and verifies loopback, metadata-address, and `file://` requests remain fail-closed under default policy. It does not represent a live external HTTPS redirect run. MCP and CLI tests cover the tool round trip and the one-shot authenticated IPC path.

## Open follow-ups

- CDP pipe attachment is currently implemented for Unix IPC transports; Windows named-pipe parity remains an integration follow-up.
- The existing IPC frame cap is smaller than the workflow's 4 MiB HTML cap. Caller-supplied HTML larger than the frame limit is rejected before `workflow.run`; daemon-fetched HTML can use the full 4 MiB bound. Increasing the global pre-authentication allocation bound requires a separate resource-budget review.
- Collect Windows/macOS/Linux CI evidence for the end-to-end real HTTPS fetch and parser pipeline, including live HTTPS redirect behavior.
