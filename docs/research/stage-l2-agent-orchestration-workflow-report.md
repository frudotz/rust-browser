# Stage L2 — Agent Orchestration & Live Daemon/CDP Workflow Integration

Issue: #13. Scope: wire `rb-agent-daemon`, `rb-net-proxy`, OS-sandboxed `rb-parser-worker`
(Tier 0 semantic parse + B4 offline reader sanitize), `rb-cdp`, `rb-mcp-server` and `rb-cli` into one
end-to-end `ProfileKind::Ephemeral` agent browsing workflow on Linux, macOS and Windows.

## 1. Architecture

```
rb-cli agent-workflow  --(0600 UDS / Protected Named Pipe, bearer token from verified private file)--> rb-agent-daemon
   1 session.create {Ephemeral}                         DaemonState (auth, profiles, governor, policies, audit)
   2 workflow.inspect_page {session_id,url,html,action}   `- workflow::AgentWorkflowOrchestrator
   3 governor.evaluate                                         ProfileGate > UrlPolicy > ActionPolicy > SandboxGate
   4 session.close (always, even after failure)                > SessionCreate > ProxyStart > ProxySelfCheck
                                                               > ParseSemantic > ReaderSanitize > SessionClose
rb-mcp-server: rb_agent_workflow_status (read-only)             (+ LiveBrowse via rb-cdp, optional)
```

### New daemon RPCs (bearer-token + capability scoped, all `AuditMethod`-enumerated)

| Method | Declared capability | Notes |
|---|---|---|
| `reader.sanitize` | `ParseSemantic` | `run_sandboxed_reader_sanitize`; `worker_bin == None` fails closed, no in-process fallback |
| `workflow.inspect_page` | `ParseSemantic` (+ `SessionManage` verified in-handler) | composite workflow; least privilege via `AuthContext::has_capability` |
| `workflow.status` | `GovernorRead` | worker availability, active OS sandbox name, recent enum-only steps |

Responses are bounded to the 1 MiB IPC frame (`bounded_ipc_value`); the workflow report additionally
caps markdown (64 KiB), sanitized HTML (256 KiB, otherwise omitted with its digest), refs (128) and links (64).

## 2. Security invariants (none weakened)

- **Human profile isolation**: `ProfileGate` accepts only `Ephemeral`; `Human` is `HumanProfileForbidden`,
  `Agent` is `PolicyRejected`. `rb-cdp` independently refuses `Human`.
- **RAII Ephemeral cleanup**: `WorkflowSession` destroys an owned profile directory on `close()`, on
  any error path, and on `Drop`; `DaemonState::drop` still destroys daemon-managed sessions. A session
  adopted from `session.create` is never destroyed by the workflow (its creator closes it).
- **Per-session authenticated proxy**: loopback-only `rb-net-proxy` with CSPRNG credentials. A live
  self-check proves unauthenticated `CONNECT` gets 407 and IMDS / RFC1918 / loopback / `[::1]` get 403
  (fail closed otherwise). Credentials are only used to build the probe (zeroized after use) and are
  never returned, audited or placed in errors.
- **Policy gates**: `NetworkPolicy::validate_url_syntax` (schemes, userinfo, literal private/IMDS IPs,
  local hostnames), then `ExternalAuthPolicy` for `ReadSemanticPage` plus the requested action;
  `SubmitForm`, `DownloadFile`, `ClipboardWrite`, `AccessHumanProfile` and unknown actions are rejected.
- **Mandatory OS sandbox**: both extractions run only in the sandboxed worker; the reader result must
  carry a non-empty live `policy_proof.os_sandbox`. The sandbox gate runs before any session
  directory is created.
- **Audit hygiene**: `WorkflowAuditEntry` is `{run, seq, step, ok, reason}` enums only, ring-bounded at
  1024; URLs are exposed only in sanitized form (query/fragment/userinfo stripped).
- **Live CDP coordinator** (`live_browse`): Unix private FD 3/4 pipe (`--remote-debugging-pipe`, no TCP
  debugging port), mandatory proxy + `Fetch.requestPaused` policy, ends with `probe_live_tab_state`;
  the report exposes `eviction_safe` / `protection_reason` from the dual-layer `TabLiveProbe`. On Windows
  `CdpPipeClient::launch` still fails closed (tracked separately).

## 3. Tests

`crates/rb-agent-daemon/tests/l2_agent_workflow.rs` (Unix UDS + Windows Protected Named Pipe harness):
Human/Agent refusal, 12 SSRF/dangerous URLs x 3 RPCs, high-risk actions, missing `SessionManage`,
missing worker (parse, reader, workflow) fail-closed, live OS-sandboxed end-to-end flow with digest
recomputation, adopted vs. owned session lifecycle, secret-leak scan over responses + both audit logs,
destroy on close/drop/error/daemon-drop, audit ring bound, plus an opt-in live Chromium test
(`RB_L2_CHROME=<chrome binary>`, Unix only; not run in CI to avoid sandbox flakiness on hosted runners).

`crates/rb-cli/tests/agent_workflow_cli.rs`: the CLI against a real daemon endpoint — live success path,
Human/SSRF/action rejection with guaranteed session destruction, missing worker, loose token file,
unknown flags, and no token/query-secret/proxy-auth material in stdout/stderr.

## 4. Dependencies & licensing

No new external crates: `rb-agent-daemon` gains only the workspace-internal path dependencies
`rb-cdp` (promoted from dev-dependency) and `rb-net-proxy`. `Cargo.lock` changes by one internal edge.

## 5. Known limitations / follow-ups

- Windows live Chromium launch (private pipe) remains unimplemented in `rb-cdp`.
- `workflow.inspect_page` takes caller-supplied HTML (IPC frame <= 1 MiB); proxied fetching is
  exercised by `live_browse` rather than the daemon RPC.
- DNS-pinned resolution is enforced by the proxy/CDP layer; RPC URL validation is syntax + literal-IP only.
