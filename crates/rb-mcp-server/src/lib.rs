//! Model-agnostic MCP (Model Context Protocol) JSON-RPC 2.0 stdio server (B1 hardened per Codex #1, #9, #12).
//!
//! Zero cloud AI provider dependency; enforces:
//! - Mandatory OS-sandboxed `rb-parser-worker` binary (NO in-process fallback!)
//! - Bounded MCP line length (`MAX_MCP_LINE_BYTES = 2 MiB`)
//! - Explicit distinction between syntax-only URL checks and DNS/network enforcement

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use rb_core::SecurityInvariants;
use rb_core::crypto::SecretToken;
use rb_core::net_policy::{NetworkPolicy, canonical_host};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_core::profile::{ProfileKind, ProfileManager};
use rb_governor::{GovernorConfig, MemoryPressure, ResourceGovernor, TrackedTab};
use rb_net_proxy::fetch::{FetchError, MAX_AGENT_FETCH_TIMEOUT, fetch_html_via_proxy};
use rb_parser_worker::MAX_INPUT_BYTES;
use rb_parser_worker::ParseRequest;
use rb_parser_worker::reader::ReaderSanitizeRequest;
use rb_parser_worker::sandbox::{run_sandboxed_parse, run_sandboxed_reader_sanitize};
use serde_json::{Value, json};

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

struct TemporaryWorkflowRuntime {
    path: PathBuf,
    active: bool,
}

impl TemporaryWorkflowRuntime {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            active: false,
        }
    }

    fn arm(&mut self) {
        self.active = true;
    }
}

impl Drop for TemporaryWorkflowRuntime {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

pub struct McpServer {
    pub governor: ResourceGovernor,
    pub net_policy: NetworkPolicy,
    pub auth_policy: ExternalAuthPolicy,
    pub worker_bin: Option<PathBuf>,
}

impl Default for McpServer {
    fn default() -> Self {
        Self {
            governor: ResourceGovernor::new(GovernorConfig::default()),
            net_policy: NetworkPolicy::default(),
            auth_policy: ExternalAuthPolicy::default(),
            worker_bin: None,
        }
    }
}

impl McpServer {
    pub fn tool_definitions() -> Value {
        json!([
            {
                "name": "rb_parse_semantic",
                "description": "Parse HTML in a mandatory OS-sandboxed Tier 0 worker into compact Markdown + @eN refs + canonical SHA-256 delta hash.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "html": { "type": "string" },
                        "previous_hash": { "type": "string" }
                    },
                    "required": ["url", "html"]
                }
            },
            {
                "name": "rb_sanitize_reader",
                "description": "Sanitize untrusted HTML in a mandatory OS-sandboxed B4 Tier-1 offline reader worker (zero network, zero JS, zero inline CSS, zero subresources).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "html": { "type": "string" }
                    },
                    "required": ["url", "html"]
                }
            },
            {
                "name": "rb_workflow_run",
                "description": "Run bounded semantic extraction and B4 reader sanitization in mandatory OS-sandboxed workers using an isolated ephemeral profile.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_url": { "type": "string" },
                        "html": { "type": "string" },
                        "profile_kind": { "type": "string", "enum": ["Ephemeral"] },
                        "profile_path": { "type": "string" },
                        "previous_hash": { "type": "string" }
                    },
                    "required": ["target_url"]
                }
            },
            {
                "name": "rb_validate_url_syntax",
                "description": "Check URL syntax, scheme, userinfo, literal IP SSRF rules, and host policy (syntax & policy only; does NOT perform DNS lookup).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "url": { "type": "string" } },
                    "required": ["url"]
                }
            },
            {
                "name": "rb_governor_evaluate",
                "description": "Evaluate tracked tabs with tri-state fail-closed B1 protection (Active and Unknown signals are never evicted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pressure": { "type": "string", "enum": ["Normal", "Warn", "Critical"] },
                        "tabs": { "type": "array" }
                    },
                    "required": ["tabs"]
                }
            },
            {
                "name": "rb_security_invariants",
                "description": "Return active hard-coded security invariants (K2=OFF, E3=OFF, Alloy shim=OFF, network Blitz=OFF, TCP CDP=OFF).",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ])
    }

    pub fn handle_message(&self, msg: &Value) -> Option<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();

        if id.is_none() || method == "notifications/initialized" {
            return None;
        }
        let id = id.unwrap();

        match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "rust-browser-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })),
            "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": Self::tool_definitions() }
            })),
            "tools/call" => {
                let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let (is_error, body) = self.dispatch_tool(name, &args);
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": is_error,
                        "content": [{ "type": "text", "text": body.to_string() }]
                    }
                }))
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            })),
        }
    }

    fn dispatch_tool(&self, name: &str, args: &Value) -> (bool, Value) {
        match name {
            "rb_security_invariants" => (
                false,
                serde_json::to_value(SecurityInvariants::default()).unwrap(),
            ),
            "rb_validate_url_syntax" => {
                let Some(url_s) = args.get("url").and_then(Value::as_str) else {
                    return (true, json!({ "error": "missing `url`" }));
                };
                match self.net_policy.validate_url_syntax(url_s) {
                    Ok(u) => {
                        let host = canonical_host(u.host_str().unwrap_or(""));
                        let verdict = self
                            .auth_policy
                            .evaluate(&AgentAction::ReadSemanticPage { host: host.clone() });
                        (
                            !matches!(verdict, PolicyVerdict::Allow),
                            json!({
                                "check_scope": "syntax_and_policy_only_no_dns",
                                "url_sanitized": self.net_policy.sanitize_url_for_log(url_s),
                                "host": host,
                                "verdict": verdict
                            }),
                        )
                    }
                    Err(e) => (true, json!({ "error": e.to_string() })),
                }
            }
            "rb_parse_semantic" => {
                // Fail-closed: NEVER fall back to unsandboxed in-process parsing!
                let Some(ref bin) = self.worker_bin else {
                    return (
                        true,
                        json!({ "error": "sandboxed parser worker unavailable (fail-closed)" }),
                    );
                };
                let (Some(url_s), Some(html)) = (
                    args.get("url").and_then(Value::as_str),
                    args.get("html").and_then(Value::as_str),
                ) else {
                    return (true, json!({ "error": "missing `url` or `html`" }));
                };
                if let Err(e) = self.net_policy.validate_url_syntax(url_s) {
                    return (
                        true,
                        json!({ "error": format!("URL policy rejected: {e}") }),
                    );
                }
                let req = ParseRequest {
                    url: self.net_policy.sanitize_url_for_log(url_s),
                    html: html.to_string(),
                    previous_hash: args
                        .get("previous_hash")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                };
                match run_sandboxed_parse(bin, &req) {
                    Ok(doc) => (false, serde_json::to_value(doc).unwrap()),
                    Err(e) => (true, json!({ "error": e.to_string() })),
                }
            }
            "rb_sanitize_reader" => {
                // B4 fail-closed: NEVER fall back to unsandboxed in-process HTML sanitization!
                let Some(ref bin) = self.worker_bin else {
                    return (
                        true,
                        json!({ "error": "sandboxed reader worker unavailable (fail-closed)" }),
                    );
                };
                let (Some(url_s), Some(html)) = (
                    args.get("url").and_then(Value::as_str),
                    args.get("html").and_then(Value::as_str),
                ) else {
                    return (true, json!({ "error": "missing `url` or `html`" }));
                };
                if let Err(e) = self.net_policy.validate_url_syntax(url_s) {
                    return (
                        true,
                        json!({ "error": format!("URL policy rejected: {e}") }),
                    );
                }
                let req = ReaderSanitizeRequest {
                    url: self.net_policy.sanitize_url_for_log(url_s),
                    html: html.to_string(),
                };
                match run_sandboxed_reader_sanitize(bin, &req) {
                    Ok(doc) => (false, serde_json::to_value(doc).unwrap()),
                    Err(e) => (true, json!({ "error": e.to_string() })),
                }
            }
            "rb_workflow_run" => self.dispatch_workflow(args),
            "rb_governor_evaluate" => {
                let pressure = match args.get("pressure").and_then(Value::as_str) {
                    Some("Warn") => MemoryPressure::Warn,
                    Some("Critical") => MemoryPressure::Critical,
                    _ => MemoryPressure::Normal,
                };
                let tabs: Vec<TrackedTab> = match args
                    .get("tabs")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                {
                    Some(t) => t,
                    None => return (true, json!({ "error": "invalid `tabs` payload" })),
                };
                let plan = self.governor.evaluate(&tabs, pressure);
                (false, serde_json::to_value(plan).unwrap())
            }

            _ => (true, json!({ "error": format!("unknown tool `{name}`") })),
        }
    }

    fn dispatch_workflow(&self, args: &Value) -> (bool, Value) {
        let Some(url) = args.get("target_url").and_then(Value::as_str) else {
            return (true, json!({ "error": "invalid_request" }));
        };
        let supplied_html = args.get("html").and_then(Value::as_str);
        if args
            .get("profile_kind")
            .is_some_and(|kind| kind != "Ephemeral")
            || args.get("profile_path").is_some()
            || args.get("html").is_some_and(|html| !html.is_string())
            || supplied_html.is_some_and(|html| html.len() > MAX_INPUT_BYTES)
        {
            return (true, json!({ "error": "invalid_request" }));
        }
        let Ok(parsed_url) = self.net_policy.validate_url_syntax(url) else {
            return (true, json!({ "error": "policy_rejected" }));
        };
        let Some(worker_bin) = self.worker_bin.as_ref() else {
            return (true, json!({ "error": "sandbox_unavailable" }));
        };
        let Ok(token) = SecretToken::generate() else {
            return (true, json!({ "error": "profile_failed" }));
        };
        let root = std::env::temp_dir().join(format!("rb-mcp-workflow-{}", &token.as_str()[..24]));
        let mut _runtime = TemporaryWorkflowRuntime::new(root.clone());
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .is_err()
            {
                return (true, json!({ "error": "profile_failed" }));
            }
            _runtime.arm();
        }
        #[cfg(windows)]
        let runtime_dir = {
            let runtime_dir = match rb_core::win_ipc::BoundPrivateRuntimeDir::open_or_create(&root)
            {
                Ok(dir) => dir,
                Err(_) => return (true, json!({ "error": "profile_failed" })),
            };
            _runtime.arm();
            runtime_dir
        };
        #[cfg(not(any(unix, windows)))]
        {
            if std::fs::create_dir(&root).is_err() {
                return (true, json!({ "error": "profile_failed" }));
            }
            _runtime.arm();
        }
        let manager = match ProfileManager::new(&root) {
            Ok(manager) => manager,
            Err(_) => return (true, json!({ "error": "profile_failed" })),
        };
        let profile_token = match SecretToken::generate() {
            Ok(token) => token,
            Err(_) => return (true, json!({ "error": "profile_failed" })),
        };
        let handle = match manager.open_or_create(
            ProfileKind::Ephemeral,
            &format!("wf-{}", &profile_token.as_str()[..24]),
        ) {
            Ok(handle) => handle,
            Err(_) => return (true, json!({ "error": "profile_failed" })),
        };
        if handle.verify_directory_identity().is_err() {
            let _ = manager.destroy_ephemeral(&handle);
            return (true, json!({ "error": "profile_failed" }));
        }

        let result = (|| -> Result<Value, &'static str> {
            let (html, content_source_url, fetched) = match supplied_html {
                Some(html) => (html.to_string(), parsed_url.to_string(), false),
                None => {
                    let fetched = fetch_html_via_proxy(
                        parsed_url.as_str(),
                        &self.net_policy,
                        MAX_INPUT_BYTES,
                        MAX_AGENT_FETCH_TIMEOUT,
                    )
                    .map_err(|error| match error {
                        FetchError::PolicyRejected => "policy_rejected",
                        FetchError::TooLarge => "response_too_large",
                        _ => "fetch_failed",
                    })?;
                    (fetched.html, fetched.effective_url, true)
                }
            };
            if html.len() > MAX_INPUT_BYTES {
                return Err("response_too_large");
            }
            let content_source_url = self.net_policy.sanitize_url_for_log(&content_source_url);
            let parse_req = ParseRequest {
                url: content_source_url.clone(),
                html: html.clone(),
                previous_hash: args
                    .get("previous_hash")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            let reader_req = ReaderSanitizeRequest {
                url: content_source_url,
                html: html.clone(),
            };
            let semantic = run_sandboxed_parse(worker_bin, &parse_req)
                .map_err(|_| "sandbox_execution_failed")?;
            if semantic.policy_proof.os_sandbox.is_none() {
                return Err("sandbox_execution_failed");
            }
            let reader = run_sandboxed_reader_sanitize(worker_bin, &reader_req)
                .map_err(|_| "sandbox_execution_failed")?;
            if reader.policy_proof.os_sandbox.is_none() {
                return Err("sandbox_execution_failed");
            }
            let semantic_json_bytes = serde_json::to_vec(&semantic)
                .map_err(|_| "sandbox_execution_failed")?
                .len();
            let sanitized_reader_bytes = reader.sanitized_html.len();
            let raw_html_bytes = html.len();
            let compression_ratio = if raw_html_bytes == 0 {
                0.0
            } else {
                semantic_json_bytes.saturating_add(sanitized_reader_bytes) as f64
                    / raw_html_bytes as f64
            };
            let mut audit_events = vec![
                json!({ "stage": "request_validated", "allowed": true, "category": "ok" }),
                json!({ "stage": "profile_created", "allowed": true, "category": "ok" }),
            ];
            if fetched {
                audit_events
                    .push(json!({ "stage": "fetch_completed", "allowed": true, "category": "ok" }));
            }
            audit_events
                .push(json!({ "stage": "semantic_extraction", "allowed": true, "category": "ok" }));
            audit_events
                .push(json!({ "stage": "reader_sanitization", "allowed": true, "category": "ok" }));
            Ok(json!({
                "semantic": semantic,
                "reader": reader,
                "cdp_mode": "tier0_only",
                "metrics": {
                    "raw_html_bytes": raw_html_bytes,
                    "semantic_json_bytes": semantic_json_bytes,
                    "sanitized_reader_bytes": sanitized_reader_bytes,
                    "compression_ratio": compression_ratio
                },
                "audit_events": audit_events
            }))
        })();
        let profile_cleanup = manager.destroy_ephemeral(&handle);
        #[cfg(windows)]
        drop(runtime_dir);
        let root_cleanup = std::fs::remove_dir(&root);
        match (result, profile_cleanup, root_cleanup) {
            (Ok(mut output), Ok(()), Ok(())) => {
                output["profile_cleanup_completed"] = Value::Bool(true);
                output["audit_events"]
                    .as_array_mut()
                    .expect("audit events are an array")
                    .push(json!({
                        "stage": "profile_cleanup",
                        "allowed": true,
                        "category": "ok"
                    }));
                (false, output)
            }
            (_, Err(_), _) | (_, _, Err(_)) => (true, json!({ "error": "cleanup_failed" })),
            (Err(category), Ok(()), Ok(())) => (true, json!({ "error": category })),
        }
    }

    /// Run bounded line-delimited JSON-RPC 2.0 MCP loop (`MAX_MCP_LINE_BYTES` per line).
    pub fn serve_stdio<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        loop {
            let mut buf = Vec::new();
            let n = reader
                .by_ref()
                .take((MAX_MCP_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if buf.len() > MAX_MCP_LINE_BYTES {
                // Drain remainder of oversized line or fail closed with JSON-RPC error.
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "MCP request line exceeds maximum allowed size" }
                });
                writeln!(writer, "{err}")?;
                writer.flush()?;
                break;
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Invalid UTF-8" }
                });
                writeln!(writer, "{err}")?;
                writer.flush()?;
                continue;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let reply = match serde_json::from_str::<Value>(trimmed) {
                Ok(msg) => self.handle_message(&msg),
                Err(e) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                })),
            };
            if let Some(resp) = reply {
                writeln!(writer, "{resp}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_fails_closed_when_worker_missing_and_blocks_ssrf() {
        let srv = McpServer::default();
        let init = srv
            .handle_message(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);

        // Missing sandboxed worker MUST fail closed!
        let no_worker = srv
            .handle_message(&json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"rb_parse_semantic","arguments":{"url":"https://example.com/","html":"<h1>Hi</h1>"}}
            }))
            .unwrap();
        assert_eq!(no_worker["result"]["isError"], true);

        let blocked = srv
            .handle_message(&json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"rb_validate_url_syntax","arguments":{"url":"https://169.254.169.254/latest/meta-data/"}}
            }))
            .unwrap();
        assert_eq!(blocked["result"]["isError"], true);

        let no_reader_worker = srv
            .handle_message(&json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"rb_sanitize_reader","arguments":{"url":"https://example.com/","html":"<h1>Hi</h1>"}}
            }))
            .unwrap();
        assert_eq!(no_reader_worker["result"]["isError"], true);
    }

    #[test]
    fn workflow_tool_is_listed_and_round_trips_stable_fail_closed_categories() {
        let server = McpServer::default();
        let tools = McpServer::tool_definitions();
        assert!(
            tools
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "rb_workflow_run")
        );

        let missing_worker = server
            .handle_message(&json!({
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{
                    "name":"rb_workflow_run",
                    "arguments":{
                        "target_url":"https://example.com/",
                        "html":"<p>hello</p>",
                        "profile_kind":"Ephemeral"
                    }
                }
            }))
            .unwrap();
        assert_eq!(missing_worker["result"]["isError"], true);
        let body: Value = serde_json::from_str(
            missing_worker["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"], "sandbox_unavailable");

        let rejected = server
            .handle_message(&json!({
                "jsonrpc":"2.0","id":10,"method":"tools/call",
                "params":{
                    "name":"rb_workflow_run",
                    "arguments":{
                        "target_url":"file:///etc/passwd",
                        "html":"<p>blocked</p>"
                    }
                }
            }))
            .unwrap();
        let body: Value =
            serde_json::from_str(rejected["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(body["error"], "policy_rejected");
    }
}
