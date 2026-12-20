//! Model-agnostic MCP (Model Context Protocol) JSON-RPC 2.0 stdio server (B1 hardened per Codex #1, #9, #12).
//!
//! Zero cloud AI provider dependency; enforces:
//! - Mandatory OS-sandboxed `rb-parser-worker` binary (NO in-process fallback!)
//! - Bounded MCP line length (`MAX_MCP_LINE_BYTES = 2 MiB`)
//! - Explicit distinction between syntax-only URL checks and DNS/network enforcement

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use rb_core::SecurityInvariants;
use rb_core::net_policy::{NetworkPolicy, canonical_host};
use rb_core::policy::{AgentAction, ExternalAuthPolicy, PolicyVerdict};
use rb_governor::{GovernorConfig, MemoryPressure, ResourceGovernor, TrackedTab};
use rb_parser_worker::ParseRequest;
use rb_parser_worker::reader::ReaderSanitizeRequest;
use rb_parser_worker::sandbox::{
    active_os_sandbox_name, run_sandboxed_parse, run_sandboxed_reader_sanitize,
};
use serde_json::{Value, json};

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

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
                "name": "rb_agent_workflow_status",
                "description": "Describe the Stage L2 Ephemeral agent workflow (session -> authenticated SSRF-blocking proxy -> sandboxed Tier 0 parse + B4 reader sanitize -> governor -> close) and whether its mandatory OS-sandboxed worker is available. Read-only; spawns nothing.",
                "inputSchema": { "type": "object", "properties": {} }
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
            "rb_agent_workflow_status" => (
                false,
                json!({
                    "workflow": "agent.ephemeral.inspect_page",
                    "profile_kind": "Ephemeral",
                    "human_profile_allowed": false,
                    "steps": [
                        "ProfileGate", "UrlPolicy", "ActionPolicy", "SandboxGate", "SessionCreate",
                        "ProxyStart", "ProxySelfCheck", "ParseSemantic", "ReaderSanitize", "SessionClose"
                    ],
                    "worker_available": self.worker_bin.is_some(),
                    "os_sandbox": active_os_sandbox_name(),
                    "in_process_fallback": false,
                    "daemon_rpc": ["session.create", "workflow.inspect_page", "reader.sanitize", "parse.semantic", "governor.evaluate", "session.close", "workflow.status"],
                    "invariants": SecurityInvariants::default(),
                }),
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

        let status = srv
            .handle_message(&json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"rb_agent_workflow_status","arguments":{}}
            }))
            .unwrap();
        assert_eq!(status["result"]["isError"], false);
        let body: Value =
            serde_json::from_str(status["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["worker_available"], false);
        assert_eq!(body["human_profile_allowed"], false);
        assert_eq!(body["in_process_fallback"], false);
    }
}
