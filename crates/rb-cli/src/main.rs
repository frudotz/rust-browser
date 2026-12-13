//! `rb-cli`: Command-line interface for rust-browser Stage C core & agent platform (hardened per Codex #1, #10, #16).

use std::io;
use std::path::PathBuf;

#[cfg(unix)]
use rb_agent_daemon::DaemonClient;
use rb_core::SecurityInvariants;
#[cfg(unix)]
use rb_core::ipc::Capability;
use rb_core::net_policy::NetworkPolicy;
use rb_extensions::manifest::{
    ManifestPolicy, compute_extension_digest, parse_and_validate_manifest,
};
use rb_mcp_server::McpServer;
use rb_parser_worker::ParseRequest;
use rb_parser_worker::sandbox::run_sandboxed_parse;

fn find_sibling_worker() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("rb-parser-worker");
    candidate.is_file().then_some(candidate)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("status") => {
            let out = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "invariants": SecurityInvariants::default(),
                "footprint_mib": rb_governor::rusage::current_process_footprint_mib(),
                "worker_binary_present": find_sibling_worker().is_some(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Some("validate-url") => {
            let Some(url) = args.get(2) else {
                eprintln!("Usage: rb-cli validate-url <https://...>");
                std::process::exit(2);
            };
            let pol = NetworkPolicy::default();
            match pol.validate_url_syntax(url) {
                Ok(_) => println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "check_scope": "syntax_and_policy_only_no_dns",
                        "sanitized": pol.sanitize_url_for_log(url)
                    })
                ),
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("validate-extension") => {
            let Some(dir) = args.get(2) else {
                eprintln!("Usage: rb-cli validate-extension <unpacked_mv3_dir>");
                std::process::exit(2);
            };
            let path = PathBuf::from(dir);
            let policy = ManifestPolicy::default();
            // Short-circuit manifest validation BEFORE hashing directory contents (MINOR #3).
            let manifest = match parse_and_validate_manifest(&path, &policy) {
                Ok(m) => m,
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                    std::process::exit(1);
                }
            };
            match compute_extension_digest(&path) {
                Ok(sha256) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "runtime_mode": "CefChromeStyleNative",
                            "sha256_digest": sha256,
                            "manifest": manifest,
                        }))
                        .unwrap()
                    );
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("parse") => {
            let Some(path) = args.get(2) else {
                eprintln!("Usage: rb-cli parse <local.html>");
                std::process::exit(2);
            };
            // B1 #1: fail closed if OS-sandboxed parser worker is missing!
            let Some(bin) = find_sibling_worker() else {
                eprintln!(
                    "error: sandboxed rb-parser-worker binary not found (in-process parsing forbidden)"
                );
                std::process::exit(1);
            };
            let html = std::fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("read failed: {e}");
                std::process::exit(2);
            });
            let req = ParseRequest {
                url: format!("https://local.invalid/{path}"),
                html,
                previous_hash: None,
            };
            match run_sandboxed_parse(&bin, &req) {
                Ok(doc) => println!("{}", serde_json::to_string_pretty(&doc).unwrap()),
                Err(e) => {
                    eprintln!("sandboxed parse failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(unix)]
        Some("daemon-invariants") => {
            let (Some(sock), Some(tok_file)) = (args.get(2), args.get(3)) else {
                eprintln!("Usage: rb-cli daemon-invariants <socket_path> <0600_token_file>");
                std::process::exit(2);
            };
            // Never accept bearer token via argv (`ps` exposure); read from 0600 token file!
            let token = match std::fs::read_to_string(tok_file) {
                Ok(t) => t.trim().to_string(),
                Err(e) => {
                    eprintln!("failed to read token file: {e}");
                    std::process::exit(2);
                }
            };
            let mut client = match DaemonClient::connect(&PathBuf::from(sock), token) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("connect failed: {e}");
                    std::process::exit(1);
                }
            };
            match client.call(
                Capability::GovernorRead,
                "daemon.invariants",
                serde_json::json!({}),
            ) {
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                    if !resp.ok {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("IPC error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("mcp") => {
            let server = McpServer {
                worker_bin: find_sibling_worker(),
                ..Default::default()
            };
            let stdin = io::stdin();
            let stdout = io::stdout();
            if let Err(e) = server.serve_stdio(stdin.lock(), stdout.lock()) {
                eprintln!("MCP stdio failed: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("rb-cli {}", env!("CARGO_PKG_VERSION"));
            eprintln!("Commands:");
            eprintln!(
                "  status                                    Print security invariants and live footprint"
            );
            eprintln!(
                "  validate-url <url>                        Validate URL syntax/scheme/SSRF policy (no DNS)"
            );
            eprintln!(
                "  validate-extension <dir>                  Validate MV3 manifest & compute SHA-256 directory digest"
            );
            eprintln!(
                "  parse <file.html>                         Parse HTML via mandatory OS-sandboxed Tier 0 worker"
            );
            eprintln!(
                "  daemon-invariants <sock> <token_file>     Query authenticated daemon invariants"
            );
            eprintln!(
                "  mcp                                       Serve MCP JSON-RPC 2.0 on stdio"
            );
        }
    }
}
