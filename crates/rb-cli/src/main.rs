//! `rb-cli`: Command-line interface for rust-browser Stage C core & agent platform (hardened per Codex #1, #10, #16).

use std::io;
use std::path::PathBuf;

#[cfg(unix)]
use rb_agent_daemon::DaemonClient;
use rb_core::SecurityInvariants;
#[cfg(unix)]
use rb_core::ipc::Capability;
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileKind, ProfileManager};
use rb_desktop::launch::{CefLaunchConfig, build_cef_launch_plan, prepare_verified_cef_launch};
use rb_extensions::crx3::{Crx3VerifyPolicy, verify_crx3_file};
use rb_extensions::manifest::{
    ManifestPolicy, compute_extension_digest, parse_and_validate_manifest,
};
use rb_extensions::registry::ExtensionRegistry;
use rb_mcp_server::McpServer;
use rb_parser_worker::ParseRequest;
use rb_parser_worker::sandbox::run_sandboxed_parse;
use rb_storage::downloads::sanitize_download_filename;
use rb_storage::state::BrowsingStateStore;
use rb_storage::vault::{CredentialVault, ProfileKeyFileProvider};

fn find_sibling_worker() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("rb-parser-worker");
    candidate.is_file().then_some(candidate)
}

fn parse_hex_sha256(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 {
        return Err("publisher sha256 must be exactly 64 raw hex chars".into());
    }
    let decoded = hex::decode(hex_str).map_err(|e| format!("invalid publisher sha256 hex: {e}"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

fn validate_chromium_extension_id(id: &str) -> Result<String, String> {
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(format!(
            "invalid --expected-id `{id}`; must be 32 raw lowercase characters in a..=p"
        ));
    }
    Ok(id.to_string())
}

/// Strict CRX3 CLI flag parser: rejects ALL unknown arguments or malformed security options (M1).
fn parse_crx3_cli_policy(args: &[String]) -> Result<Crx3VerifyPolicy, String> {
    let mut policy = Crx3VerifyPolicy::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--require-publisher-sha256" {
            let Some(hex_str) = args.get(i + 1) else {
                return Err("missing 64-hex argument for --require-publisher-sha256".into());
            };
            policy
                .required_publisher_key_hashes
                .push(parse_hex_sha256(hex_str)?);
            i += 2;
        } else if let Some(hex_str) = arg.strip_prefix("--require-publisher-sha256=") {
            policy
                .required_publisher_key_hashes
                .push(parse_hex_sha256(hex_str)?);
            i += 1;
        } else if arg == "--expected-id" {
            let Some(id_str) = args.get(i + 1) else {
                return Err("missing 32-char extension ID for --expected-id".into());
            };
            if policy.expected_extension_id.is_some() {
                return Err("duplicate --expected-id flag".into());
            }
            policy.expected_extension_id = Some(validate_chromium_extension_id(id_str)?);
            i += 2;
        } else if let Some(id_str) = arg.strip_prefix("--expected-id=") {
            if policy.expected_extension_id.is_some() {
                return Err("duplicate --expected-id flag".into());
            }
            policy.expected_extension_id = Some(validate_chromium_extension_id(id_str)?);
            i += 1;
        } else {
            return Err(format!("unknown or malformed CRX3 option `{arg}`"));
        }
    }
    Ok(policy)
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
        Some("verify-crx3") => {
            let Some(crx_file) = args.get(2) else {
                eprintln!(
                    "Usage: rb-cli verify-crx3 <file.crx> [--require-publisher-sha256 <64-hex>] [--expected-id <32-char>]"
                );
                std::process::exit(2);
            };
            let policy = match parse_crx3_cli_policy(&args[3..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            };
            match verify_crx3_file(&PathBuf::from(crx_file), &policy) {
                Ok((verified, _)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "verified": verified,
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
        Some("install-crx3") => {
            let (Some(profiles_root), Some(profile_name), Some(crx_file)) =
                (args.get(2), args.get(3), args.get(4))
            else {
                eprintln!(
                    "Usage: rb-cli install-crx3 <profiles_root> <human_profile_name> <file.crx> [--require-publisher-sha256 <64-hex>] [--expected-id <32-char>]"
                );
                std::process::exit(2);
            };
            let crx_policy = match parse_crx3_cli_policy(&args[5..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            };
            let res = (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                let mgr = ProfileManager::new(PathBuf::from(profiles_root))?;
                let profile = mgr.open_or_create(ProfileKind::Human, profile_name)?;
                let key = ExtensionRegistry::load_or_create_profile_key(&profile)?;
                let mut reg = ExtensionRegistry::open(profile, key)?;
                let (verified, installed) = reg.install_crx3(
                    &PathBuf::from(crx_file),
                    &crx_policy,
                    &ManifestPolicy::default(),
                )?;
                Ok(serde_json::json!({
                    "ok": true,
                    "verified": verified,
                    "installed": installed,
                }))
            })();
            match res {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("print-launch-plan") | Some("prepare-launch") => {
            let is_prepare = args.get(1).map(String::as_str) == Some("prepare-launch");
            let (Some(profiles_root), Some(kind_str), Some(profile_name)) =
                (args.get(2), args.get(3), args.get(4))
            else {
                eprintln!(
                    "Usage: rb-cli <print-launch-plan|prepare-launch> <profiles_root> <human|agent|ephemeral> <profile_name> [--start-url <url>] [--proxy-port <port>] [--lang <lang>]"
                );
                std::process::exit(2);
            };
            let kind = match kind_str.as_str() {
                "human" => ProfileKind::Human,
                "agent" => ProfileKind::Agent,
                "ephemeral" => ProfileKind::Ephemeral,
                other => {
                    eprintln!("invalid profile kind `{other}`");
                    std::process::exit(2);
                }
            };
            let mut cfg = CefLaunchConfig::default();
            let mut i = 5;
            while i < args.len() {
                match args[i].as_str() {
                    "--start-url" => {
                        let Some(u) = args.get(i + 1) else {
                            eprintln!("missing value for --start-url");
                            std::process::exit(2);
                        };
                        cfg.start_url = u.clone();
                        i += 2;
                    }
                    "--proxy-port" => {
                        if is_prepare {
                            eprintln!(
                                "error: prepare-launch does not accept unverified --proxy-port; use a live BoundEnforcementProxy in-process or print-launch-plan for dry-run inspection"
                            );
                            std::process::exit(2);
                        }
                        let Some(p) = args.get(i + 1).and_then(|s| s.parse::<u16>().ok()) else {
                            eprintln!("invalid port for --proxy-port");
                            std::process::exit(2);
                        };
                        cfg.proxy_loopback_port = Some(p);
                        i += 2;
                    }
                    "--lang" => {
                        let Some(l) = args.get(i + 1) else {
                            eprintln!("missing value for --lang");
                            std::process::exit(2);
                        };
                        cfg.lang = Some(l.clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown option `{other}`");
                        std::process::exit(2);
                    }
                }
            }
            let res = (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                let mgr = ProfileManager::new(PathBuf::from(profiles_root))?;
                let profile = mgr.open_or_create(kind, profile_name)?;
                let reg = if kind == ProfileKind::Human {
                    let key = ExtensionRegistry::load_or_create_profile_key(&profile)?;
                    Some(ExtensionRegistry::open(profile.clone(), key)?)
                } else {
                    None
                };
                if is_prepare {
                    let prepared = prepare_verified_cef_launch(
                        &profile,
                        reg.as_ref(),
                        &cfg.start_url,
                        cfg.lang.as_deref(),
                        None,
                    )?;
                    Ok(serde_json::json!({
                        "ok": true,
                        "prepared": prepared,
                    }))
                } else {
                    let plan = build_cef_launch_plan(&profile, reg.as_ref(), &cfg)?;
                    Ok(serde_json::json!({
                        "ok": true,
                        "plan": plan,
                    }))
                }
            })();
            match res {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("sanitize-download") => {
            let Some(raw_name) = args.get(2) else {
                eprintln!("Usage: rb-cli sanitize-download <filename>");
                std::process::exit(2);
            };
            if args.len() > 3 {
                eprintln!("error: unexpected extra arguments for sanitize-download");
                std::process::exit(2);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "sanitized_filename": sanitize_download_filename(raw_name),
                }))
                .unwrap()
            );
        }
        Some("storage-status") => {
            let (Some(profiles_root), Some(profile_name)) = (args.get(2), args.get(3)) else {
                eprintln!("Usage: rb-cli storage-status <profiles_root> <human_profile_name>");
                std::process::exit(2);
            };
            if args.len() > 4 {
                eprintln!("error: unexpected extra arguments for storage-status");
                std::process::exit(2);
            }
            // Genuinely read-only inspection: never creates directories, keys, or lockfiles,
            // and only prints stable redacted error categories on failure (M8, m6).
            let res: Result<serde_json::Value, &'static str> = (|| {
                let profile_opt = ProfileManager::open_existing_readonly(
                    PathBuf::from(profiles_root),
                    ProfileKind::Human,
                    profile_name,
                )
                .map_err(|_| "profile_boundary_violation")?;
                let Some(profile) = profile_opt else {
                    return Ok(serde_json::json!({
                        "ok": true,
                        "profile_exists": false,
                        "credential_count": 0,
                        "bookmark_count": 0,
                        "history_count": 0,
                    }));
                };
                let cred_count =
                    CredentialVault::inspect_readonly_count(&profile, &ProfileKeyFileProvider)
                        .map_err(|e| e.redacted_category())?;
                let (bm_count, hist_count) =
                    BrowsingStateStore::inspect_readonly_counts(&profile, &ProfileKeyFileProvider)
                        .map_err(|e| e.redacted_category())?;
                Ok(serde_json::json!({
                    "ok": true,
                    "profile_exists": true,
                    "credential_count": cred_count,
                    "bookmark_count": bm_count,
                    "history_count": hist_count,
                }))
            })();
            match res {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(category) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error_category": category})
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
                "  verify-crx3 <file.crx> [...]              Cryptographically verify a CRX3 package (RSA/ECDSA)"
            );
            eprintln!(
                "  install-crx3 <root> <profile> <crx> [...] Verify, extract & install CRX3 into Human profile store"
            );
            eprintln!(
                "  print-launch-plan <root> <kind> <name>    Print verified CEF 158 Chrome Style launch plan"
            );
            eprintln!(
                "  sanitize-download <filename>              Sanitize download filename against RTLO/traversal"
            );
            eprintln!(
                "  storage-status <root> <human_profile>     Inspect authenticated storage counts (no secrets)"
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
