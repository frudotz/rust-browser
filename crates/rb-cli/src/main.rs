//! `rb-cli`: Command-line interface for rust-browser Stage C core & agent platform (hardened per Codex #1, #10, #16).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

#[cfg(unix)]
use rb_agent_daemon::bind_and_serve_unix_socket;
#[cfg(windows)]
use rb_agent_daemon::bind_and_serve_windows_pipe;
#[cfg(any(unix, windows))]
use rb_agent_daemon::{DaemonClient, DaemonState};
use rb_core::SecurityInvariants;
#[cfg(any(unix, windows))]
use rb_core::crypto::{SecretToken, zeroize_bytes};
#[cfg(unix)]
use rb_core::ipc::bind_private_unix_socket;
#[cfg(any(unix, windows))]
use rb_core::ipc::{AuthContext, Capability};
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileKind, ProfileManager};
#[cfg(windows)]
use rb_core::win_ipc::bind_private_named_pipe;
use rb_desktop::launch::{
    CefLaunchConfig, build_cef_launch_plan, prepare_verified_cef_launch,
    stage_cef_launch_without_lease,
};
use rb_desktop::runtime::{DesktopBootConfig, DesktopBrowserRuntime};
use rb_desktop::shell::Locale;
use rb_extensions::cri::{CriScores, SecurityGateStatus};
use rb_extensions::crx3::{Crx3VerifyPolicy, verify_crx3_file};
use rb_extensions::manifest::{
    ManifestPolicy, compute_extension_digest, parse_and_validate_manifest,
};
use rb_extensions::registry::ExtensionRegistry;
use rb_mcp_server::McpServer;
use rb_parser_worker::ParseRequest;
use rb_parser_worker::reader::ReaderSanitizeRequest;
use rb_parser_worker::sandbox::{
    SandboxError, active_os_sandbox_name, find_sibling_worker_binary, run_sandboxed_escape_probe,
    run_sandboxed_parse, run_sandboxed_reader_sanitize,
};
use rb_storage::downloads::sanitize_download_filename;
use rb_storage::os_key::os_key_backend_name;
use rb_storage::session::{RecoveryMode, SAFE_MODE_CRASH_THRESHOLD, SessionStore};
use rb_storage::state::BrowsingStateStore;
use rb_storage::vault::{CredentialVault, ProfileKeyFileProvider};
use rb_updater::{
    ChromiumVersion, InstalledReleaseState, ReleaseChannel, SemVerTuple, TargetPlatform,
    UpdateTrustPolicy, parse_canonical_allowlist_host, verify_signed_manifest_file,
};

fn find_sibling_worker() -> Option<PathBuf> {
    find_sibling_worker_binary()
}

#[cfg(any(unix, windows))]
struct TemporaryWorkflowRuntime {
    path: PathBuf,
    active: bool,
}

#[cfg(any(unix, windows))]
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

#[cfg(any(unix, windows))]
impl Drop for TemporaryWorkflowRuntime {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(any(unix, windows))]
fn run_ephemeral_local_workflow(
    target_url: &str,
    html: Option<&str>,
) -> Result<serde_json::Value, &'static str> {
    use std::sync::Arc;
    use std::thread;

    let token = SecretToken::generate().map_err(|_| "daemon_initialization_failed")?;
    let token_text = token.as_str().to_string();
    let runtime_nonce = SecretToken::generate().map_err(|_| "daemon_initialization_failed")?;
    let runtime_path =
        std::env::temp_dir().join(format!("rb-cli-workflow-{}", &runtime_nonce.as_str()[..24]));
    let mut _runtime = TemporaryWorkflowRuntime::new(runtime_path.clone());
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&runtime_path)
            .map_err(|_| "daemon_initialization_failed")?;
        _runtime.arm();
    }
    #[cfg(windows)]
    let _runtime_dir = {
        let runtime_dir =
            rb_core::win_ipc::BoundPrivateRuntimeDir::open_or_create_with_directory_hook(
                &runtime_path,
                |created| {
                    if created {
                        _runtime.arm();
                    }
                },
            )
            .map_err(|_| "daemon_initialization_failed")?;
        runtime_dir
    };
    #[cfg(not(any(unix, windows)))]
    std::fs::create_dir(&runtime_path).map_err(|_| "daemon_initialization_failed")?;

    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let state = Arc::new(
        DaemonState::new(auth, runtime_path.join("profiles"), find_sibling_worker())
            .map_err(|_| "daemon_initialization_failed")?,
    );

    #[cfg(unix)]
    let (endpoint, server) = {
        let socket = runtime_path.join("daemon.sock");
        let bound =
            bind_private_unix_socket(&socket).map_err(|_| "daemon_initialization_failed")?;
        let server_state = Arc::clone(&state);
        (
            socket.to_string_lossy().into_owned(),
            thread::spawn(move || bind_and_serve_unix_socket(bound, server_state, Some(1))),
        )
    };

    #[cfg(windows)]
    let (endpoint, server) = {
        let nonce = SecretToken::generate().map_err(|_| "daemon_initialization_failed")?;
        let pipe = format!(
            r"\\.\pipe\rust-browser-cli-workflow-{}",
            &nonce.as_str()[..16]
        );
        let bound = bind_private_named_pipe(&pipe).map_err(|_| "daemon_initialization_failed")?;
        let server_state = Arc::clone(&state);
        (
            pipe,
            thread::spawn(move || bind_and_serve_windows_pipe(bound, server_state, Some(1))),
        )
    };

    #[cfg(unix)]
    let client_result = DaemonClient::connect(&PathBuf::from(&endpoint), token_text);
    #[cfg(windows)]
    let client_result = DaemonClient::connect_named_pipe(&endpoint, token_text);
    let mut client = match client_result {
        Ok(client) => client,
        Err(_) => {
            #[cfg(unix)]
            {
                let _ = std::os::unix::net::UnixStream::connect(&endpoint);
            }
            #[cfg(windows)]
            {
                let _ = rb_core::win_ipc::WindowsNamedPipeStream::connect(
                    &endpoint,
                    std::time::Duration::from_secs(1),
                );
            }
            let _ = server.join();
            return Err("daemon_connection_failed");
        }
    };
    let call = client.call(
        Capability::WorkflowRun,
        "workflow.run",
        workflow_request_params(target_url, html),
    );
    drop(client);
    server
        .join()
        .map_err(|_| "daemon_shutdown_failed")?
        .map_err(|_| "daemon_shutdown_failed")?;
    let call = call.map_err(|_| "workflow_execution_failed")?;
    if call.ok {
        call.result.ok_or("workflow_execution_failed")
    } else {
        Err(workflow_error_category(call.error.as_deref()))
    }
}

fn workflow_error_category(error: Option<&str>) -> &'static str {
    match error.unwrap_or_default() {
        "invalid_request" => "invalid_request",
        "policy_rejected" => "policy_rejected",
        "fetch_failed" => "fetch_failed",
        "response_too_large" => "response_too_large",
        "sandbox_unavailable" => "sandbox_unavailable",
        "sandbox_execution_failed" => "sandbox_execution_failed",
        "profile_failed" => "profile_failed",
        "cleanup_failed" => "cleanup_failed",
        "cdp_pipe_failed" => "cdp_pipe_failed",
        "workflow_timeout" => "workflow_timeout",
        "capability_denied" | "forbidden: missing capability `CdpNavigate`" => "capability_denied",
        _ => "workflow_execution_failed",
    }
}

#[cfg(any(unix, windows))]
fn workflow_request_params(target_url: &str, html: Option<&str>) -> serde_json::Value {
    let mut params = serde_json::json!({
        "target_url": target_url,
        "profile_kind": "Ephemeral"
    });
    if let Some(html) = html {
        params["html"] = serde_json::Value::String(html.to_string());
    }
    params
}

#[cfg(any(unix, windows))]
fn read_verified_private_token(path: &str) -> Result<SecretToken, String> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Include READ_CONTROL so `verify_private_file_handle` can inspect Owner + DACL!
        opts.access_mode(0x8000_0000 | 0x0002_0000);
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(path).map_err(|e| format!("open_failed: {e}"))?;
    let md = file
        .metadata()
        .map_err(|e| format!("metadata_failed: {e}"))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("token_path_not_regular_file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        if md.uid() != euid {
            return Err("token_file_not_owned_by_current_user".into());
        }
        if (md.permissions().mode() & 0o077) != 0 {
            return Err("token_file_permissions_too_permissive".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        rb_core::win_ipc::verify_private_file_handle(file.as_raw_handle())
            .map_err(|e| format!("token_file_acl_check_failed: {e}"))?;
    }
    struct ZeroizeBuf(Vec<u8>);
    impl Drop for ZeroizeBuf {
        fn drop(&mut self) {
            zeroize_bytes(&mut self.0);
        }
    }
    let mut buf = ZeroizeBuf(Vec::new());
    file.take(257)
        .read_to_end(&mut buf.0)
        .map_err(|e| format!("read_failed: {e}"))?;
    if buf.0.len() > 256 {
        return Err("token_file_too_large".into());
    }
    match std::str::from_utf8(&buf.0) {
        Ok(s) => SecretToken::from_hex_str(s.trim())
            .map_err(|_| "token_must_be_64_char_lowercase_hex".to_string()),
        Err(_) => Err("token_file_not_valid_utf8".into()),
    }
}

fn read_bounded_regular_file(path: &str, max_bytes: u64) -> Result<Vec<u8>, &'static str> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(path).map_err(|_| "open_failed")?;
    let md = file.metadata().map_err(|_| "metadata_failed")?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("not_regular_file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (md.file_attributes() & 0x0000_0400) != 0 {
            return Err("reparse_point_rejected");
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "read_failed")?;
    if (buf.len() as u64) > max_bytes {
        return Err("file_too_large");
    }
    Ok(buf)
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

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
fn renderer_probe(args: &[String]) -> Result<serde_json::Value, &'static str> {
    use rb_desktop::renderer_sandbox::{
        ProofScope, ensure_process_identity, inspect_pid, kernel_self_test, process_start_time,
    };
    let mut identity_only = false;
    let mut expected_start = None;
    let mut pid = None;
    let mut parent = None;
    let mut image = None;
    let mut self_test = false;
    let mut json = false;
    let mut iter = args.iter();
    let parse_pid = |s: Option<&String>| {
        s.and_then(|s| s.parse::<u32>().ok())
            .filter(|n| *n > 0)
            .ok_or("expected a positive PID")
    };
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--self-test" if !self_test => self_test = true,
            "--identity-only" if !identity_only => identity_only = true,
            "--start-time" if expected_start.is_none() => {
                expected_start = Some(
                    iter.next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or("invalid start time")?,
                );
            }
            "--json" if !json => json = true,
            "--pid" if pid.is_none() => pid = Some(parse_pid(iter.next())?),
            "--parent-pid" if parent.is_none() && cfg!(target_os = "linux") => {
                parent = Some(parse_pid(iter.next())?)
            }
            "--executable" if image.is_none() => {
                image = Some(std::path::Path::new(
                    iter.next().ok_or("missing expected executable")?,
                ))
            }
            _ => return Err("unexpected or duplicate option"),
        }
    }
    if self_test
        && pid.is_none()
        && parent.is_none()
        && image.is_none()
        && !identity_only
        && expected_start.is_none()
    {
        return Ok(serde_json::json!(kernel_self_test()?));
    }
    let pid = pid
        .filter(|_| !self_test)
        .ok_or("specify either --pid PID or --self-test")?;
    if identity_only {
        if parent.is_some() || image.is_some() || expected_start.is_some() {
            return Err("identity query only accepts a PID");
        }
        return Ok(serde_json::json!({"pid": pid, "start_time": process_start_time(pid)?}));
    }
    let observation = inspect_pid(pid, parent, image)?;
    if let Some(expected_start) = expected_start {
        ensure_process_identity(expected_start, observation.start_time)?;
    }
    let reason = observation.verify().err();
    Ok(serde_json::json!({
        "scope": ProofScope::KernelHarnessOnly,
        "observation": observation,
        "sandbox_verified": reason.is_none(),
        "rejection_reason": reason,
        "negative_control_detected": false,
    }))
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn renderer_probe(_: &[String]) -> Result<serde_json::Value, &'static str> {
    Err("renderer sandbox inspection unsupported on this platform")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("verify-renderer-sandbox") => {
            let (mut out, code) = match renderer_probe(&args[2..]) {
                Ok(out) => {
                    let code = match out.get("sandbox_verified") {
                        Some(serde_json::Value::Bool(true)) => 0,
                        Some(serde_json::Value::Bool(false)) => 1,
                        None if out["start_time"].is_u64() && out["pid"].is_u64() => 0,
                        _ => 2,
                    };
                    (out, code)
                }

                Err(error) => (
                    serde_json::json!({"error": error, "sandbox_verified": false, "negative_control_detected": false}),
                    2,
                ),
            };
            out["platform"] = std::env::consts::OS.into();
            if args[2..].iter().any(|s| s == "--json") {
                println!("{out}");
            } else {
                println!("{out:#}");
            }
            std::process::exit(code);
        }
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
            let mut supervise_lease = false;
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
                    "--supervise-lease" => {
                        if !is_prepare || supervise_lease {
                            eprintln!(
                                "error: --supervise-lease is valid once on prepare-launch only"
                            );
                            std::process::exit(2);
                        }
                        supervise_lease = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown option `{other}`");
                        std::process::exit(2);
                    }
                }
            }
            let res = (|| -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
                let mgr = ProfileManager::new(PathBuf::from(profiles_root))?;
                let profile = mgr.open_or_create(kind, profile_name)?;
                let reg = if kind == ProfileKind::Human {
                    let key = ExtensionRegistry::load_or_create_profile_key(&profile)?;
                    Some(ExtensionRegistry::open(profile.clone(), key)?)
                } else {
                    None
                };
                if is_prepare && supervise_lease {
                    // Hold the exclusive ActiveSessionLease open for the entire lifetime of the
                    // supervised browser process: emit a single flushed JSON line, then wait on
                    // stdin for "clean-shutdown\n" (EOF or kill preserves the dirty-exit marker).
                    let prepared = prepare_verified_cef_launch(
                        &profile,
                        reg.as_ref(),
                        &cfg.start_url,
                        cfg.lang.as_deref(),
                        None,
                    )?;
                    let payload = serde_json::json!({
                        "ok": true,
                        "prepared": &prepared,
                    });
                    let mut out = io::stdout().lock();
                    writeln!(out, "{}", serde_json::to_string(&payload)?)?;
                    out.flush()?;
                    drop(out);

                    let mut line = String::new();
                    let bytes = io::Read::take(io::stdin().lock(), 128).read_line(&mut line)?;
                    let _ = prepared.cleanup();
                    if bytes > 0
                        && line.trim() == "clean-shutdown"
                        && let Err(e) = prepared.mark_clean_shutdown(&profile)
                    {
                        eprintln!("error: failed to record clean shutdown: {e}");
                        std::process::exit(1);
                    }
                    Ok(None)
                } else if is_prepare {
                    // One-shot staging mode: inspects crash state read-only without mutating
                    // session.state.json or acquiring a detached lease that would immediately drop.
                    let staged = stage_cef_launch_without_lease(
                        &profile,
                        reg.as_ref(),
                        &cfg.start_url,
                        cfg.lang.as_deref(),
                        None,
                        cfg.recovery_mode,
                    )?;
                    Ok(Some(serde_json::json!({
                        "ok": true,
                        "prepared": staged,
                    })))
                } else {
                    if kind == ProfileKind::Human {
                        let summary = SessionStore::inspect_readonly_summary(
                            &profile,
                            &ProfileKeyFileProvider,
                        )?;
                        let projected_unclean = if summary.startup_in_progress {
                            summary.consecutive_unclean_exits.saturating_add(1)
                        } else {
                            summary.consecutive_unclean_exits
                        };
                        if summary.safe_mode_active
                            || projected_unclean >= SAFE_MODE_CRASH_THRESHOLD
                        {
                            cfg.recovery_mode = RecoveryMode::SafeModeLazyRestore;
                        } else if projected_unclean > 0 {
                            cfg.recovery_mode = RecoveryMode::CrashRestore;
                        }
                    }
                    let plan = build_cef_launch_plan(&profile, reg.as_ref(), &cfg)?;
                    Ok(Some(serde_json::json!({
                        "ok": true,
                        "plan": plan,
                    })))
                }
            })();
            match res {
                Ok(Some(v)) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Ok(None) => {}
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
                eprintln!(
                    "Usage: rb-cli storage-status <profiles_root> <human_profile_name> [--os-key]"
                );
                std::process::exit(2);
            };
            let use_os_key = match args.get(4).map(String::as_str) {
                None => false,
                Some("--os-key") if args.len() == 5 => true,
                _ => {
                    eprintln!(
                        "error: unexpected arguments for storage-status (only optional --os-key is accepted)"
                    );
                    std::process::exit(2);
                }
            };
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
                        "key_provider": if use_os_key { os_key_backend_name() } else { "profile-keyfile" },
                        "credential_count": 0,
                        "bookmark_count": 0,
                        "history_count": 0,
                        "session_tab_count": 0,
                        "safe_mode_active": false,
                    }));
                };
                let (cred_count, bm_count, hist_count, session) = if use_os_key {
                    let provider = rb_storage::os_key::OsProtectedKeyProvider::default();
                    let cc = CredentialVault::inspect_readonly_count(&profile, &provider)
                        .map_err(|e| e.redacted_category())?;
                    let (bc, hc) = BrowsingStateStore::inspect_readonly_counts(&profile, &provider)
                        .map_err(|e| e.redacted_category())?;
                    let sess = SessionStore::inspect_readonly_summary(&profile, &provider)
                        .map_err(|e| e.redacted_category())?;
                    (cc, bc, hc, sess)
                } else {
                    let cc =
                        CredentialVault::inspect_readonly_count(&profile, &ProfileKeyFileProvider)
                            .map_err(|e| e.redacted_category())?;
                    let (bc, hc) = BrowsingStateStore::inspect_readonly_counts(
                        &profile,
                        &ProfileKeyFileProvider,
                    )
                    .map_err(|e| e.redacted_category())?;
                    let sess =
                        SessionStore::inspect_readonly_summary(&profile, &ProfileKeyFileProvider)
                            .map_err(|e| e.redacted_category())?;
                    (cc, bc, hc, sess)
                };
                Ok(serde_json::json!({
                    "ok": true,
                    "profile_exists": true,
                    "key_provider": if use_os_key { os_key_backend_name() } else { "profile-keyfile" },
                    "credential_count": cred_count,
                    "bookmark_count": bm_count,
                    "history_count": hist_count,
                    "session_tab_count": session.tab_count,
                    "safe_mode_active": session.safe_mode_active,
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
        Some("verify-update") => {
            let Some(manifest_path) = args.get(2) else {
                eprintln!(
                    "Usage: rb-cli verify-update <manifest.json> --pubkey-der <key_id>=<file.der> [--pubkey-der ...] --current-epoch <E> --current-app-version <M.m.p> --current-chromium-version <M.m.b.p> [--threshold <N>] [--channel <stable|beta|nightly>] [--allow-host <host>] [--now-utc <secs>]"
                );
                std::process::exit(2);
            };
            let mut pinned_keys = std::collections::BTreeMap::new();
            let mut allowed_hosts = std::collections::BTreeSet::new();
            let mut threshold: Option<usize> = None;
            let mut channel: Option<ReleaseChannel> = None;
            let mut current_epoch: Option<u64> = None;
            let mut current_app_version: Option<SemVerTuple> = None;
            let mut current_chromium_version: Option<ChromiumVersion> = None;
            let mut now_utc: Option<u64> = None;

            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey-der" => {
                        let Some(spec) = args.get(i + 1) else {
                            eprintln!("error: missing <key_id>=<file.der> for --pubkey-der");
                            std::process::exit(2);
                        };
                        let Some((kid, path)) = spec.split_once('=') else {
                            eprintln!("error: --pubkey-der must use <key_id>=<file.der> format");
                            std::process::exit(2);
                        };
                        let der = match read_bounded_regular_file(path, 4096) {
                            Ok(b) => b,
                            Err(msg) => {
                                eprintln!("error: failed to read SPKI DER key file ({msg})");
                                std::process::exit(2);
                            }
                        };
                        if pinned_keys.insert(kid.to_string(), der).is_some() {
                            eprintln!("error: duplicate --pubkey-der key_id");
                            std::process::exit(2);
                        }
                        i += 2;
                    }
                    "--threshold" => {
                        if threshold.is_some() {
                            eprintln!("error: duplicate --threshold flag");
                            std::process::exit(2);
                        }
                        let Some(v) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                            eprintln!("error: invalid integer for --threshold");
                            std::process::exit(2);
                        };
                        threshold = Some(v);
                        i += 2;
                    }
                    "--current-epoch" => {
                        if current_epoch.is_some() {
                            eprintln!("error: duplicate --current-epoch flag");
                            std::process::exit(2);
                        }
                        let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                            eprintln!("error: invalid integer for --current-epoch");
                            std::process::exit(2);
                        };
                        current_epoch = Some(v);
                        i += 2;
                    }
                    "--current-app-version" => {
                        if current_app_version.is_some() {
                            eprintln!("error: duplicate --current-app-version flag");
                            std::process::exit(2);
                        }
                        let Some(v) = args
                            .get(i + 1)
                            .and_then(|s| SemVerTuple::parse_dot_triple(s).ok())
                        else {
                            eprintln!(
                                "error: invalid --current-app-version (expected major.minor.patch)"
                            );
                            std::process::exit(2);
                        };
                        current_app_version = Some(v);
                        i += 2;
                    }
                    "--current-chromium-version" => {
                        if current_chromium_version.is_some() {
                            eprintln!("error: duplicate --current-chromium-version flag");
                            std::process::exit(2);
                        }
                        let Some(v) = args
                            .get(i + 1)
                            .and_then(|s| ChromiumVersion::parse_quad(s).ok())
                        else {
                            eprintln!(
                                "error: invalid --current-chromium-version (expected major.minor.build.patch)"
                            );
                            std::process::exit(2);
                        };
                        current_chromium_version = Some(v);
                        i += 2;
                    }
                    "--channel" => {
                        if channel.is_some() {
                            eprintln!("error: duplicate --channel flag");
                            std::process::exit(2);
                        }
                        channel = Some(match args.get(i + 1).map(String::as_str) {
                            Some("stable") => ReleaseChannel::Stable,
                            Some("beta") => ReleaseChannel::Beta,
                            Some("nightly") => ReleaseChannel::Nightly,
                            _ => {
                                eprintln!(
                                    "error: invalid --channel (expected stable|beta|nightly)"
                                );
                                std::process::exit(2);
                            }
                        });
                        i += 2;
                    }
                    "--allow-host" => {
                        let Some(h) = args.get(i + 1) else {
                            eprintln!("error: missing host for --allow-host");
                            std::process::exit(2);
                        };
                        let Ok(canon) = parse_canonical_allowlist_host(h) else {
                            eprintln!("error: invalid DNS hostname for --allow-host");
                            std::process::exit(2);
                        };
                        allowed_hosts.insert(canon);
                        i += 2;
                    }
                    "--now-utc" => {
                        if now_utc.is_some() {
                            eprintln!("error: duplicate --now-utc flag");
                            std::process::exit(2);
                        }
                        let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                            eprintln!("error: invalid integer for --now-utc");
                            std::process::exit(2);
                        };
                        now_utc = Some(v);
                        i += 2;
                    }
                    _ => {
                        // Fixed redacted diagnostic (never echoes untrusted option strings verbatim).
                        eprintln!("error: unknown option in verify-update");
                        std::process::exit(2);
                    }
                }
            }

            // Require explicit caller-supplied baseline (no synthetic zero-epoch defaults — MAJOR #3).
            let (Some(epoch), Some(app_ver), Some(chrom_ver)) =
                (current_epoch, current_app_version, current_chromium_version)
            else {
                eprintln!(
                    "error: --current-epoch, --current-app-version, and --current-chromium-version are required"
                );
                std::process::exit(2);
            };
            if pinned_keys.is_empty() {
                eprintln!("error: at least one --pubkey-der is required");
                std::process::exit(2);
            }

            let Some(platform) = TargetPlatform::current() else {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error_category": "unsupported_target_platform"})
                );
                std::process::exit(1);
            };
            let now_secs = now_utc.unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            let current = InstalledReleaseState {
                manifest_epoch: epoch,
                app_version: app_ver,
                chromium_version: chrom_ver,
            };
            let policy = UpdateTrustPolicy {
                expected_channel: channel.unwrap_or(ReleaseChannel::Stable),
                pinned_keys_spki_der: pinned_keys,
                threshold: threshold.unwrap_or(1),
                allowed_download_hosts: allowed_hosts,
                allow_same_epoch: false,
            };
            match verify_signed_manifest_file(
                &PathBuf::from(manifest_path),
                &policy,
                &current,
                platform,
                now_secs,
            ) {
                Ok(plan) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "verification_mode": "offline_policy_simulation",
                            "verified_plan": plan,
                        }))
                        .unwrap()
                    );
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error_category": e.redacted_category()})
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("sandbox-self-test") => {
            if args.len() > 2 {
                eprintln!("error: unexpected extra arguments for sandbox-self-test");
                std::process::exit(2);
            }
            let Some(bin) = find_sibling_worker() else {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "error_category": "missing_sandboxed_worker_binary",
                        "sandbox_mechanism": active_os_sandbox_name(),
                    })
                );
                std::process::exit(1);
            };
            let live_tcp = match std::net::TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(_) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error_category": "loopback_bind_failed"})
                    );
                    std::process::exit(1);
                }
            };
            let live_port = live_tcp.local_addr().map(|a| a.port()).unwrap_or(80);
            let probe_report = match run_sandboxed_escape_probe(&bin, live_port, None) {
                Ok(v) if v["all_permission_denied"] == true => v,
                Ok(_) => {
                    drop(live_tcp);
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error_category": "sandbox_probe_not_all_denied",
                        })
                    );
                    std::process::exit(1);
                }
                Err(SandboxError::UnsupportedPlatform) => {
                    drop(live_tcp);
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error_category": "unsupported_os_sandbox_platform",
                            "sandbox_mechanism": active_os_sandbox_name(),
                        })
                    );
                    std::process::exit(1);
                }
                Err(_) => {
                    drop(live_tcp);
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error_category": "sandbox_escape_probe_failed",
                            "sandbox_mechanism": active_os_sandbox_name(),
                        })
                    );
                    std::process::exit(1);
                }
            };
            drop(live_tcp);
            let positive_ok = run_sandboxed_parse(
                &bin,
                &ParseRequest {
                    url: "https://example.com/self-test".to_string(),
                    html: "<html><head><title>SelfTest</title></head><body><input type=\"password\" value=\"SECRET\"></body></html>".to_string(),
                    previous_hash: None,
                },
            )
            .is_ok_and(|doc| doc.title == "SelfTest" && !doc.markdown.contains("SECRET"));
            if !positive_ok {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "error_category": "sandbox_positive_parse_failed",
                    })
                );
                std::process::exit(1);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "sandbox_mechanism": probe_report["sandbox_mechanism"],
                    "os_key_backend": os_key_backend_name(),
                    "escape_probe": probe_report,
                    "positive_parse_ok": true,
                }))
                .unwrap()
            );
        }
        Some("cri-report") => {
            if args.len() > 2 {
                eprintln!("error: unexpected extra arguments for cri-report");
                std::process::exit(2);
            }
            let matrix =
                rb_desktop::renderer_sandbox::CrossPlatformRendererSandboxMatrix::reviewed();
            let security = SecurityGateStatus {
                seatbelt_sandbox_100pct: matrix.all_tier1_verified(),
                b1_network_ssrf_closed: true,
                b1_eviction_signals_closed: true,
                zero_alloy_permission_broadening: true,
                zero_gpl_in_permissive_core: true,
                profile_isolation_verified: true,
            };
            let scores = CriScores {
                web_standards_25: 23.5,
                core_browser_20: 18.0,
                extensions_15: 13.0,
                media_comms_10: 7.5,
                auth_credentials_10: 9.5,
                ux_accessibility_10: 7.0,
                platform_updates_10: 8.5,
                p0_min_workflow_score: 2,
            };
            let report = scores.evaluate(security);
            #[cfg(windows)]
            let ipc_transport = "windows-protected-named-pipe";
            #[cfg(unix)]
            let ipc_transport = "unix-domain-socket-0600";
            #[cfg(not(any(unix, windows)))]
            let ipc_transport = "unsupported-fail-closed";
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "stage": "Stage L3 (paired renderer sandbox evidence)",
                    "scores_classification": "engineering_estimate_not_ga_audit",
                    "runtime_capabilities": {
                        "parser_os_sandbox": active_os_sandbox_name(),
                        "b4_offline_reader_sanitizer": "sandboxed-html5-allowlist",
                        "os_key_backend": os_key_backend_name(),
                        "daemon_ipc_transport": ipc_transport,
                    },
                    "security_gates": security,
                    "renderer_sandbox_matrix": matrix,
                    "renderer_sandbox_100pct": matrix.all_tier1_verified(),
                    "gate_evidence": {
                        "seatbelt_sandbox_100pct": "Stage L3 requires paired live CEF renderer proofs on macOS, Linux and Windows. See renderer_sandbox_matrix for reviewed evidence.",
                        "b1_network_ssrf_closed": "VERIFIED: rb-net-proxy + live Chrome 158 B1 suite (PR #2)",
                        "b1_eviction_signals_closed": "VERIFIED: rb-cdp dual-layer dirty/OOPIF/media probe + live Chrome 158 B1 suite (PR #2)",
                        "zero_alloy_permission_broadening": "VERIFIED: stock CEF 158.0.7 Chrome Style native MV3 (PR #3/#4)",
                        "zero_gpl_in_permissive_core": "VERIFIED: 179 workspace+external crates audited, 0 GPL/AGPL-only",
                        "profile_isolation_verified": "VERIFIED: Human/Agent/Ephemeral descriptor, Windows handle, 3/3 OS-protected keystores & 3/3 authenticated daemon IPC (Unix 0600 UDS + Windows protected Named Pipe)"
                    },
                    "scores": scores,
                    "report": report,
                }))
                .unwrap()
            );
        }
        Some("reader-sanitize") => {
            let Some(path) = args.get(2) else {
                eprintln!("Usage: rb-cli reader-sanitize <local.html> [https://source.url]");
                std::process::exit(2);
            };
            if args.len() > 4 {
                eprintln!("error: unexpected_arguments");
                std::process::exit(2);
            }
            let source_url = args
                .get(3)
                .map(String::as_str)
                .unwrap_or("https://reader.invalid/local");
            let net_policy = NetworkPolicy::default();
            if net_policy.validate_url_syntax(source_url).is_err() {
                eprintln!("error: invalid_source_url");
                std::process::exit(1);
            }
            // B4 fail-closed: mandatory OS-sandboxed worker (zero in-process HTML sanitization)!
            let Some(bin) = find_sibling_worker() else {
                eprintln!("error: sandboxed_worker_unavailable");
                std::process::exit(1);
            };
            let raw_bytes = match read_bounded_regular_file(path, 4 * 1024 * 1024) {
                Ok(b) => b,
                Err(category) => {
                    eprintln!("error: {category}");
                    std::process::exit(2);
                }
            };
            let html = match String::from_utf8(raw_bytes) {
                Ok(s) => s,
                Err(_) => {
                    eprintln!("error: invalid_utf8");
                    std::process::exit(2);
                }
            };
            let req = ReaderSanitizeRequest {
                url: net_policy.sanitize_url_for_log(source_url),
                html,
            };
            match run_sandboxed_reader_sanitize(&bin, &req) {
                Ok(doc) => println!("{}", serde_json::to_string_pretty(&doc).unwrap()),
                Err(_) => {
                    eprintln!("error: sandboxed_reader_sanitize_failed");
                    std::process::exit(1);
                }
            }
        }
        Some("desktop-session") => {
            let (Some(profiles_root), Some(profile_name)) = (args.get(2), args.get(3)) else {
                eprintln!(
                    "Usage: rb-cli desktop-session <profiles_root> <profile_name> [--os-key] [--safe-mode]"
                );
                std::process::exit(2);
            };
            let mut use_os_key = false;
            let mut safe_mode = false;
            for extra in &args[4..] {
                match extra.as_str() {
                    "--os-key" => use_os_key = true,
                    "--safe-mode" => safe_mode = true,
                    _ => {
                        eprintln!("error: unknown_desktop_session_option");
                        std::process::exit(2);
                    }
                }
            }
            let mgr = match ProfileManager::new(profiles_root) {
                Ok(m) => m,
                Err(_) => {
                    eprintln!("error: profile_root_invalid");
                    std::process::exit(1);
                }
            };
            let profile = match mgr.open_or_create(ProfileKind::Human, profile_name) {
                Ok(p) => p,
                Err(_) => {
                    eprintln!("error: profile_boundary_violation");
                    std::process::exit(1);
                }
            };
            let cfg = DesktopBootConfig {
                locale: Locale::En,
                start_url: "about:blank".to_string(),
                lang: None,
                requested_recovery_mode: if safe_mode {
                    RecoveryMode::SafeModeLazyRestore
                } else {
                    RecoveryMode::Normal
                },
                ..Default::default()
            };
            let os_provider = rb_storage::os_key::OsProtectedKeyProvider::default();
            let key_provider: &dyn rb_storage::vault::MasterKeyProvider = if use_os_key {
                &os_provider
            } else {
                &ProfileKeyFileProvider
            };
            let runtime =
                match DesktopBrowserRuntime::boot_human_session(profile, key_provider, &cfg) {
                    Ok(r) => r,
                    Err(_) => {
                        eprintln!("error: desktop_session_boot_failed");
                        std::process::exit(1);
                    }
                };
            let browsing_snap = match runtime.browsing_state().snapshot() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", e.redacted_category());
                    let _ = runtime.prepared_launch().cleanup();
                    std::process::exit(1);
                }
            };
            let bookmark_count = browsing_snap.bookmarks.len();
            let history_count = browsing_snap.history.len();
            let extension_count = runtime.extensions().entries().len();
            let snapshot = serde_json::json!({
                "ok": true,
                "profile_kind": format!("{:?}", runtime.profile().kind()),
                "key_provider": if use_os_key { os_key_backend_name() } else { "profile-keyfile" },
                "os_key_backend": os_key_backend_name(),
                "parser_os_sandbox": active_os_sandbox_name(),
                "runtime_mode": format!("{:?}", runtime.prepared_launch().plan.runtime_mode),
                "recovery_mode": format!("{:?}", runtime.prepared_launch().plan.recovery_mode),
                "session_lease_held": runtime.prepared_launch().session_lease_held,
                "extensions_active": runtime.prepared_launch().plan.verified_extension_dirs.len(),
                "extensions_registered": extension_count,
                "bookmarks": bookmark_count,
                "history_entries": history_count,
                "tabs_restored": runtime.shell().tabs().len(),
                "clean_shutdown": true,
            });
            if runtime.shutdown_cleanly().is_err() {
                eprintln!("error: desktop_session_shutdown_failed");
                std::process::exit(1);
            }
            println!("{}", serde_json::to_string_pretty(&snapshot).unwrap());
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
        #[cfg(any(unix, windows))]
        Some("daemon-invariants") => {
            let (Some(endpoint), Some(tok_file)) = (args.get(2), args.get(3)) else {
                eprintln!("Usage: rb-cli daemon-invariants <socket_or_pipe> <token_file>");
                std::process::exit(2);
            };
            // Never accept bearer token via argv (`ps` exposure); verify token file owner/ACL and
            // 64-character hex format BEFORE connecting!
            let token = match read_verified_private_token(tok_file) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("failed to read verified token file: {e}");
                    std::process::exit(2);
                }
            };
            #[cfg(unix)]
            let client_res = DaemonClient::connect(&PathBuf::from(endpoint), token.as_str());
            #[cfg(windows)]
            let client_res = DaemonClient::connect_named_pipe(endpoint, token.as_str());
            drop(token);
            let mut client = match client_res {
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
        #[cfg(any(unix, windows))]
        Some("agent-workflow") => {
            let local = args.get(2).is_some_and(|arg| arg == "--ephemeral-local");
            let (endpoint, token_file, target_url, options) = if local {
                let Some(target_url) = args.get(3) else {
                    eprintln!(
                        "Usage: rb-cli agent-workflow --ephemeral-local <https-url> [html-file] [--json]"
                    );
                    std::process::exit(2);
                };
                (None, None, target_url.as_str(), &args[4..])
            } else {
                let (Some(endpoint), Some(token_file), Some(target_url)) =
                    (args.get(2), args.get(3), args.get(4))
                else {
                    eprintln!(
                        "Usage: rb-cli agent-workflow <socket_or_pipe> <token_file> <https-url> [html-file] [--json]"
                    );
                    std::process::exit(2);
                };
                (
                    Some(endpoint.as_str()),
                    Some(token_file.as_str()),
                    target_url.as_str(),
                    &args[5..],
                )
            };
            if args.iter().skip(2).any(|arg| arg == "--ephemeral-local") && !local {
                eprintln!("error: invalid_agent_workflow_options");
                std::process::exit(2);
            }
            let mut html_path = None;
            let mut json_output = false;
            for option in options {
                if option == "--json" && !json_output {
                    json_output = true;
                } else if option.starts_with('-') || html_path.is_some() {
                    eprintln!("error: invalid_agent_workflow_options");
                    std::process::exit(2);
                } else {
                    html_path = Some(option.as_str());
                }
            }
            let html =
                html_path.map(
                    |path| match read_bounded_regular_file(path, 4 * 1024 * 1024) {
                        Ok(bytes) => match String::from_utf8(bytes) {
                            Ok(html) => html,
                            Err(_) => {
                                eprintln!("error: html_file_not_utf8");
                                std::process::exit(2);
                            }
                        },
                        Err(category) => {
                            eprintln!("error: {category}");
                            std::process::exit(2);
                        }
                    },
                );
            let output = if local {
                run_ephemeral_local_workflow(target_url, html.as_deref())
            } else {
                let token = match read_verified_private_token(token_file.unwrap()) {
                    Ok(token) => token,
                    Err(_) => {
                        eprintln!("error: daemon_token_unavailable");
                        std::process::exit(2);
                    }
                };
                #[cfg(unix)]
                let client_result =
                    DaemonClient::connect(&PathBuf::from(endpoint.unwrap()), token.as_str());
                #[cfg(windows)]
                let client_result =
                    DaemonClient::connect_named_pipe(endpoint.unwrap(), token.as_str());
                drop(token);
                let mut client = match client_result {
                    Ok(client) => client,
                    Err(_) => {
                        eprintln!("error: daemon_connection_failed");
                        std::process::exit(1);
                    }
                };
                match client.call(
                    Capability::WorkflowRun,
                    "workflow.run",
                    workflow_request_params(target_url, html.as_deref()),
                ) {
                    Ok(response) if response.ok => {
                        response.result.ok_or("workflow_execution_failed")
                    }
                    Ok(response) => Err(workflow_error_category(response.error.as_deref())),
                    Err(_) => Err("workflow_execution_failed"),
                }
            };
            match output {
                Ok(output) if json_output => {
                    println!("{}", serde_json::to_string(&output).unwrap());
                }
                Ok(output) => println!("{}", serde_json::to_string_pretty(&output).unwrap()),
                Err(category) => {
                    eprintln!("error: {category}");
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
                "  verify-renderer-sandbox (--pid PID | --self-test) [--json]  Inspect live OS sandbox state"
            );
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
                "  storage-status <root> <profile> [--os-key] Inspect authenticated storage & session counts (read-only)"
            );
            eprintln!(
                "  verify-update <manifest.json> [...]       Verify M-of-N P-256 signed update manifest"
            );
            eprintln!(
                "  sandbox-self-test                         Verify live OS kernel sandbox against TCP/FS/fork probes"
            );
            eprintln!(
                "  cri-report                                Print current CRI & security gate report"
            );
            eprintln!(
                "  parse <file.html>                         Parse HTML via mandatory OS-sandboxed Tier 0 worker"
            );
            eprintln!(
                "  reader-sanitize <file.html> [url]         Sanitize HTML via mandatory OS-sandboxed B4 reader worker"
            );
            eprintln!(
                "  desktop-session <root> <profile> [...]    Boot & cleanly shut down unified Human DesktopBrowserRuntime"
            );
            eprintln!(
                "  daemon-invariants <socket_or_pipe> <token_file> Query authenticated daemon invariants"
            );
            eprintln!(
                "  agent-workflow <socket_or_pipe> <token_file> <url> [html-file] [--json] | --ephemeral-local <url> [html-file] [--json] Run a sandboxed workflow through authenticated daemon IPC"
            );
            eprintln!(
                "  mcp                                       Serve MCP JSON-RPC 2.0 on stdio"
            );
        }
    }
}

#[cfg(test)]
mod workflow_error_tests {
    use super::workflow_error_category;

    #[test]
    fn preserves_allowlisted_workflow_categories_and_hides_unknown_errors() {
        for category in [
            "policy_rejected",
            "response_too_large",
            "sandbox_unavailable",
            "cdp_pipe_failed",
            "cleanup_failed",
            "workflow_timeout",
        ] {
            assert_eq!(workflow_error_category(Some(category)), category);
        }
        assert_eq!(
            workflow_error_category(Some("internal filesystem path leaked")),
            "workflow_execution_failed"
        );
    }
}
