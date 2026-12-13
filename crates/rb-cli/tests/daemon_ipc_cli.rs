//! Cross-platform CLI-to-daemon authenticated IPC integration tests (Unix UDS & Windows Named Pipe).

#[cfg(any(unix, windows))]
use std::process::Command;
#[cfg(any(unix, windows))]
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::thread;

#[cfg(any(unix, windows))]
use rb_agent_daemon::DaemonState;
#[cfg(any(unix, windows))]
use rb_core::crypto::SecretToken;
#[cfg(any(unix, windows))]
use rb_core::ipc::{AuthContext, Capability};

#[cfg(unix)]
#[test]
fn cli_daemon_invariants_validates_token_provenance_and_queries_unix_daemon() {
    use rb_agent_daemon::bind_and_serve_unix_socket;
    use rb_core::ipc::{bind_private_unix_socket, write_private_token_file};
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("rt").join("daemon.sock");
    let bound = bind_private_unix_socket(&sock_path).unwrap();

    let tok = SecretToken::generate().unwrap();
    let token_path = tmp.path().join("rt").join("daemon.token");
    write_private_token_file(&token_path, tok.as_str()).unwrap();

    let auth = AuthContext::new(tok, [Capability::GovernorRead]);
    let state = Arc::new(DaemonState::new(auth, tmp.path().join("profiles"), None).unwrap());
    let srv_state = Arc::clone(&state);
    let srv = thread::spawn(move || bind_and_serve_unix_socket(bound, srv_state, Some(1)));

    let cli = env!("CARGO_BIN_EXE_rb-cli");

    // 1. Loose 0644 token file MUST be rejected BEFORE connecting!
    let loose_tok = tmp.path().join("loose.token");
    std::fs::write(&loose_tok, "a".repeat(64)).unwrap();
    std::fs::set_permissions(&loose_tok, std::fs::Permissions::from_mode(0o644)).unwrap();
    let loose_out = Command::new(cli)
        .args([
            "daemon-invariants",
            sock_path.to_str().unwrap(),
            loose_tok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(loose_out.status.code(), Some(2));

    // 2. Malformed non-64-hex 0600 token file MUST be rejected BEFORE connecting!
    let bad_fmt = tmp.path().join("rt").join("bad.token");
    write_private_token_file(&bad_fmt, "not-a-valid-64-hex-token").unwrap();
    let bad_out = Command::new(cli)
        .args([
            "daemon-invariants",
            sock_path.to_str().unwrap(),
            bad_fmt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));

    // 3. Valid 0600 token file connects and returns ok: true!
    let ok_out = Command::new(cli)
        .args([
            "daemon-invariants",
            sock_path.to_str().unwrap(),
            token_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "rb-cli daemon-invariants failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let resp: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(resp["ok"], true);

    srv.join().unwrap().unwrap();
}

#[cfg(any(
    target_os = "macos",
    windows,
    all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[test]
fn cli_agent_workflow_ephemeral_local_uses_authenticated_daemon_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let html_path = tmp.path().join("input.html");
    std::fs::write(
        &html_path,
        r#"<html><body onload="bad()"><script>alert(1)</script><h1>CLI workflow</h1><a href="javascript:alert(1)" onclick="bad()">read</a></body></html>"#,
    )
    .unwrap();
    let cli = env!("CARGO_BIN_EXE_rb-cli");
    let output = Command::new(cli)
        .args([
            "agent-workflow",
            "--ephemeral-local",
            "https://example.com/",
            html_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "agent-workflow failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["cdp_mode"], "tier0_only");
    assert_eq!(result["profile_cleanup_completed"], true);
    assert!(result["semantic"]["policy_proof"]["os_sandbox"].is_string());
    assert!(result["reader"]["policy_proof"]["os_sandbox"].is_string());
    let sanitized = result["reader"]["sanitized_html"].as_str().unwrap();
    for forbidden in ["<script", "javascript:", "onload=", "onclick="] {
        assert!(!sanitized.contains(forbidden));
    }
}

#[cfg(unix)]
#[test]
fn cli_agent_workflow_connects_to_authenticated_unix_daemon() {
    use rb_agent_daemon::bind_and_serve_unix_socket;
    use rb_core::ipc::{bind_private_unix_socket, write_private_token_file};

    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("runtime").join("daemon.sock");
    let bound = bind_private_unix_socket(&socket).unwrap();
    let token = SecretToken::generate().unwrap();
    let token_file = tmp.path().join("runtime").join("daemon.token");
    write_private_token_file(&token_file, token.as_str()).unwrap();
    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let worker = worker_binary_path();
    let state =
        Arc::new(DaemonState::new(auth, tmp.path().join("profiles"), Some(worker)).unwrap());
    let server_state = Arc::clone(&state);
    let server = thread::spawn(move || bind_and_serve_unix_socket(bound, server_state, Some(1)));

    let input = tmp.path().join("input.html");
    std::fs::write(&input, "<h1>remote daemon</h1>").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .args([
            "agent-workflow",
            socket.to_str().unwrap(),
            token_file.to_str().unwrap(),
            "https://example.com/",
            input.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "authenticated daemon CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["profile_cleanup_completed"], true);
    assert_eq!(result["cdp_mode"], "tier0_only");
    server.join().unwrap().unwrap();
}

#[cfg(windows)]
#[test]
fn cli_daemon_invariants_validates_token_provenance_and_queries_windows_named_pipe_daemon() {
    use rb_agent_daemon::bind_and_serve_windows_pipe;
    use rb_core::win_ipc::{BoundPrivateRuntimeDir, bind_private_named_pipe};

    let tmp = tempfile::tempdir().unwrap();
    let bound_rt = BoundPrivateRuntimeDir::open_or_create(&tmp.path().join("rt")).unwrap();

    let tok = SecretToken::generate().unwrap();
    let nonce = SecretToken::generate().unwrap();
    let pipe_name = format!(r"\\.\pipe\rust-browser-cli-{}", &nonce.as_str()[..16]);
    let bound_pipe = bind_private_named_pipe(&pipe_name).unwrap();
    let token_path = bound_rt
        .write_token_file("daemon.token", tok.as_str())
        .unwrap();

    let auth = AuthContext::new(tok, [Capability::GovernorRead]);
    let state = Arc::new(DaemonState::new(auth, tmp.path().join("profiles"), None).unwrap());
    let srv_state = Arc::clone(&state);
    let srv = thread::spawn(move || bind_and_serve_windows_pipe(bound_pipe, srv_state, Some(1)));

    let cli = env!("CARGO_BIN_EXE_rb-cli");

    // 1. Default inherited-ACL token file MUST be rejected BEFORE connecting!
    let loose_tok = tmp.path().join("loose.token");
    std::fs::write(&loose_tok, "a".repeat(64)).unwrap();
    let loose_out = Command::new(cli)
        .args(["daemon-invariants", &pipe_name, loose_tok.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(loose_out.status.code(), Some(2));

    // 2. Malformed non-64-hex protected token file MUST be rejected BEFORE connecting!
    let bad_fmt = bound_rt
        .write_token_file("bad.token", "not-a-valid-64-hex-token")
        .unwrap();
    let bad_out = Command::new(cli)
        .args(["daemon-invariants", &pipe_name, bad_fmt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));

    // 3. Valid SE_DACL_PROTECTED 64-hex token file connects over Named Pipe and returns ok: true!
    let ok_out = Command::new(cli)
        .args([
            "daemon-invariants",
            &pipe_name,
            token_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "rb-cli daemon-invariants failed on Windows Named Pipe: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let resp: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(resp["ok"], true);

    srv.join().unwrap().unwrap();
    drop(bound_rt);
}

#[cfg(windows)]
#[test]
fn cli_agent_workflow_connects_to_authenticated_windows_daemon() {
    use rb_agent_daemon::bind_and_serve_windows_pipe;
    use rb_core::win_ipc::{BoundPrivateRuntimeDir, bind_private_named_pipe};

    let tmp = tempfile::tempdir().unwrap();
    let runtime = BoundPrivateRuntimeDir::open_or_create(&tmp.path().join("runtime")).unwrap();
    let token = SecretToken::generate().unwrap();
    let token_file = runtime
        .write_token_file("daemon.token", token.as_str())
        .unwrap();
    let nonce = SecretToken::generate().unwrap();
    let pipe = format!(
        r"\\.\pipe\rust-browser-cli-workflow-{}",
        &nonce.as_str()[..16]
    );
    let bound = bind_private_named_pipe(&pipe).unwrap();
    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let state = Arc::new(
        DaemonState::new(
            auth,
            tmp.path().join("profiles"),
            Some(worker_binary_path()),
        )
        .unwrap(),
    );
    let server_state = Arc::clone(&state);
    let server = thread::spawn(move || bind_and_serve_windows_pipe(bound, server_state, Some(1)));

    let input = tmp.path().join("input.html");
    std::fs::write(&input, "<h1>remote daemon</h1>").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .args([
            "agent-workflow",
            &pipe,
            token_file.to_str().unwrap(),
            "https://example.com/",
            input.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "authenticated daemon CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["profile_cleanup_completed"], true);
    assert_eq!(result["cdp_mode"], "tier0_only");
    server.join().unwrap().unwrap();
    drop(runtime);
}

#[cfg(any(
    target_os = "macos",
    windows,
    all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn worker_binary_path() -> std::path::PathBuf {
    let name = if cfg!(windows) {
        "rb-parser-worker.exe"
    } else {
        "rb-parser-worker"
    };
    let executable = std::env::current_exe().unwrap();
    executable
        .ancestors()
        .map(|ancestor| ancestor.join(name))
        .find(|path| path.is_file())
        .expect("sandboxed worker binary must be built")
}
