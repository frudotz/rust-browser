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
