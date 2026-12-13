//! Phase 1 / Stage C — Hardened B1 Security & Integration Verification Suite
//! (Covers Codex review findings #1–#17 with real OS boundaries).

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::thread;

#[cfg(unix)]
use rb_agent_daemon::{DaemonClient, DaemonState, serve_unix_socket};
#[cfg(target_os = "macos")]
use rb_cdp::{CdpError, CdpLaunchConfig, CdpPipeClient};
#[cfg(unix)]
use rb_core::crypto::SecretToken;
#[cfg(unix)]
use rb_core::ipc::{AuthContext, Capability};
#[cfg(target_os = "macos")]
use rb_core::net_policy::NetworkPolicy;
#[cfg(target_os = "macos")]
use rb_core::profile::{ProfileKind, ProfileManager};
#[cfg(target_os = "macos")]
use rb_governor::{GovernorConfig, MemoryPressure, ResourceGovernor, TrackedTab};
#[cfg(unix)]
use rb_governor::{SignalState, TabLiveProbe};
#[cfg(target_os = "macos")]
use rb_parser_worker::ParseRequest;
#[cfg(target_os = "macos")]
use rb_parser_worker::sandbox::{build_sandboxed_command, run_sandboxed_parse};
#[cfg(unix)]
use serde_json::json;

#[cfg(target_os = "macos")]
fn worker_binary_path() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join("rb-parser-worker");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("rb-parser-worker")
}

#[cfg(not(target_os = "macos"))]
#[test]
fn b1_non_macos_parser_sandbox_fails_closed() {
    let err = rb_parser_worker::sandbox::build_sandboxed_command(
        std::path::Path::new("rb-parser-worker"),
        &[],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        rb_parser_worker::sandbox::SandboxError::UnsupportedPlatform
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn b1_parser_worker_seatbelt_permission_denied_against_live_tcp_and_fs() {
    let bin = worker_binary_path();
    assert!(
        bin.is_file(),
        "rb-parser-worker binary missing: {}",
        bin.display()
    );

    // Bind a REAL listening TCP socket on 127.0.0.1 so an unsandboxed connect WOULD succeed!
    // Inside Seatbelt, connecting to this live port MUST specifically fail with PermissionDenied!
    let live_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_port = live_tcp.local_addr().unwrap().port();
    let port_str = live_port.to_string();

    let mut probe_cmd = build_sandboxed_command(&bin, &["--self-test-sandbox-escape", &port_str])
        .expect("build Seatbelt command");
    probe_cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let probe_child = {
        let _spawn_guard = rb_core::acquire_spawn_fd_lock();
        probe_cmd.spawn().expect("spawn sandbox-exec self-test")
    };
    let out = probe_child
        .wait_with_output()
        .expect("wait for sandbox-exec self-test");
    assert!(
        out.status.success(),
        "sandbox escape self-test failed (exit={:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse self-test JSON");
    assert_eq!(report["etc_read_permission_denied"], true);
    assert_eq!(report["tmp_write_permission_denied"], true);
    assert_eq!(report["tcp_connect_permission_denied"], true);
    assert_eq!(report["subprocess_spawn_permission_denied"], true);
    assert_eq!(report["all_permission_denied"], true);
    drop(live_tcp);

    // Positive proof inside the same parameterized Seatbelt sandbox
    let doc = run_sandboxed_parse(
        &bin,
        &ParseRequest {
            url: "https://example.com/article".into(),
            html: r#"<html><head><title>Sandbox OK</title></head><body>
                <h1>Clean Title</h1>
                <input type="password" value="TOP_SECRET_PW">
                <a href="https://example.com/next">Next Page</a>
            </body></html>"#
                .into(),
            previous_hash: None,
        },
    )
    .expect("sandboxed semantic parse must succeed");
    assert_eq!(doc.title, "Sandbox OK");
    assert!(!doc.markdown.contains("TOP_SECRET_PW"));
    assert_eq!(doc.stats.redacted_sensitive_inputs, 1);
}

#[cfg(unix)]
#[test]
fn b1_authenticated_ipc_missing_worker_fail_closed_ephemeral_cleanup_and_backpressure() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_dir = tmp.path().join("ipc");
    let sock_path = sock_dir.join("daemon.sock");
    let prof_dir = tmp.path().join("profiles");

    let tok = SecretToken::generate().unwrap();
    let valid_token = tok.as_str().to_string();
    let auth = AuthContext::new(
        tok,
        [
            Capability::GovernorRead,
            Capability::GovernorEvict,
            Capability::ParseSemantic,
            Capability::SessionManage,
        ],
    );
    // Deliberately set worker_bin = None to prove parse.semantic FAILS CLOSED (no in-process fallback!)
    let state = Arc::new(DaemonState::new(auth, &prof_dir, None).unwrap());

    let srv_state = Arc::clone(&state);
    let srv_sock = sock_path.clone();
    let handle = thread::spawn(move || serve_unix_socket(&srv_sock, srv_state, Some(3)));

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }

    let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    // Conn 1: wrong bearer token rejected
    let mut bad = DaemonClient::connect(&sock_path, "wrong-token").unwrap();
    assert!(
        !bad.call(Capability::GovernorRead, "daemon.invariants", json!({}))
            .unwrap()
            .ok
    );
    drop(bad);

    // Conn 2: missing worker fails closed, human profile rejected, ephemeral session created & destroyed!
    let mut client = DaemonClient::connect(&sock_path, &valid_token).unwrap();

    // Missing worker MUST fail closed (Codex #1)
    let no_worker = client
        .call(
            Capability::ParseSemantic,
            "parse.semantic",
            json!({"url": "https://example.com/", "html": "<h1>x</h1>"}),
        )
        .unwrap();
    assert!(
        !no_worker.ok,
        "parse.semantic must fail closed without sandboxed worker"
    );

    // Human profile creation MUST be rejected
    let human_denied = client
        .call(
            Capability::SessionManage,
            "session.create",
            json!({"id": "main", "kind": "Human"}),
        )
        .unwrap();
    assert!(!human_denied.ok);

    // Create & close Ephemeral session -> opaque ID + directory destroyed on close (Codex #13)
    let created = client
        .call(
            Capability::SessionManage,
            "session.create",
            json!({"kind": "Ephemeral"}),
        )
        .unwrap();
    assert!(created.ok);
    let sid = created.result.as_ref().unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(sid.starts_with("sess-"));
    let eph_dir = prof_dir.join(format!("ephemeral-{sid}"));
    assert!(eph_dir.is_dir());

    let closed = client
        .call(
            Capability::SessionManage,
            "session.close",
            json!({"session_id": sid}),
        )
        .unwrap();
    assert!(closed.ok);
    assert_eq!(closed.result.unwrap()["ephemeral_destroyed"], true);
    assert!(
        !eph_dir.exists(),
        "ephemeral directory must be removed on close"
    );

    // GovernorRead evaluation MUST NOT mutate global admission_backpressure (Codex PR #1 #3)
    let mut big_protected = TabLiveProbe::all_unknown();
    big_protected.form_dirty = SignalState::Active;
    let gov_resp = client
        .call(
            Capability::GovernorRead,
            "governor.evaluate",
            json!({
                "pressure": "Critical",
                "tabs": [{
                    "tab_id": "t1",
                    "origin": "https://a.example",
                    "footprint_mib": 600.0,
                    "last_used_epoch_sec": 1,
                    "live_probe": big_protected
                }]
            }),
        )
        .unwrap();
    assert!(gov_resp.ok);
    assert_eq!(gov_resp.result.unwrap()["queue_new_work"], true);
    assert!(
        !state
            .admission_backpressure
            .load(std::sync::atomic::Ordering::Relaxed),
        "read-only GovernorRead must NOT mutate admission_backpressure"
    );

    // Privileged GovernorEvict explicitly applies backpressure -> blocks session.create!
    let applied = client
        .call(
            Capability::GovernorEvict,
            "governor.apply_backpressure",
            json!({"queue_new_work": true}),
        )
        .unwrap();
    assert!(applied.ok);

    let queued = client
        .call(
            Capability::SessionManage,
            "session.create",
            json!({"kind": "Ephemeral"}),
        )
        .unwrap();
    assert!(
        !queued.ok,
        "admission backpressure must block new session creation"
    );
    drop(client);

    // Conn 3: method/capability mismatch rejected
    let mut c3 = DaemonClient::connect(&sock_path, &valid_token).unwrap();
    let mis = c3
        .call(
            Capability::GovernorRead,
            "session.create",
            json!({"kind": "Ephemeral"}),
        )
        .unwrap();
    assert!(!mis.ok);
    drop(c3);

    handle.join().unwrap().unwrap();

    // Audit log is bounded & enum-only (zero raw token or arbitrary strings!)
    let dumped = serde_json::to_string(&*state.audit_log.lock()).unwrap();
    assert!(!dumped.contains(&valid_token));
}

#[cfg(target_os = "macos")]
#[test]
fn b1_real_chrome_private_cdp_pipe_blocks_untrusted_nav_and_protects_dirty_form() {
    let chrome = PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
    assert!(
        chrome.exists(),
        "Chrome 158 prerequisite missing at {} — do not silently pass",
        chrome.display()
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let body = r#"<!doctype html><html><head><title>B1 Dirty Form</title></head><body>
                <textarea id="draft">Initial</textarea>
                <script>document.getElementById('draft').value = 'Unsaved user work';</script>
            </body></html>"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let mgr = ProfileManager::new(tmp.path()).unwrap();
    let agent_profile = mgr
        .open_or_create(ProfileKind::Agent, "b1-cdp-test")
        .unwrap();

    let cfg = CdpLaunchConfig {
        chrome_binary: chrome,
        headless: true,
        net_policy: NetworkPolicy {
            allow_http: true,
            allow_loopback_for_tests: true,
            ..Default::default()
        },
        allowed_local_fixture_port: Some(port),
        ..Default::default()
    };

    let mut cdp =
        CdpPipeClient::launch(agent_profile, cfg).expect("launch Chrome over FD 3/4 pipe");
    let sid = cdp.attach_initial_page().expect("attach initial page");

    // 1. Dangerous schemes, IMDS, AND untrusted external URLs ALL fail closed! (Codex #2)
    assert!(cdp.safe_navigate(&sid, "file:///etc/passwd").is_err());
    assert!(
        cdp.safe_navigate(&sid, "https://169.254.169.254/latest/meta-data/")
            .is_err()
    );
    assert!(matches!(
        cdp.safe_navigate(&sid, "http://127.0.0.1:1/other-port"),
        Err(CdpError::UntrustedNavigationDisabled)
    ));

    // 2. Navigate to explicit allowlisted local fixture over private FD 3/4 pipe
    let url = format!("http://127.0.0.1:{port}/");
    cdp.safe_navigate(&sid, &url).unwrap();
    assert!(cdp.wait_document_complete(&sid, 40));

    // 3. Live probe detects dirty textarea AND leaves unmeasured signals as SignalState::Unknown (Codex #5)
    let live_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert_eq!(live_probe.form_dirty, SignalState::Active);
    assert_eq!(live_probe.websocket_open, SignalState::Unknown);
    assert!(live_probe.is_protected());

    let gov = ResourceGovernor::new(GovernorConfig {
        budget_mib: 50.0,
        ..Default::default()
    });
    let plan = gov.evaluate(
        &[TrackedTab {
            tab_id: "chrome-dirty-1".into(),
            origin: url,
            footprint_mib: 120.0,
            last_used_epoch_sec: 1,
            live_probe,
        }],
        MemoryPressure::Critical,
    );
    assert!(plan.evict_tab_ids.is_empty());
    assert!(plan.queue_new_work);

    cdp.close();
    let _ = srv_thread.join();
}
