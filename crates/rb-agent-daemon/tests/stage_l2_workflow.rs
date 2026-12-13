#![cfg(any(unix, windows))]

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

#[cfg(unix)]
use rb_agent_daemon::bind_and_serve_unix_socket;
#[cfg(windows)]
use rb_agent_daemon::bind_and_serve_windows_pipe;
use rb_agent_daemon::{DaemonClient, DaemonState};
use rb_core::crypto::SecretToken;
#[cfg(unix)]
use rb_core::ipc::bind_private_unix_socket;
use rb_core::ipc::{AuthContext, Capability};
use serde_json::{Value, json};

fn worker_binary_path() -> PathBuf {
    let name = if cfg!(windows) {
        "rb-parser-worker.exe"
    } else {
        "rb-parser-worker"
    };
    let executable = std::env::current_exe().expect("test executable path");
    for ancestor in executable.ancestors() {
        let candidate = ancestor.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("sandboxed rb-parser-worker binary was not built");
}

fn response(
    client: &mut DaemonClient,
    capability: Capability,
    method: &str,
    params: Value,
) -> Value {
    let response = client.call(capability, method, params).unwrap();
    assert!(response.ok, "unexpected daemon error: {:?}", response.error);
    response.result.unwrap()
}

#[test]
fn authenticated_ipc_runs_sandboxed_reader_and_ephemeral_workflow_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_string = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::ReaderSanitize, Capability::WorkflowRun]);
    let profile_root = tmp.path().join("profiles");
    let state =
        Arc::new(DaemonState::new(auth, &profile_root, Some(worker_binary_path())).unwrap());

    #[cfg(unix)]
    let (endpoint, server) = {
        let socket = tmp.path().join("runtime").join("daemon.sock");
        let bound = bind_private_unix_socket(&socket).unwrap();
        let server_state = Arc::clone(&state);
        (
            socket.to_string_lossy().into_owned(),
            thread::spawn(move || bind_and_serve_unix_socket(bound, server_state, Some(2))),
        )
    };

    #[cfg(windows)]
    let (endpoint, server) = {
        use rb_core::win_ipc::bind_private_named_pipe;

        let nonce = SecretToken::generate().unwrap();
        let pipe = format!(r"\\.\pipe\rust-browser-stage-l2-{}", &nonce.as_str()[..16]);
        let bound = bind_private_named_pipe(&pipe).unwrap();
        let server_state = Arc::clone(&state);
        (
            pipe,
            thread::spawn(move || bind_and_serve_windows_pipe(bound, server_state, Some(2))),
        )
    };

    #[cfg(unix)]
    let mut unauthenticated =
        DaemonClient::connect(&PathBuf::from(&endpoint), "wrong-token").unwrap();
    #[cfg(windows)]
    let mut unauthenticated = DaemonClient::connect_named_pipe(&endpoint, "wrong-token").unwrap();
    let rejected = unauthenticated
        .call(
            Capability::ReaderSanitize,
            "reader.sanitize",
            json!({"url":"https://example.com/","html":"<p>no auth</p>"}),
        )
        .unwrap();
    assert!(!rejected.ok);
    drop(unauthenticated);

    #[cfg(unix)]
    let mut client =
        DaemonClient::connect(&PathBuf::from(&endpoint), token_string.clone()).unwrap();
    #[cfg(windows)]
    let mut client = DaemonClient::connect_named_pipe(&endpoint, token_string.clone()).unwrap();

    let hostile_html = r#"<html><body onload="bad()"><script>alert(1)</script><h1>Safe title</h1><p><a href="javascript:alert(1)" onclick="bad()">safe link</a></p></body></html>"#;
    let reader = response(
        &mut client,
        Capability::ReaderSanitize,
        "reader.sanitize",
        json!({"url":"https://example.com/page","html":hostile_html}),
    );
    assert!(reader["policy_proof"]["os_sandbox"].is_string());
    let sanitized = reader["sanitized_html"].as_str().unwrap();
    for forbidden in ["<script", "javascript:", "onload=", "onclick="] {
        assert!(
            !sanitized.contains(forbidden),
            "leaked {forbidden}: {sanitized}"
        );
    }

    let workflow = response(
        &mut client,
        Capability::WorkflowRun,
        "workflow.run",
        json!({
            "target_url":"https://example.com/page",
            "html":hostile_html,
            "profile_kind":"Ephemeral"
        }),
    );
    assert!(workflow["semantic"]["policy_proof"]["os_sandbox"].is_string());
    assert!(workflow["reader"]["policy_proof"]["os_sandbox"].is_string());
    assert_eq!(workflow["cdp_mode"], "tier0_only");
    assert_eq!(workflow["profile_cleanup_completed"], true);
    assert!(
        workflow["semantic"]["markdown"]
            .as_str()
            .unwrap()
            .contains("Safe title")
    );
    assert!(workflow["metrics"]["raw_html_bytes"].as_u64().unwrap() > 0);
    assert!(workflow["metrics"]["semantic_json_bytes"].as_u64().unwrap() > 0);
    assert!(
        workflow["metrics"]["sanitized_reader_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        workflow["audit_events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| { event.get("category") == Some(&Value::String("ok".into())) })
    );
    let ephemeral_root = tmp.path().join("ephemeral-workflows");
    assert_eq!(std::fs::read_dir(ephemeral_root).unwrap().count(), 0);

    let oversized_request = state
        .workflow
        .run(rb_agent_daemon::workflow::AgentWorkflowRequest {
            target_url: "https://example.com/".into(),
            html: Some("x".repeat(4 * 1024 * 1024 + 1)),
            profile_kind: rb_core::profile::ProfileKind::Ephemeral,
            profile_path: None,
            previous_hash: None,
            cdp_pipe: None,
        });
    assert!(matches!(
        oversized_request,
        Err(rb_agent_daemon::workflow::AgentWorkflowError::InvalidRequest)
    ));

    for blocked_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1/",
        "file:///etc/passwd",
    ] {
        let rejected = client
            .call(
                Capability::WorkflowRun,
                "workflow.run",
                json!({
                    "target_url":blocked_url,
                    "html":"<p>blocked</p>",
                    "profile_kind":"Ephemeral"
                }),
            )
            .unwrap();
        assert!(!rejected.ok);
    }
    let human_profile = client
        .call(
            Capability::WorkflowRun,
            "workflow.run",
            json!({
                "target_url":"https://example.com/",
                "html":"<p>blocked</p>",
                "profile_kind":"Human",
                "profile_path":"/tmp/human-profile"
            }),
        )
        .unwrap();
    assert!(!human_profile.ok);
    let oversized = client.call(
        Capability::WorkflowRun,
        "workflow.run",
        json!({
            "target_url":"https://example.com/",
            "html":"x".repeat(4 * 1024 * 1024 + 1),
            "profile_kind":"Ephemeral"
        }),
    );
    assert!(oversized.is_err());

    drop(client);
    server.join().unwrap().unwrap();
    let audit = state.audit_log.lock();
    assert!(
        audit
            .iter()
            .any(|entry| entry.reason == rb_agent_daemon::AuditReason::AuthFailed)
    );
    let serialized_audit = serde_json::to_string(&*audit).unwrap();
    assert!(!serialized_audit.contains(&token_string));
}

#[cfg(unix)]
#[test]
fn workflow_runs_typed_cdp_pipe_exchange_and_rejects_tcp_cdp() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let tmp = tempfile::tempdir().unwrap();
    let cdp_root = tmp.path().join("cdp-pipes");
    std::fs::create_dir_all(&cdp_root).unwrap();
    let endpoint = cdp_root.join("mock-cdp.sock");
    let listener = UnixListener::bind(&endpoint).unwrap();
    let target_url = "https://example.com/cdp-page";

    let responder = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut frame = Vec::new();
            if reader.read_until(0, &mut frame).unwrap() == 0 {
                break;
            }
            if frame.last() == Some(&0) {
                frame.pop();
            }
            let request: Value = serde_json::from_slice(&frame).unwrap();
            let id = request["id"].as_u64().unwrap();
            let method = request["method"].as_str().unwrap();
            let result = match method {
                "Target.getTargets" => json!({
                    "targetInfos": [{ "type": "page", "targetId": "page-1" }]
                }),
                "Target.attachToTarget" => json!({ "sessionId": "page-session-1" }),
                "Page.navigate" => json!({ "frameId": "frame-1" }),
                "Runtime.evaluate" => json!({
                    "result": { "type": "string", "value": target_url }
                }),
                other => panic!("unexpected CDP method: {other}"),
            };
            let response = serde_json::to_vec(&json!({ "id": id, "result": result })).unwrap();
            stream.write_all(&response).unwrap();
            stream.write_all(&[0]).unwrap();
            stream.flush().unwrap();
            if method == "Runtime.evaluate" {
                break;
            }
        }
    });

    let token = SecretToken::generate().unwrap();
    let token_string = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let state = Arc::new(
        DaemonState::new(
            auth,
            tmp.path().join("profiles"),
            Some(worker_binary_path()),
        )
        .unwrap(),
    );

    let socket = tmp.path().join("runtime").join("daemon.sock");
    let bound = bind_private_unix_socket(&socket).unwrap();
    let server_state = Arc::clone(&state);
    let server = thread::spawn(move || bind_and_serve_unix_socket(bound, server_state, Some(1)));
    let mut client = DaemonClient::connect(&socket, token_string).unwrap();

    let workflow = response(
        &mut client,
        Capability::WorkflowRun,
        "workflow.run",
        json!({
            "target_url": target_url,
            "html":"<html><body><h1>Pipe fixture</h1></body></html>",
            "profile_kind":"Ephemeral",
            "cdp_pipe":{
                "transport":"pipe",
                "endpoint":endpoint.to_string_lossy()
            }
        }),
    );
    assert_eq!(workflow["cdp_mode"], "pipe");

    for endpoint in [
        "tcp://127.0.0.1:9222",
        "--remote-debugging-port=9222",
        "http://127.0.0.1:9222",
    ] {
        let rejected = client
            .call(
                Capability::WorkflowRun,
                "workflow.run",
                json!({
                    "target_url": target_url,
                    "html":"<p>no</p>",
                    "profile_kind":"Ephemeral",
                    "cdp_pipe":{
                        "transport":"pipe",
                        "endpoint":endpoint
                    }
                }),
            )
            .unwrap();
        assert!(!rejected.ok, "TCP CDP endpoint was accepted: {endpoint}");
    }

    drop(client);
    responder.join().unwrap();
    server.join().unwrap().unwrap();
}
