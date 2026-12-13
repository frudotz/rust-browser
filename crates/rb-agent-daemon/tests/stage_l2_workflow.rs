#![cfg(any(unix, windows))]

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

#[cfg(unix)]
use rb_agent_daemon::bind_and_serve_unix_socket;
#[cfg(windows)]
use rb_agent_daemon::bind_and_serve_windows_pipe;
use rb_agent_daemon::{AuditPeerIdentity, AuditReason, DaemonClient, DaemonState};
use rb_core::crypto::SecretToken;
#[cfg(unix)]
use rb_core::ipc::bind_private_unix_socket;
use rb_core::ipc::{AuthContext, Capability, IpcEnvelope};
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
fn workflow_pipe_mode_requires_capability_and_configured_launcher() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_text = token.as_str().to_string();
    let state = DaemonState::new(
        AuthContext::new(token, [Capability::WorkflowRun]),
        tmp.path().join("profiles"),
        Some(tmp.path().join("unused-worker")),
    )
    .unwrap();
    let request = IpcEnvelope {
        token: token_text,
        required_capability: Capability::WorkflowRun,
        request_id: 1,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>pipe requested</p>",
            "profile_kind":"Ephemeral",
            "cdp_mode":"pipe"
        }),
    };
    let (response, reason) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
    assert!(!response.ok);
    assert_eq!(reason, AuditReason::CapabilityDenied);

    let token = SecretToken::generate().unwrap();
    let token_text = token.as_str().to_string();
    let state = DaemonState::new_with_cdp_launcher(
        AuthContext::new(token, [Capability::WorkflowRun, Capability::CdpNavigate]),
        tmp.path().join("profiles-with-cdp"),
        Some(tmp.path().join("unused-worker")),
        tmp.path().join("missing-browser"),
    )
    .unwrap();
    let request = IpcEnvelope {
        token: token_text,
        required_capability: Capability::WorkflowRun,
        request_id: 2,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>pipe requested</p>",
            "profile_kind":"Ephemeral",
            "cdp_mode":"pipe"
        }),
    };
    let (response, _) = state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("cdp_pipe_failed"));
    assert_eq!(
        std::fs::read_dir(tmp.path().join("ephemeral-workflows"))
            .unwrap()
            .count(),
        0
    );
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
            cdp_session_id: None,
            cdp_mode: None,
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

#[test]
fn workflow_cdp_request_requires_cdp_navigate_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_text = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let state = DaemonState::new(auth, tmp.path().join("profiles"), None).unwrap();
    let request = IpcEnvelope {
        token: token_text,
        required_capability: Capability::WorkflowRun,
        request_id: 17,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>test</p>",
            "profile_kind":"Ephemeral",
            "cdp_session_id":"cdp-0123456789abcdef01234567"
        }),
    };
    let (response, reason) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("capability_denied"));
    assert_eq!(reason, AuditReason::CapabilityDenied);
}

#[test]
fn worker_admission_backpressure_blocks_reader_and_workflow_before_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_text = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::ReaderSanitize, Capability::WorkflowRun]);
    let state = DaemonState::new(auth, tmp.path().join("profiles"), None).unwrap();
    state.active_workers.store(
        rb_agent_daemon::MAX_CONCURRENT_WORKERS,
        std::sync::atomic::Ordering::Release,
    );

    for (capability, method, params) in [
        (
            Capability::ReaderSanitize,
            "reader.sanitize",
            json!({"url":"https://example.com/","html":"<p>x</p>"}),
        ),
        (
            Capability::WorkflowRun,
            "workflow.run",
            json!({
                "target_url":"https://example.com/",
                "html":"<p>x</p>",
                "profile_kind":"Ephemeral"
            }),
        ),
    ] {
        let request = IpcEnvelope {
            token: token_text.clone(),
            required_capability: capability,
            request_id: 1,
            method: method.into(),
            params,
        };
        let (response, reason) =
            state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
        assert!(!response.ok);
        assert_eq!(reason, AuditReason::BackpressureQueued);
    }
    assert_eq!(
        state
            .active_workers
            .load(std::sync::atomic::Ordering::Acquire),
        rb_agent_daemon::MAX_CONCURRENT_WORKERS
    );
}

#[test]
fn oversized_workflow_response_returns_stable_error_and_audits_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_text = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::WorkflowRun]);
    let state = DaemonState::new(
        auth,
        tmp.path().join("profiles"),
        Some(worker_binary_path()),
    )
    .unwrap();
    let html = format!("<p>{}</p>", "x".repeat(600_000));
    let request = IpcEnvelope {
        token: token_text,
        required_capability: Capability::WorkflowRun,
        request_id: 23,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":html,
            "profile_kind":"Ephemeral"
        }),
    };
    let (response, reason) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
    assert!(!response.ok);
    assert_eq!(response.error.as_deref(), Some("response_too_large"));
    assert_eq!(reason, AuditReason::ResponseTooLarge);
    let audit = state.audit_log.lock();
    assert!(!audit.back().unwrap().allowed);
    assert_eq!(audit.back().unwrap().reason, AuditReason::ResponseTooLarge);
}

#[test]
fn workflow_cdp_sessions_are_daemon_registered_and_paths_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let token = SecretToken::generate().unwrap();
    let token_string = token.as_str().to_string();
    let auth = AuthContext::new(token, [Capability::WorkflowRun, Capability::CdpNavigate]);
    let state = Arc::new(
        DaemonState::new(
            auth,
            tmp.path().join("profiles"),
            Some(worker_binary_path()),
        )
        .unwrap(),
    );
    let (session_id, profile) = state.workflow.reserve_cdp_profile().unwrap();
    assert!(session_id.starts_with("cdp-"));
    assert_eq!(profile.kind(), rb_core::profile::ProfileKind::Ephemeral);
    let profile_path = profile.data_dir().to_path_buf();
    state.workflow.discard_cdp_profile(&session_id).unwrap();
    assert!(!profile_path.exists());

    for endpoint in [
        "tcp://127.0.0.1:9222",
        "http://127.0.0.1:9222",
        "../escape.sock",
        "/tmp/alias.sock",
        "--remote-debugging-port=9222",
    ] {
        let request = IpcEnvelope {
            token: token_string.clone(),
            required_capability: Capability::WorkflowRun,
            request_id: 1,
            method: "workflow.run".into(),
            params: json!({
                "target_url":"https://example.com/",
                "html":"<p>no</p>",
                "profile_kind":"Ephemeral",
                "cdp_session_id":endpoint
            }),
        };
        let (response, _) =
            state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &request);
        assert!(
            !response.ok,
            "unsafe CDP session id was accepted: {endpoint}"
        );
        assert_eq!(response.error.as_deref(), Some("invalid_request"));
    }
    let raw_endpoint_fields = IpcEnvelope {
        token: token_string.clone(),
        required_capability: Capability::WorkflowRun,
        request_id: 4,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>no</p>",
            "profile_kind":"Ephemeral",
            "cdp_socket_path":"/tmp/daemon.sock",
            "cdp_endpoint":"tcp://127.0.0.1:9222",
            "chrome_args":["--remote-debugging-port=9222"]
        }),
    };
    let (response, _) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &raw_endpoint_fields);
    assert_eq!(response.error.as_deref(), Some("invalid workflow request"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let symlink_path = tmp.path().join("profile-symlink");
        symlink(tmp.path(), &symlink_path).unwrap();
        let symlink_profile = IpcEnvelope {
            token: token_string.clone(),
            required_capability: Capability::WorkflowRun,
            request_id: 5,
            method: "workflow.run".into(),
            params: json!({
                "target_url":"https://example.com/",
                "html":"<p>no</p>",
                "profile_kind":"Ephemeral",
                "profile_path":symlink_path
            }),
        };
        let (response, _) =
            state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &symlink_profile);
        assert_eq!(response.error.as_deref(), Some("invalid_request"));
    }

    let legacy_endpoint = IpcEnvelope {
        token: token_string.clone(),
        required_capability: Capability::WorkflowRun,
        request_id: 2,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>no</p>",
            "profile_kind":"Ephemeral",
            "cdp_pipe":{"transport":"pipe","endpoint":"/tmp/daemon.sock"}
        }),
    };
    let (response, _) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &legacy_endpoint);
    assert_eq!(response.error.as_deref(), Some("invalid workflow request"));

    let missing_registration = IpcEnvelope {
        token: token_string,
        required_capability: Capability::WorkflowRun,
        request_id: 3,
        method: "workflow.run".into(),
        params: json!({
            "target_url":"https://example.com/",
            "html":"<p>no</p>",
            "profile_kind":"Ephemeral",
            "cdp_session_id":"cdp-0123456789abcdef01234567"
        }),
    };
    let (response, _) =
        state.handle_envelope_with_reason(AuditPeerIdentity::UnixUid(1), &missing_registration);
    assert_eq!(response.error.as_deref(), Some("cdp_pipe_failed"));
}
