//! Stage L2 — end-to-end Ephemeral agent workflow over authenticated IPC
//! (Unix 0600 UDS on Linux/macOS, Protected Named Pipe on Windows).

#![cfg(any(unix, windows))]

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use rb_agent_daemon::workflow::{
    AgentWorkflowOrchestrator, InspectRequest, LiveBrowseRequest, MAX_WORKFLOW_AUDIT_ENTRIES,
    WorkflowAuditLog, WorkflowReason, WorkflowStep,
};
use rb_agent_daemon::{DaemonClient, DaemonState};
use rb_core::crypto::{SecretToken, sha256_hex};
use rb_core::ipc::{AuthContext, Capability, IpcResponse};
use rb_core::net_policy::NetworkPolicy;
use rb_core::policy::ExternalAuthPolicy;
use rb_core::profile::{ProfileKind, ProfileManager};
use rb_governor::{GovernorConfig, ResourceGovernor};
use rb_parser_worker::sandbox::active_os_sandbox_name;
use serde_json::{Value, json};

const QUERY_SECRET: &str = "supersecret-query-value-9f3a";

fn worker_binary_path() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "rb-parser-worker.exe"
    } else {
        "rb-parser-worker"
    };
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("rb-parser-worker binary not found (run `cargo build --workspace --bins` first)");
}

struct Harness {
    endpoint: String,
    token: String,
    state: Arc<DaemonState>,
    prof_dir: PathBuf,
    #[allow(dead_code)]
    token_file: PathBuf,
    #[cfg(windows)]
    _runtime: rb_core::win_ipc::BoundPrivateRuntimeDir,
    _tmp: tempfile::TempDir,
}

impl Harness {
    fn start(worker: Option<PathBuf>, caps: &[Capability]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let prof_dir = tmp.path().join("profiles");
        let tok = SecretToken::generate().unwrap();
        let token = tok.as_str().to_string();
        let auth = AuthContext::new(tok, caps.iter().copied());
        let state = Arc::new(DaemonState::new(auth, &prof_dir, worker).unwrap());
        let srv_state = Arc::clone(&state);

        #[cfg(unix)]
        {
            use rb_core::ipc::{bind_private_unix_socket, write_private_token_file};
            let sock_path = tmp.path().join("ipc").join("daemon.sock");
            let bound = bind_private_unix_socket(&sock_path).unwrap();
            let token_file = tmp.path().join("ipc").join("daemon.token");
            write_private_token_file(&token_file, &token).unwrap();
            // Detached server (bounded to 64 connections); torn down with the test process.
            thread::spawn(move || {
                rb_agent_daemon::bind_and_serve_unix_socket(bound, srv_state, Some(64))
            });
            Self {
                endpoint: sock_path.to_str().unwrap().to_string(),
                token,
                state,
                prof_dir,
                token_file,
                _tmp: tmp,
            }
        }
        #[cfg(windows)]
        {
            use rb_core::win_ipc::{BoundPrivateRuntimeDir, bind_private_named_pipe};
            let runtime = BoundPrivateRuntimeDir::open_or_create(&tmp.path().join("rt")).unwrap();
            let nonce = SecretToken::generate().unwrap();
            let pipe_name = format!(r"\\.\pipe\rust-browser-l2-{}", &nonce.as_str()[..16]);
            let bound = bind_private_named_pipe(&pipe_name).unwrap();
            let token_file = runtime.write_token_file("daemon.token", &token).unwrap();
            thread::spawn(move || {
                rb_agent_daemon::bind_and_serve_windows_pipe(bound, srv_state, Some(64))
            });
            Self {
                endpoint: pipe_name,
                token,
                state,
                prof_dir,
                token_file,
                _runtime: runtime,
                _tmp: tmp,
            }
        }
    }

    fn client(&self) -> DaemonClient {
        #[cfg(unix)]
        {
            DaemonClient::connect(std::path::Path::new(&self.endpoint), &self.token).unwrap()
        }
        #[cfg(windows)]
        {
            DaemonClient::connect_named_pipe(&self.endpoint, &self.token).unwrap()
        }
    }

    fn ephemeral_dirs(&self) -> Vec<String> {
        std::fs::read_dir(&self.prof_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with("ephemeral-"))
                    .collect()
            })
            .unwrap_or_default()
    }
}

const ALL_CAPS: [Capability; 4] = [
    Capability::GovernorRead,
    Capability::GovernorEvict,
    Capability::ParseSemantic,
    Capability::SessionManage,
];

fn call(c: &mut DaemonClient, cap: Capability, method: &str, params: Value) -> IpcResponse {
    c.call(cap, method, params).expect("IPC call")
}

const ARTICLE: &str = r#"<html><head><title>Agent Article</title><script>alert(1)</script></head>
<body><article><h1 onclick="pwn()">Hello Agent</h1>
<a href="https://example.com/next">Next</a><a href="javascript:evil()">Bad</a>
<img src="https://tracker.example/p.png"><form><input type="password" value="hunter2"></form></article></body></html>"#;

fn article_url() -> String {
    format!("https://example.com/post?token={QUERY_SECRET}#frag")
}

#[test]
fn l2_rejects_human_ssrf_dangerous_schemes_and_high_risk_actions_over_ipc() {
    let h = Harness::start(Some(worker_binary_path()), &ALL_CAPS);
    let mut c = h.client();

    // Human profile forbidden at session.create AND at the workflow.
    let human = call(
        &mut c,
        Capability::SessionManage,
        "session.create",
        json!({"kind": "Human", "id": "main"}),
    );
    assert!(!human.ok);
    for kind in ["Human", "Agent"] {
        let r = call(
            &mut c,
            Capability::ParseSemantic,
            "workflow.inspect_page",
            json!({"url": "https://example.com/", "html": "<h1>x</h1>", "kind": kind}),
        );
        assert!(!r.ok, "workflow must refuse kind={kind}");
    }
    let unknown_kind = call(
        &mut c,
        Capability::ParseSemantic,
        "workflow.inspect_page",
        json!({"url": "https://example.com/", "html": "<h1>x</h1>", "kind": "Root"}),
    );
    assert!(!unknown_kind.ok);

    // SSRF / private / IMDS / dangerous schemes rejected for the workflow AND parse/reader RPCs.
    let bad_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/",
        "https://localhost/",
        "https://[::1]/",
        "https://10.0.0.1/",
        "https://192.168.1.1/",
        "https://metadata.google.internal/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "https://user:pw@example.com/",
    ];
    for url in bad_urls {
        for (cap, method) in [
            (Capability::ParseSemantic, "workflow.inspect_page"),
            (Capability::ParseSemantic, "parse.semantic"),
            (Capability::ParseSemantic, "reader.sanitize"),
        ] {
            let r = call(
                &mut c,
                cap,
                method,
                json!({"url": url, "html": "<h1>x</h1>"}),
            );
            assert!(!r.ok, "{method} must reject {url}");
        }
    }

    // High-risk / unknown actions fail closed even for a clean URL.
    for action in [
        "SubmitForm",
        "DownloadFile",
        "ClipboardWrite",
        "AccessHumanProfile",
        "Bogus",
    ] {
        let r = call(
            &mut c,
            Capability::ParseSemantic,
            "workflow.inspect_page",
            json!({"url": "https://example.com/", "html": "<h1>x</h1>", "action": action}),
        );
        assert!(!r.ok, "action {action} must be rejected");
    }

    // Unknown session_id rejected.
    let unknown_sid = call(
        &mut c,
        Capability::ParseSemantic,
        "workflow.inspect_page",
        json!({"url": "https://example.com/", "html": "<h1>x</h1>", "session_id": "sess-nope"}),
    );
    assert!(!unknown_sid.ok);

    // Nothing leaked on disk and every rejection is enum-audited.
    assert!(h.ephemeral_dirs().is_empty());
    let wlog = h.state.workflow_audit.snapshot();
    assert!(
        wlog.iter()
            .any(|e| e.step == WorkflowStep::UrlPolicy && !e.ok)
    );
    assert!(
        wlog.iter()
            .any(|e| e.step == WorkflowStep::ActionPolicy && !e.ok)
    );
    assert!(wlog.iter().any(|e| e.step == WorkflowStep::ProfileGate
        && e.reason == WorkflowReason::HumanProfileForbidden));
}

#[test]
fn l2_workflow_requires_session_manage_capability() {
    let h = Harness::start(
        Some(worker_binary_path()),
        &[Capability::GovernorRead, Capability::ParseSemantic],
    );
    let mut c = h.client();
    let r = call(
        &mut c,
        Capability::ParseSemantic,
        "workflow.inspect_page",
        json!({"url": "https://example.com/", "html": "<h1>x</h1>"}),
    );
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("SessionManage"));
    assert!(h.ephemeral_dirs().is_empty());
}

#[test]
fn l2_missing_sandboxed_worker_fails_closed_for_parse_reader_and_workflow() {
    let h = Harness::start(None, &ALL_CAPS);
    let mut c = h.client();
    for (cap, method) in [
        (Capability::ParseSemantic, "parse.semantic"),
        (Capability::ParseSemantic, "reader.sanitize"),
        (Capability::ParseSemantic, "workflow.inspect_page"),
    ] {
        let r = call(
            &mut c,
            cap,
            method,
            json!({"url": "https://example.com/", "html": "<h1>x</h1>"}),
        );
        assert!(!r.ok, "{method} must fail closed without worker");
        assert!(
            r.error.as_deref().unwrap().contains("fail-closed"),
            "{method}: {:?}",
            r.error
        );
    }
    // The workflow gates on the sandbox BEFORE creating any session directory.
    assert!(h.ephemeral_dirs().is_empty());
    let status = call(
        &mut c,
        Capability::GovernorRead,
        "workflow.status",
        json!({}),
    );
    assert!(status.ok);
    assert_eq!(status.result.unwrap()["worker_available"], false);
}

#[test]
fn l2_live_sandboxed_workflow_end_to_end_over_authenticated_ipc() {
    if active_os_sandbox_name().is_none() {
        return; // unsupported platform: fail-closed path is covered above
    }
    let h = Harness::start(Some(worker_binary_path()), &ALL_CAPS);
    let mut c = h.client();
    let mut transcript = String::new();

    // Direct reader.sanitize + parse.semantic through the daemon.
    let reader = call(
        &mut c,
        Capability::ParseSemantic,
        "reader.sanitize",
        json!({"url": article_url(), "html": ARTICLE}),
    );
    assert!(reader.ok, "{:?}", reader.error);
    let r = reader.result.clone().unwrap();
    assert!(r["policy_proof"]["os_sandbox"].as_str().is_some());
    assert!(!r["sanitized_html"].as_str().unwrap().contains("<script"));
    transcript += &serde_json::to_string(&reader).unwrap();
    let parse = call(
        &mut c,
        Capability::ParseSemantic,
        "parse.semantic",
        json!({"url": article_url(), "html": ARTICLE}),
    );
    assert!(parse.ok, "{:?}", parse.error);
    transcript += &serde_json::to_string(&parse).unwrap();

    // Daemon-managed Ephemeral session -> workflow inside it -> governor -> close.
    let created = call(
        &mut c,
        Capability::SessionManage,
        "session.create",
        json!({"kind": "Ephemeral"}),
    );
    assert!(created.ok);
    let sid = created.result.unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let eph_dir = h.prof_dir.join(format!("ephemeral-{sid}"));
    assert!(eph_dir.is_dir());

    let wf = call(
        &mut c,
        Capability::ParseSemantic,
        "workflow.inspect_page",
        json!({"session_id": sid, "url": article_url(), "html": ARTICLE}),
    );
    assert!(wf.ok, "{:?}", wf.error);
    transcript += &serde_json::to_string(&wf).unwrap();
    let w = wf.result.unwrap();
    assert_eq!(w["workflow"], "agent.ephemeral.inspect_page");
    assert_eq!(w["session_kind"], "Ephemeral");
    assert_eq!(w["session_owned"], false);
    assert_eq!(w["session_destroyed"], false);
    assert_eq!(w["url_sanitized"], "https://example.com/post");
    assert_eq!(w["host"], "example.com");
    assert_eq!(w["proxy"]["loopback_only"], true);
    assert_eq!(w["proxy"]["unauthenticated_rejected"], true);
    assert_eq!(w["proxy"]["ssrf_targets_blocked"], true);
    assert!(w["os_sandbox"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(w["reader"]["policy_proof"]["os_sandbox"].as_str().is_some());
    assert_eq!(w["reader"]["policy_proof"]["network_disabled"], true);
    let sem_sha = w["semantic"]["content_sha256"].as_str().unwrap();
    let rd_sha = w["reader"]["content_sha256"].as_str().unwrap();
    assert_eq!(sem_sha.len(), 64);
    assert_eq!(rd_sha.len(), 64);
    let expect = sha256_hex(
        format!(
            "rb-workflow-v1\n{}\n{sem_sha}\n{rd_sha}",
            w["reader"]["source_url"].as_str().unwrap()
        )
        .as_bytes(),
    );
    assert_eq!(w["workflow_sha256"], expect);
    let html = w["reader"]["sanitized_html"].as_str().unwrap();
    assert!(html.contains("Hello Agent"));
    assert!(!html.contains("onclick") && !html.contains("tracker.example"));
    assert!(
        w["semantic"]["markdown"]
            .as_str()
            .unwrap()
            .contains("Hello Agent")
    );
    let steps: Vec<&str> = w["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    for want in [
        "ProfileGate",
        "UrlPolicy",
        "ActionPolicy",
        "SandboxGate",
        "SessionCreate",
        "ProxyStart",
        "ProxySelfCheck",
        "ParseSemantic",
        "ReaderSanitize",
        "SessionClose",
    ] {
        assert!(steps.contains(&want), "missing step {want}: {steps:?}");
    }
    // Adopted daemon session survives the workflow until explicit close.
    assert!(eph_dir.is_dir());

    let gov = call(
        &mut c,
        Capability::GovernorRead,
        "governor.evaluate",
        json!({"pressure": "Normal", "tabs": []}),
    );
    assert!(gov.ok);

    let closed = call(
        &mut c,
        Capability::SessionManage,
        "session.close",
        json!({"session_id": sid}),
    );
    assert!(closed.ok);
    assert_eq!(closed.result.unwrap()["ephemeral_destroyed"], true);
    assert!(!eph_dir.exists());

    // One-shot workflow owns and destroys its Ephemeral session (RAII) before replying.
    let oneshot = call(
        &mut c,
        Capability::ParseSemantic,
        "workflow.inspect_page",
        json!({"url": article_url(), "html": ARTICLE}),
    );
    assert!(oneshot.ok, "{:?}", oneshot.error);
    transcript += &serde_json::to_string(&oneshot).unwrap();
    let o = oneshot.result.unwrap();
    assert_eq!(o["session_owned"], true);
    assert_eq!(o["session_destroyed"], true);
    assert!(h.ephemeral_dirs().is_empty());

    let status = call(
        &mut c,
        Capability::GovernorRead,
        "workflow.status",
        json!({}),
    );
    assert!(status.ok);
    let st = status.result.unwrap();
    assert_eq!(st["worker_available"], true);
    assert_eq!(st["human_profile_allowed"], false);
    assert!(st["workflow_runs"].as_u64().unwrap() >= 2);
    transcript += &st.to_string();

    // Secrets never appear in any response, the daemon AuditLog, or the workflow AuditLog.
    transcript += &serde_json::to_string(&*h.state.audit_log.lock()).unwrap();
    transcript += &serde_json::to_string(&h.state.workflow_audit.snapshot()).unwrap();
    for needle in [
        h.token.as_str(),
        QUERY_SECRET,
        "hunter2",
        "Proxy-Authorization",
        "Basic ",
        "password\":\"",
    ] {
        assert!(!transcript.contains(needle), "leaked `{needle}`");
    }
}

#[test]
fn l2_ephemeral_session_destroyed_on_close_drop_error_and_daemon_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let profiles = ProfileManager::new(tmp.path().join("profiles")).unwrap();
    let net = NetworkPolicy::default();
    let auth = ExternalAuthPolicy::default();
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let bogus_worker = tmp.path().join("no-such-worker");
    let orch =
        AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, Some(&bogus_worker), &audit);

    // Human / Agent kinds refused outright.
    assert_eq!(
        orch.begin_session(ProfileKind::Human).err().unwrap().reason,
        WorkflowReason::HumanProfileForbidden
    );
    assert_eq!(
        orch.begin_session(ProfileKind::Agent).err().unwrap().reason,
        WorkflowReason::PolicyRejected
    );
    let agent = profiles.open_or_create(ProfileKind::Agent, "a1").unwrap();
    assert!(orch.adopt_session("sess-x".into(), agent).is_err());

    // Explicit close.
    let s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    assert!(dir.is_dir());
    assert!(s.close());
    assert!(!dir.exists());

    // Drop.
    let s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    assert!(dir.is_dir());
    drop(s);
    assert!(!dir.exists());

    // Error path: worker launch fails AFTER the session exists -> guard still destroys it.
    let err = orch
        .inspect_page(&InspectRequest::new("https://example.com/", "<h1>x</h1>"))
        .unwrap_err();
    assert_eq!(err.reason, WorkflowReason::ExecutionError);
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path().join("profiles"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("ephemeral-"))
        .collect();
    assert!(leftovers.is_empty(), "leaked ephemeral dirs: {leftovers:?}");
    let log = audit.snapshot();
    assert!(
        log.iter()
            .any(|e| e.step == WorkflowStep::ParseSemantic && !e.ok)
    );
    // Proxy self-check ran (and passed) before the failing worker step.
    assert!(
        log.iter()
            .any(|e| e.step == WorkflowStep::ProxySelfCheck && e.ok)
    );

    // Live CDP coordinator: SSRF rejected before any browser launch; missing browser fails closed
    // and the session is still destroyed on drop.
    let mut s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    let ssrf = orch
        .live_browse(
            &mut s,
            &LiveBrowseRequest {
                chrome_binary: tmp.path().join("no-chrome"),
                url: "https://169.254.169.254/".into(),
                headless: true,
                allowed_loopback_ports: vec![],
            },
        )
        .unwrap_err();
    assert_eq!(ssrf.reason, WorkflowReason::PolicyRejected);
    let missing = orch
        .live_browse(
            &mut s,
            &LiveBrowseRequest {
                chrome_binary: tmp.path().join("no-chrome"),
                url: "https://example.com/".into(),
                headless: true,
                allowed_loopback_ports: vec![],
            },
        )
        .unwrap_err();
    assert_eq!(missing.reason, WorkflowReason::ExecutionError);
    drop(s);
    assert!(!dir.exists());

    // DaemonState::drop destroys daemon-managed Ephemeral sessions.
    let tok = SecretToken::generate().unwrap();
    let token = tok.as_str().to_string();
    let state = DaemonState::new(
        AuthContext::new(tok, ALL_CAPS),
        tmp.path().join("daemon-profiles"),
        None,
    )
    .unwrap();
    let env = rb_core::ipc::IpcEnvelope {
        token,
        required_capability: Capability::SessionManage,
        request_id: 1,
        method: "session.create".into(),
        params: json!({"kind": "Ephemeral"}),
    };
    let resp = state.handle_envelope(rb_agent_daemon::AuditPeerIdentity::UnixUid(0), &env);
    assert!(resp.ok);
    let sid = resp.result.unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dir = tmp
        .path()
        .join("daemon-profiles")
        .join(format!("ephemeral-{sid}"));
    assert!(dir.is_dir());
    drop(state);
    assert!(!dir.exists());
}

#[test]
fn l2_workflow_audit_log_is_bounded_and_enum_only() {
    let tmp = tempfile::tempdir().unwrap();
    let profiles = ProfileManager::new(tmp.path().join("profiles")).unwrap();
    let net = NetworkPolicy::default();
    let auth = ExternalAuthPolicy::default();
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit);
    for i in 0..(MAX_WORKFLOW_AUDIT_ENTRIES + 100) {
        let req = InspectRequest::new(
            format!("https://127.0.0.1/?secret={QUERY_SECRET}-{i}"),
            "<h1>x</h1>",
        );
        assert!(orch.inspect_page(&req).is_err());
    }
    assert_eq!(audit.len(), MAX_WORKFLOW_AUDIT_ENTRIES);
    let dump = serde_json::to_string(&audit.snapshot()).unwrap();
    assert!(!dump.contains(QUERY_SECRET) && !dump.contains("127.0.0.1"));
}

/// Opt-in live Chromium coordinator test: `RB_L2_CHROME=<path to chrome>` (unix only).
#[cfg(unix)]
#[test]
fn l2_live_chrome_ephemeral_browse_when_enabled() {
    use std::io::{Read, Write};
    let Some(chrome) = std::env::var_os("RB_L2_CHROME").map(PathBuf::from) else {
        eprintln!("RB_L2_CHROME unset: skipping live Chromium coordinator test");
        return;
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        while let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = "<html><body><h1>L2 fixture</h1></body></html>";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let profiles = ProfileManager::new(tmp.path().join("profiles")).unwrap();
    let net = NetworkPolicy {
        allow_http: true,
        allow_loopback_for_tests: true,
        ..Default::default()
    };
    let auth = ExternalAuthPolicy::default();
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit);
    let mut s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    let report = orch
        .live_browse(
            &mut s,
            &LiveBrowseRequest {
                chrome_binary: chrome,
                url: format!("http://127.0.0.1:{port}/"),
                headless: true,
                allowed_loopback_ports: vec![port],
            },
        )
        .expect("live browse");
    assert!(report.private_pipe_cdp);
    assert!(!report.tcp_debugging_port);
    assert!(report.document_complete);
    assert_eq!(report.session_kind, ProfileKind::Ephemeral);
    // Active tab => protected by the live probe (dual-layer eviction safety).
    assert!(!report.eviction_safe);
    assert!(report.protection_reason.is_some());
    assert!(s.close());
    assert!(!dir.exists());
}

/// In-process daemon (no socket): exercises the real RPC dispatcher incl. auth + capability checks.
struct Direct {
    state: DaemonState,
    token: String,
    prof_dir: PathBuf,
    _tmp: tempfile::TempDir,
}

impl Direct {
    fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let prof_dir = tmp.path().join("profiles");
        let tok = SecretToken::generate().unwrap();
        let token = tok.as_str().to_string();
        let auth = AuthContext::new(tok, ALL_CAPS);
        let state = DaemonState::new(auth, &prof_dir, Some(worker_binary_path())).unwrap();
        Self {
            state,
            token,
            prof_dir,
            _tmp: tmp,
        }
    }

    fn call(&self, cap: Capability, method: &str, params: Value) -> IpcResponse {
        let env = rb_core::ipc::IpcEnvelope {
            token: self.token.clone(),
            required_capability: cap,
            request_id: 1,
            method: method.to_string(),
            params,
        };
        self.state
            .handle_envelope(rb_agent_daemon::AuditPeerIdentity::UnixUid(0), &env)
    }

    fn ephemeral_dirs(&self) -> Vec<String> {
        std::fs::read_dir(&self.prof_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with("ephemeral-"))
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[test]
fn l2_inspect_page_rejected_when_admission_backpressure_denies_new_session() {
    use std::sync::atomic::Ordering;
    let d = Direct::start();
    d.state
        .admission_backpressure
        .store(true, Ordering::Relaxed);
    let params = json!({"url": "https://example.com/", "html": "<h1>x</h1>"});
    let r = d.call(
        Capability::ParseSemantic,
        "workflow.inspect_page",
        params.clone(),
    );
    assert!(!r.ok, "inspect_page must fail closed under backpressure");
    assert!(r.error.unwrap().contains("queued"));
    assert!(d.ephemeral_dirs().is_empty(), "no session may be created");

    // Lifting backpressure admits the request past admission (later stages may still depend on
    // host sandbox support, so only assert it is no longer refused by admission control).
    d.state
        .admission_backpressure
        .store(false, Ordering::Relaxed);
    let r = d.call(Capability::ParseSemantic, "workflow.inspect_page", params);
    assert!(r.ok || !r.error.unwrap_or_default().contains("queued"));
}

#[test]
fn l2_orchestrator_begin_session_refused_under_admission_denial() {
    use std::sync::atomic::AtomicBool;
    let tmp = tempfile::tempdir().unwrap();
    let profiles = ProfileManager::new(tmp.path().join("profiles")).unwrap();
    let (net, auth) = (NetworkPolicy::default(), ExternalAuthPolicy::default());
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let denied = AtomicBool::new(true);
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit)
        .with_admission(&denied);
    let e = orch.begin_session(ProfileKind::Ephemeral).err().unwrap();
    assert_eq!(e.reason, WorkflowReason::BackpressureQueued);
}

#[cfg(unix)]
fn running_as_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(unix)]
#[test]
fn l2_failed_ephemeral_cleanup_is_never_reported_as_destroyed() {
    use std::os::unix::fs::PermissionsExt;
    if running_as_root() {
        return; // permissions are not enforced for root
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("profiles");
    let profiles = ProfileManager::new(&root).unwrap();
    let (net, auth) = (NetworkPolicy::default(), ExternalAuthPolicy::default());
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit);

    let s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let handle = s.handle().clone();
    // Parent not writable: remove_dir_all of the child fails with EACCES.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555)).unwrap();
    let destroyed = s.close();
    let direct = profiles.destroy_ephemeral(&handle);
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(!destroyed, "close() must not claim success");
    assert!(direct.is_err(), "deletion error must propagate");
    assert!(handle.data_dir().exists());

    // Once deletable, destroy succeeds; a missing dir (NotFound) is OK.
    profiles.destroy_ephemeral(&handle).unwrap();
    assert!(!handle.data_dir().exists());
    profiles.destroy_ephemeral(&handle).unwrap();
}

#[cfg(unix)]
#[test]
fn l2_session_close_rpc_reports_ephemeral_destroyed_false_on_failure() {
    use std::os::unix::fs::PermissionsExt;
    if running_as_root() {
        return;
    }
    let d = Direct::start();
    let r = d.call(
        Capability::SessionManage,
        "session.create",
        json!({"kind": "Ephemeral"}),
    );
    let sid = r.result.unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    std::fs::set_permissions(&d.prof_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let r = d.call(
        Capability::SessionManage,
        "session.close",
        json!({"session_id": sid}),
    );
    std::fs::set_permissions(&d.prof_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let res = r.result.unwrap();
    assert_eq!(res["ephemeral_destroyed"], json!(false));
    assert_eq!(res["closed"], json!(false));
    // Retry now succeeds because the session stayed tracked.
    let r = d.call(
        Capability::SessionManage,
        "session.close",
        json!({"session_id": sid}),
    );
    assert_eq!(r.result.unwrap()["ephemeral_destroyed"], json!(true));
    assert!(d.ephemeral_dirs().is_empty());
}

#[cfg(unix)]
#[test]
fn failed_cleanup_is_retained_and_retried_after_permissions_restored() {
    use rb_agent_daemon::workflow::{pending_failed_cleanups, retry_failed_cleanups};
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("profiles");
    let profiles = ProfileManager::new(&root).unwrap();
    let net = NetworkPolicy::default();
    let auth = ExternalAuthPolicy::default();
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit);
    let s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    // Content inside the session dir + read-only dir => remove_dir_all fails.
    std::fs::write(dir.join("f"), b"x").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::remove_file(dir.join("f")).is_ok() {
        // Running as root: permissions are not enforced; cannot simulate.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    assert!(!s.close(), "close must report failed cleanup");
    assert!(dir.exists());
    assert!(
        pending_failed_cleanups().contains(&dir),
        "failed dir retained"
    );
    // Retry while still failing keeps it pending.
    retry_failed_cleanups(&profiles);
    assert!(pending_failed_cleanups().contains(&dir));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    retry_failed_cleanups(&profiles);
    assert!(!dir.exists());
    assert!(!pending_failed_cleanups().contains(&dir));
}

#[cfg(unix)]
#[test]
fn production_paths_retry_and_remove_failed_cleanup() {
    use rb_agent_daemon::workflow::pending_failed_cleanups;
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let profiles = ProfileManager::new(tmp.path().join("profiles")).unwrap();
    let net = NetworkPolicy::default();
    let auth = ExternalAuthPolicy::default();
    let gov = ResourceGovernor::new(GovernorConfig::default());
    let audit = WorkflowAuditLog::new();
    let orch = AgentWorkflowOrchestrator::new(&profiles, &net, &auth, &gov, None, &audit);
    let s = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    let dir = s.handle().data_dir().to_path_buf();
    std::fs::write(dir.join("f"), b"x").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::remove_file(dir.join("f")).is_ok() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        return; // permissions not enforced (root)
    }
    assert!(!s.close());
    assert!(pending_failed_cleanups().contains(&dir));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Next production session create sweeps the registry: no explicit retry call.
    let next = orch.begin_session(ProfileKind::Ephemeral).unwrap();
    assert!(
        !dir.exists(),
        "failed cleanup must be retried on session create"
    );
    assert!(!pending_failed_cleanups().contains(&dir));
    // The sweep's audit entry is asserted in the workflow.rs unit tests: the registry is
    // process-wide, so another test's sweep may legitimately remove this directory first
    // and write its own audit log instead of this one.
    assert!(next.close());
}
