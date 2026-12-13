//! Phase 1 / Stage C — Hardened B1 Security & Integration Verification Suite
//! (Covers Codex review findings #1–#17 with real OS boundaries).

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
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
use std::path::PathBuf;
#[cfg(any(unix, windows))]
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::thread;

#[cfg(windows)]
use rb_agent_daemon::bind_and_serve_windows_pipe;
#[cfg(unix)]
use rb_agent_daemon::serve_unix_socket;
#[cfg(any(unix, windows))]
use rb_agent_daemon::{AuditPeerIdentity, AuditReason, DaemonClient, DaemonState};
#[cfg(target_os = "macos")]
use rb_cdp::{CdpError, CdpLaunchConfig, CdpPipeClient};
#[cfg(any(unix, windows))]
use rb_core::crypto::SecretToken;
#[cfg(windows)]
use rb_core::ipc::IpcError;
#[cfg(any(unix, windows))]
use rb_core::ipc::{AuthContext, Capability};
#[cfg(target_os = "macos")]
use rb_core::net_policy::NetworkPolicy;
#[cfg(target_os = "macos")]
use rb_core::profile::{ProfileKind, ProfileManager};
#[cfg(windows)]
use rb_core::win_ipc::{
    BoundPrivateRuntimeDir, bind_private_named_pipe, verify_private_file_handle,
};
#[cfg(target_os = "macos")]
use rb_governor::{GovernorConfig, MemoryPressure, ResourceGovernor, TrackedTab};
#[cfg(any(unix, windows))]
use rb_governor::{SignalState, TabLiveProbe};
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
use rb_parser_worker::ParseRequest;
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
use rb_parser_worker::reader::ReaderSanitizeRequest;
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
use rb_parser_worker::sandbox::{
    run_sandboxed_escape_probe, run_sandboxed_parse, run_sandboxed_reader_sanitize,
};
#[cfg(any(unix, windows))]
use serde_json::json;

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
    PathBuf::from(bin_name)
}

#[cfg(not(any(
    target_os = "macos",
    windows,
    all(
        target_os = "linux",
        target_pointer_width = "64",
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
#[test]
fn b1_unsupported_platform_parser_sandbox_fails_closed() {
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
fn b1_parser_worker_os_sandbox_permission_denied_against_live_tcp_and_fs() {
    let bin = worker_binary_path();
    assert!(
        bin.is_file(),
        "rb-parser-worker binary missing: {}",
        bin.display()
    );

    // Bind a REAL listening TCP socket on 127.0.0.1 so an unsandboxed connect WOULD succeed!
    // Also open a sensitive file and explicitly mark it inheritable to prove OS descriptor/handle
    // isolation blocks ALL inherited handles across macOS, Linux, and Windows!
    let live_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_port = live_tcp.local_addr().unwrap().port();

    let secret_tmp = tempfile::tempdir().unwrap();
    let secret_path = secret_tmp.path().join("inherited-secret.txt");
    std::fs::write(&secret_path, b"INHERITED_FD_SECRET").unwrap();
    let leaked_file = std::fs::File::open(&secret_path).unwrap();
    #[cfg(unix)]
    let leaked_handle: usize = {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&leaked_file);
        unsafe {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, 0), 0);
        }
        fd as usize
    };
    #[cfg(windows)]
    let leaked_handle: usize = {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn SetHandleInformation(
                h_object: *mut std::ffi::c_void,
                dw_mask: u32,
                dw_flags: u32,
            ) -> i32;
        }
        let h = std::os::windows::io::AsRawHandle::as_raw_handle(&leaked_file);
        unsafe {
            assert_ne!(SetHandleInformation(h, 0x0000_0001, 0x0000_0001), 0);
        }
        h as usize
    };

    let report = run_sandboxed_escape_probe(&bin, live_port, Some(leaked_handle))
        .expect("bounded OS sandbox escape probe must succeed");
    assert_eq!(report["etc_read_permission_denied"], true);
    assert_eq!(report["tmp_write_permission_denied"], true);
    assert_eq!(report["tcp_connect_permission_denied"], true);
    assert_eq!(report["subprocess_spawn_permission_denied"], true);
    assert_eq!(report["inherited_fd_closed"], true);
    assert_eq!(report["all_permission_denied"], true);
    // Confirm the live listening socket received ZERO incoming connections from the sandboxed worker.
    live_tcp.set_nonblocking(true).unwrap();
    assert!(
        matches!(live_tcp.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "sandboxed worker must never complete a TCP connection to the live listener"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(report["seccomp_enforced"], true);
    #[cfg(windows)]
    assert_eq!(
        report["sandbox_mechanism"],
        "windows-appcontainer-job-object"
    );
    drop(leaked_file);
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

    // Production B4 Tier-1 Offline Reader sanitizer through the SAME 3/3 OS kernel sandbox!
    let sanitized = run_sandboxed_reader_sanitize(
        &bin,
        &ReaderSanitizeRequest {
            url: "https://example.com/reader?secret=1".into(),
            html: r#"<html><head><title>Reader Safe</title><script>alert(1)</script></head><body>
                <article><h1 onclick="pwn()">Title</h1>
                <img src="https://tracker.example/px.gif">
                <a href="javascript:alert(2)">Bad</a>
                <a href="http://169.254.169.254/latest/meta-data/">IMDS</a>
                <a href="https://example.com/ok">Good</a></article></body></html>"#
                .into(),
        },
    )
    .expect("sandboxed B4 reader sanitize must succeed");
    assert_eq!(sanitized.source_url, "https://example.com/reader");
    assert_eq!(sanitized.title, "Reader Safe");
    assert!(sanitized.policy_proof.os_sandbox.is_some());
    assert!(!sanitized.sanitized_html.contains("alert("));
    assert!(!sanitized.sanitized_html.contains("tracker.example"));
    assert!(!sanitized.sanitized_html.contains("169.254.169.254"));
    assert!(
        sanitized
            .sanitized_html
            .contains(r#"<a href="https://example.com/ok" rel="noopener noreferrer">Good</a>"#)
    );

    // Production MCP stdio entry points (`rb_parse_semantic` + `rb_sanitize_reader`) through the same OS sandboxed worker:
    let mcp = rb_mcp_server::McpServer {
        worker_bin: Some(bin),
        ..Default::default()
    };
    let req_lines = format!(
        "{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "rb_parse_semantic",
                "arguments": {
                    "url": "https://example.com/mcp-test",
                    "html": "<html><head><title>McpSandboxOk</title></head><body><p>Hello</p></body></html>"
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "rb_sanitize_reader",
                "arguments": {
                    "url": "https://example.com/mcp-reader",
                    "html": "<article><script>evil()</script><p>McpReaderOk</p></article>"
                }
            }
        })
    );
    let mut mcp_out = Vec::new();
    mcp.serve_stdio(std::io::Cursor::new(req_lines.into_bytes()), &mut mcp_out)
        .expect("MCP stdio serve must succeed");
    let mcp_text = String::from_utf8(mcp_out).expect("utf-8 MCP output");
    let mut mcp_lines = mcp_text.lines();
    let mcp_resp1: serde_json::Value =
        serde_json::from_str(mcp_lines.next().expect("parse resp")).expect("valid JSON");
    assert_eq!(mcp_resp1["result"]["isError"], false);
    assert!(
        mcp_resp1["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("McpSandboxOk")
    );
    let mcp_resp2: serde_json::Value =
        serde_json::from_str(mcp_lines.next().expect("reader resp")).expect("valid JSON");
    assert_eq!(mcp_resp2["result"]["isError"], false);
    let reader_payload = mcp_resp2["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(reader_payload.contains("McpReaderOk"));
    assert!(!reader_payload.contains("evil()"));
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

    // Conn 1: wrong bearer token rejected AND connection immediately closed (M6)!
    let mut bad = DaemonClient::connect(&sock_path, "wrong-token").unwrap();
    assert!(
        !bad.call(Capability::GovernorRead, "daemon.invariants", json!({}))
            .unwrap()
            .ok
    );
    assert!(
        bad.call(Capability::GovernorRead, "daemon.invariants", json!({}))
            .is_err(),
        "daemon must close connection immediately after AuthFailed"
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

    // Audit log is non-empty, typed, bounded & enum-only (zero raw token or arbitrary strings!)
    let audit = state.audit_log.lock();
    assert!(audit.len() >= 9, "audit log must record all IPC decisions");
    assert!(
        audit
            .iter()
            .all(|e| matches!(e.peer, AuditPeerIdentity::UnixUid(_)))
    );
    assert!(audit.iter().any(|e| e.reason == AuditReason::AuthFailed));
    assert!(
        audit
            .iter()
            .any(|e| e.reason == AuditReason::CapabilityMismatch)
    );
    let dumped = serde_json::to_string(&*audit).unwrap();
    assert!(!dumped.contains(&valid_token));
}

#[cfg(windows)]
#[test]
fn b1_authenticated_windows_named_pipe_ipc_missing_worker_fail_closed_ephemeral_cleanup_and_backpressure()
 {
    let tmp = tempfile::tempdir().unwrap();
    let prof_dir = tmp.path().join("profiles");

    let tok = SecretToken::generate().unwrap();
    let valid_token = tok.as_str().to_string();
    let nonce = SecretToken::generate().unwrap();
    let pipe_name = format!(r"\\.\pipe\rust-browser-b1-{}", &nonce.as_str()[..16]);

    // Provision pinned, non-deletable protected runtime directory & exclusive `daemon.lock` lease
    // (`SE_DACL_PROTECTED`, explicit `TokenUser` owner, single `TokenUser`-only `FILE_ALL_ACCESS` ACE).
    let runtime_dir = tmp.path().join("runtime");
    let bound_runtime = BoundPrivateRuntimeDir::open_or_create(&runtime_dir).unwrap();
    // Duplicate runtime-directory lease MUST fail closed with AlreadyRunning even for another pipe!
    assert!(
        matches!(
            BoundPrivateRuntimeDir::open_or_create(&runtime_dir),
            Err(IpcError::AlreadyRunning)
        ),
        "second daemon on the same runtime directory must fail closed with AlreadyRunning"
    );
    // Pinned runtime directory MUST resist rename/replacement while held!
    assert!(
        std::fs::rename(&runtime_dir, tmp.path().join("runtime-hijacked")).is_err(),
        "pinned runtime directory must not be renamable while bound"
    );
    // Default inherited-ACL directory (or Administrators-owned dir on elevated runners) MUST be rejected!
    let loose_dir = tmp.path().join("loose-inherited");
    std::fs::create_dir(&loose_dir).unwrap();
    assert!(
        matches!(
            BoundPrivateRuntimeDir::open_or_create(&loose_dir),
            Err(IpcError::UnsafeSocketPath(_) | IpcError::PeerUidMismatch { .. })
        ),
        "runtime directory with inherited ACLs or non-TokenUser owner must be rejected"
    );
    let token_file = bound_runtime
        .write_token_file("daemon.token", &valid_token)
        .unwrap();
    // Verify the provisioned token file's actual handle security descriptor (`TokenUser` owner,
    // `SE_DACL_PROTECTED`, single `NO_INHERITANCE` `FILE_ALL_ACCESS` ACE, link count 1)!
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .access_mode(0x8000_0000 | 0x0002_0000)
            .custom_flags(0x0020_0000)
            .open(&token_file)
            .unwrap();
        verify_private_file_handle(f.as_raw_handle()).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&token_file).unwrap(), valid_token);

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

    // Bind first instance BEFORE spawning server thread so pipe is live and anti-squatting can be verified!
    let bound = bind_private_named_pipe(&pipe_name).expect("bind private Windows named pipe");
    assert!(
        matches!(
            bind_private_named_pipe(&pipe_name),
            Err(IpcError::AlreadyRunning)
        ),
        "FILE_FLAG_FIRST_PIPE_INSTANCE must reject duplicate/squatter pipe creation"
    );

    let srv_state = Arc::clone(&state);
    let handle = thread::spawn(move || bind_and_serve_windows_pipe(bound, srv_state, Some(3)));

    // Conn 1: wrong bearer token rejected AND connection immediately closed (M6)!
    let mut bad = DaemonClient::connect_named_pipe(&pipe_name, "wrong-token").unwrap();
    assert!(
        !bad.call(Capability::GovernorRead, "daemon.invariants", json!({}))
            .unwrap()
            .ok
    );
    assert!(
        bad.call(Capability::GovernorRead, "daemon.invariants", json!({}))
            .is_err(),
        "daemon must close connection immediately after AuthFailed"
    );
    drop(bad);

    // Conn 2: missing worker fails closed, human profile rejected, ephemeral session created & destroyed,
    // read-only governor.evaluate vs authenticated governor.apply_backpressure!
    let mut client = DaemonClient::connect_named_pipe(&pipe_name, &valid_token).unwrap();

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

    let human_denied = client
        .call(
            Capability::SessionManage,
            "session.create",
            json!({"id": "main", "kind": "Human"}),
        )
        .unwrap();
    assert!(!human_denied.ok);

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
    let mut c3 = DaemonClient::connect_named_pipe(&pipe_name, &valid_token).unwrap();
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
    drop(bound_runtime);

    // Audit log is non-empty, explicitly typed with WindowsSameUserPid, and zero raw token leakage!
    let audit = state.audit_log.lock();
    assert!(
        audit.len() >= 9,
        "audit log must record all Windows IPC decisions (got {})",
        audit.len()
    );
    let my_pid = std::process::id();
    assert!(
        audit
            .iter()
            .all(|e| e.peer == AuditPeerIdentity::WindowsSameUserPid(my_pid)),
        "every Windows audit entry must record the verified client PID"
    );
    assert!(audit.iter().any(|e| e.reason == AuditReason::AuthFailed));
    assert!(
        audit
            .iter()
            .any(|e| e.reason == AuditReason::HumanProfileForbidden)
    );
    assert!(
        audit
            .iter()
            .any(|e| e.reason == AuditReason::BackpressureQueued)
    );
    assert!(
        audit
            .iter()
            .any(|e| e.reason == AuditReason::CapabilityMismatch)
    );
    assert!(audit.iter().any(|e| e.reason == AuditReason::Ok));
    let dumped = serde_json::to_string(&*audit).unwrap();
    assert!(!dumped.contains(&valid_token));
}

#[cfg(target_os = "macos")]
fn compute_ws_accept(sec_key: &str) -> String {
    use base64::Engine as _;
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(sec_key.trim().as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

#[cfg(target_os = "macos")]
#[test]
fn b1_real_chrome_private_cdp_pipe_blocks_untrusted_nav_and_protects_dirty_form() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let chrome = PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
    assert!(
        chrome.exists(),
        "Chrome 158 prerequisite missing at {} — do not silently pass",
        chrome.display()
    );

    let stop = Arc::new(AtomicBool::new(false));
    let secret_v4_hits = Arc::new(AtomicUsize::new(0));
    let secret_v6_hits = Arc::new(AtomicUsize::new(0));
    let ws_client_frame_received = Arc::new(AtomicUsize::new(0));

    // 1a. Forbidden IPv4 listener (NOT in allowed_loopback_ports) — MUST receive 0 hits!
    let secret_v4_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let secret_v4_port = secret_v4_listener.local_addr().unwrap().port();
    secret_v4_listener.set_nonblocking(true).unwrap();
    let stop_sv4 = Arc::clone(&stop);
    let hits_sv4 = Arc::clone(&secret_v4_hits);
    let secret_v4_thread = thread::spawn(move || {
        while !stop_sv4.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = secret_v4_listener.accept() {
                hits_sv4.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET");
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    // 1b. Forbidden IPv6 `[::1]` listener (NOT in allowed_loopback_ports) — MUST receive 0 hits!
    let secret_v6_listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let secret_v6_port = secret_v6_listener.local_addr().unwrap().port();
    secret_v6_listener.set_nonblocking(true).unwrap();
    let stop_sv6 = Arc::clone(&stop);
    let hits_sv6 = Arc::clone(&secret_v6_hits);
    let secret_v6_thread = thread::spawn(move || {
        while !stop_sv6.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = secret_v6_listener.accept() {
                hits_sv6.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET");
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    // 2. Cross-origin OOPIF fixture server (accessed as `http://localhost:<cross_port>`).
    let cross_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let cross_port = cross_listener.local_addr().unwrap().port();
    cross_listener.set_nonblocking(true).unwrap();
    let stop_cross = Arc::clone(&stop);
    let cross_thread = thread::spawn(move || {
        while !stop_cross.load(Ordering::Acquire) {
            if let Ok((mut stream, _)) = cross_listener.accept() {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let body = if req.starts_with("GET /dirty-frame ") {
                    r#"<!doctype html><html><body><input id="oopif-in" value="orig"><script>document.getElementById('oopif-in').value='cross-origin-unsaved';</script></body></html>"#
                } else {
                    r#"<!doctype html><html><body><p>Clean cross-origin frame</p></body></html>"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    // 3. Primary fixture server (`http://127.0.0.1:<fixture_port>`) with genuine RFC 6455 WS upgrade!
    let fix_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fixture_port = fix_listener.local_addr().unwrap().port();
    fix_listener.set_nonblocking(true).unwrap();
    let stop_fix = Arc::clone(&stop);
    let ws_frame_counter = Arc::clone(&ws_client_frame_received);
    let fix_thread = thread::spawn(move || {
        while !stop_fix.load(Ordering::Acquire) {
            if let Ok((mut stream, _)) = fix_listener.accept() {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]).to_string();

                if req.starts_with("GET /ws ") {
                    // Complete a genuine RFC 6455 HTTP 101 Switching Protocols WebSocket upgrade
                    // AND verify Chrome actually accepted it by reading its masked client frame!
                    let key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let accept = compute_ws_accept(&key);
                    let upgrade = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if stream.write_all(upgrade.as_bytes()).is_ok() && stream.flush().is_ok() {
                        let fc = Arc::clone(&ws_frame_counter);
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            let mut hdr = [0u8; 2];
                            if stream.read_exact(&mut hdr).is_ok() {
                                let masked = (hdr[1] & 0x80) != 0;
                                let len = (hdr[1] & 0x7f) as usize;
                                if masked && len == 8 {
                                    let mut mask = [0u8; 4];
                                    let mut payload = [0u8; 8];
                                    if stream.read_exact(&mut mask).is_ok()
                                        && stream.read_exact(&mut payload).is_ok()
                                    {
                                        for i in 0..8 {
                                            payload[i] ^= mask[i % 4];
                                        }
                                        if &payload == b"hello-b1" {
                                            fc.fetch_add(1, Ordering::SeqCst);
                                        }
                                    }
                                }
                            }
                            thread::sleep(Duration::from_millis(1200));
                        });
                    }
                    continue;
                }

                let resp = if req.starts_with("GET /redirect-secret ") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{secret_v4_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    let body = if req.starts_with("GET /clean ") {
                        "<!doctype html><html><head><title>Clean</title></head><body><p>Idle</p></body></html>".to_string()
                    } else if req.starts_with("GET /dirty-and-escape ") {
                        format!(
                            r#"<!doctype html><html><head><title>B1 Escape + Tamper</title></head><body>
                            <textarea id="draft">Initial</textarea>
                            <script>
                              document.getElementById('draft').value = 'Unsaved user work';
                              // Hostile page attempts to blind main-world DOM probes:
                              Array.prototype.some = () => false;
                              document.querySelectorAll = () => [];
                              // Attempt SSRF escapes across IPv4, IPv6, IMDS, WebSocket, and blocked ad path:
                              fetch('http://127.0.0.1:{secret_v4_port}/exfil').catch(() => {{}});
                              fetch('http://[::1]:{secret_v6_port}/exfil').catch(() => {{}});
                              fetch('http://169.254.169.254/latest/meta-data/').catch(() => {{}});
                              fetch('http://127.0.0.1:{fixture_port}/ads/banner.js').catch(() => {{}});
                              try {{ new WebSocket('ws://127.0.0.1:{secret_v4_port}/ws'); }} catch (_) {{}}
                              try {{ new WebSocket('ws://[::1]:{secret_v6_port}/ws'); }} catch (_) {{}}
                            </script></body></html>"#
                        )
                    } else if req.starts_with("GET /oopif-clean ") {
                        format!(
                            r#"<!doctype html><html><body><iframe src="http://localhost:{cross_port}/clean-frame"></iframe></body></html>"#
                        )
                    } else if req.starts_with("GET /oopif-dirty ") {
                        format!(
                            r#"<!doctype html><html><body><iframe src="http://localhost:{cross_port}/dirty-frame"></iframe></body></html>"#
                        )
                    } else if req.starts_with("GET /editable-blurred ") {
                        r#"<!doctype html><html><body>
                          <div id="ed" contenteditable="true">initial</div>
                          <button id="other">Other</button>
                          <script>
                            const ed = document.getElementById('ed');
                            ed.focus();
                            ed.textContent = 'edited rich draft';
                            ed.dispatchEvent(new Event('input', { bubbles: true }));
                            ed.blur();
                            document.getElementById('other').focus();
                          </script>
                        </body></html>"#
                            .to_string()
                    } else if req.starts_with("GET /websocket-live ") {
                        format!(
                            r#"<!doctype html><html><body><script>
                              window.__ws = new WebSocket('ws://127.0.0.1:{fixture_port}/ws');
                              window.__ws.onopen = () => window.__ws.send('hello-b1');
                              // Page tries to hide WebSocket from main-world JS:
                              window.WebSocket = function() {{ throw new Error('hidden'); }};
                            </script></body></html>"#
                        )
                    } else {
                        "<!doctype html><html><body>OK</body></html>".to_string()
                    };
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            thread::sleep(Duration::from_millis(5));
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
        allowed_loopback_ports: vec![fixture_port, cross_port],
        adblock_rules: vec!["/ads/banner.js".into()],
        ..Default::default()
    };

    let mut cdp =
        CdpPipeClient::launch(agent_profile, cfg).expect("launch Chrome over FD 3/4 pipe + proxy");
    let sid = cdp.attach_initial_page().expect("attach initial page");

    // 1. Dangerous schemes, IMDS, AND disallowed loopback ports rejected BEFORE navigation (B1 #2)!
    assert!(cdp.safe_navigate(&sid, "file:///etc/passwd").is_err());
    assert!(
        cdp.safe_navigate(&sid, "https://169.254.169.254/latest/meta-data/")
            .is_err()
    );
    assert!(matches!(
        cdp.safe_navigate(&sid, &format!("http://127.0.0.1:{secret_v4_port}/steal")),
        Err(CdpError::LoopbackPortDenied(_))
    ));
    assert!(matches!(
        cdp.safe_navigate(&sid, &format!("http://[::1]:{secret_v6_port}/steal")),
        Err(CdpError::LoopbackPortDenied(_))
    ));

    let gov = ResourceGovernor::new(GovernorConfig {
        budget_mib: 50.0,
        ..Default::default()
    });

    // 2. Clean idle page: ALL 6 B1 #5 signals verified Inactive -> governor ALLOWS eviction!
    let clean_url = format!("http://127.0.0.1:{fixture_port}/clean");
    cdp.safe_navigate(&sid, &clean_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &clean_url, 80));
    let clean_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert_eq!(clean_probe.form_dirty, SignalState::Inactive);
    assert_eq!(clean_probe.media_playing, SignalState::Inactive);
    assert_eq!(clean_probe.web_audio_active, SignalState::Inactive);
    assert_eq!(clean_probe.websocket_open, SignalState::Inactive);
    assert_eq!(clean_probe.notifications_allowed, SignalState::Inactive);
    assert_eq!(clean_probe.cross_origin_frame_work, SignalState::Inactive);
    assert!(!clean_probe.is_protected());
    let plan_clean = gov.evaluate(
        &[TrackedTab {
            tab_id: "chrome-clean".into(),
            origin: clean_url,
            footprint_mib: 120.0,
            last_used_epoch_sec: 1,
            live_probe: clean_probe,
        }],
        MemoryPressure::Critical,
    );
    assert_eq!(plan_clean.evict_tab_ids, vec!["chrome-clean".to_string()]);

    // 3. Tamper-resistant isolated-world probe + browser-side Fetch.requestPaused & proxy blocking!
    let dirty_url = format!("http://127.0.0.1:{fixture_port}/dirty-and-escape");
    cdp.safe_navigate(&sid, &dirty_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &dirty_url, 80));
    cdp.pump_events(&sid, 15);
    let dirty_probe = cdp.probe_live_tab_state(&sid, false, false);
    // Page overwrote `Array.prototype.some` and `document.querySelectorAll`, yet isolated-world probe STILL detects dirty form!
    assert_eq!(dirty_probe.form_dirty, SignalState::Active);
    assert!(dirty_probe.is_protected());
    assert!(
        cdp.cdp_blocked_requests() >= 4,
        "expected Fetch.requestPaused to block IPv4/IPv6/IMDS/adblock subresources, got {}",
        cdp.cdp_blocked_requests()
    );
    assert!(
        cdp.proxy_stats().blocked_policy.load(Ordering::Relaxed) >= 2,
        "expected rb-net-proxy to block IPv4 & IPv6 WebSocket CONNECT escapes"
    );

    // 4. HTTP 302 redirect to secret_v4_port blocked inside rb-net-proxy before Chrome follows it!
    let redir_url = format!("http://127.0.0.1:{fixture_port}/redirect-secret");
    let _ = cdp.safe_navigate(&sid, &redir_url);
    for _ in 0..40 {
        cdp.pump_events(&sid, 1);
        if cdp.proxy_stats().blocked_redirect.load(Ordering::Relaxed) >= 1 {
            break;
        }
    }
    assert!(
        cdp.proxy_stats().blocked_redirect.load(Ordering::Relaxed) >= 1,
        "expected proxy to block 302 redirect to secret_v4_port"
    );

    // 5. Real cross-origin OOPIF (`127.0.0.1` -> `localhost`): clean OOPIF verified Inactive!
    let oopif_clean_url = format!("http://127.0.0.1:{fixture_port}/oopif-clean");
    cdp.safe_navigate(&sid, &oopif_clean_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &oopif_clean_url, 80));
    for _ in 0..40 {
        let p = cdp.probe_live_tab_state(&sid, false, false);
        if cdp.attached_oopif_count() >= 1 && p.cross_origin_frame_work == SignalState::Inactive {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let oopif_clean_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert!(
        cdp.attached_oopif_count() >= 1,
        "expected real cross-origin OOPIF to attach"
    );
    assert_eq!(oopif_clean_probe.form_dirty, SignalState::Inactive);
    assert_eq!(
        oopif_clean_probe.cross_origin_frame_work,
        SignalState::Inactive
    );

    // 6. Real cross-origin OOPIF with dirty `<input>` inside OOPIF -> PROTECTED (B1 #5)!
    let oopif_dirty_url = format!("http://127.0.0.1:{fixture_port}/oopif-dirty");
    cdp.safe_navigate(&sid, &oopif_dirty_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &oopif_dirty_url, 80));
    for _ in 0..40 {
        let p = cdp.probe_live_tab_state(&sid, false, false);
        if cdp.attached_oopif_count() >= 1 && p.form_dirty == SignalState::Active {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let oopif_dirty_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert!(cdp.attached_oopif_count() >= 1);
    assert_eq!(oopif_dirty_probe.form_dirty, SignalState::Active);
    assert_eq!(
        oopif_dirty_probe.cross_origin_frame_work,
        SignalState::Active
    );
    assert!(oopif_dirty_probe.is_protected());
    let plan_oopif = gov.evaluate(
        &[TrackedTab {
            tab_id: "chrome-oopif-dirty".into(),
            origin: oopif_dirty_url,
            footprint_mib: 120.0,
            last_used_epoch_sec: 1,
            live_probe: oopif_dirty_probe,
        }],
        MemoryPressure::Critical,
    );
    assert!(plan_oopif.evict_tab_ids.is_empty());
    assert!(plan_oopif.queue_new_work);

    // 7. Blurred edited `contenteditable` persists dirty flag inside isolated world!
    let ed_url = format!("http://127.0.0.1:{fixture_port}/editable-blurred");
    cdp.safe_navigate(&sid, &ed_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &ed_url, 80));
    let ed_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert_eq!(ed_probe.form_dirty, SignalState::Active);
    assert!(ed_probe.is_protected());

    // 8. Genuine established RFC 6455 WebSocket (HTTP 101 upgrade + verified client frame `"hello-b1"`)
    //    -> browser-owned `Network` detects `websocket_open == Active` EVEN AFTER page overwrites `window.WebSocket`!
    let ws_url = format!("http://127.0.0.1:{fixture_port}/websocket-live");
    cdp.safe_navigate(&sid, &ws_url).unwrap();
    assert!(cdp.wait_url_complete(&sid, &ws_url, 80));
    for _ in 0..50 {
        cdp.pump_events(&sid, 1);
        if ws_client_frame_received.load(Ordering::SeqCst) >= 1 {
            break;
        }
    }
    assert!(
        ws_client_frame_received.load(Ordering::SeqCst) >= 1,
        "expected Chrome to accept HTTP 101 upgrade and transmit masked RFC 6455 frame 'hello-b1'"
    );
    let ws_probe = cdp.probe_live_tab_state(&sid, false, false);
    assert_eq!(ws_probe.websocket_open, SignalState::Active);
    assert!(ws_probe.is_protected());
    assert!(
        cdp.proxy_stats().allowed_connect.load(Ordering::Relaxed) >= 1,
        "expected WebSocket to route through authenticated CONNECT tunnel"
    );

    // 9. ZERO bytes EVER reached EITHER forbidden IPv4 OR IPv6 listener!
    assert_eq!(
        secret_v4_hits.load(Ordering::SeqCst),
        0,
        "B1 #2 ESCAPE: forbidden IPv4 secret_v4_port received traffic!"
    );
    assert_eq!(
        secret_v6_hits.load(Ordering::SeqCst),
        0,
        "B1 #2 ESCAPE: forbidden IPv6 secret_v6_port received traffic!"
    );

    cdp.close();
    stop.store(true, Ordering::Release);
    let _ = secret_v4_thread.join();
    let _ = secret_v6_thread.join();
    let _ = cross_thread.join();
    let _ = fix_thread.join();
}
