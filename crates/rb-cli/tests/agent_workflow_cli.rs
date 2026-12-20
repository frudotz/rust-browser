//! Stage L2 `rb-cli agent-workflow` live integration tests over authenticated daemon IPC
//! (Unix 0600 UDS on Linux/macOS, Protected Named Pipe on Windows).

#![cfg(any(unix, windows))]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;

use rb_agent_daemon::DaemonState;
use rb_core::crypto::SecretToken;
use rb_core::ipc::{AuthContext, Capability};

const QUERY_SECRET: &str = "cli-supersecret-query-4d1e";

struct Harness {
    endpoint: String,
    token: String,
    token_file: PathBuf,
    prof_dir: PathBuf,
    html_file: PathBuf,
    #[cfg(windows)]
    _runtime: rb_core::win_ipc::BoundPrivateRuntimeDir,
    tmp: tempfile::TempDir,
}

fn sibling_worker() -> PathBuf {
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_rb-cli"));
    let name = if cfg!(windows) {
        "rb-parser-worker.exe"
    } else {
        "rb-parser-worker"
    };
    let p = cli.parent().unwrap().join(name);
    assert!(
        p.is_file(),
        "rb-parser-worker missing (run `cargo build --workspace --bins`)"
    );
    p
}

impl Harness {
    fn start(with_worker: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let prof_dir = tmp.path().join("profiles");
        let tok = SecretToken::generate().unwrap();
        let token = tok.as_str().to_string();
        let auth = AuthContext::new(
            tok,
            [
                Capability::GovernorRead,
                Capability::ParseSemantic,
                Capability::SessionManage,
            ],
        );
        let worker = with_worker.then(sibling_worker);
        let state = Arc::new(DaemonState::new(auth, &prof_dir, worker).unwrap());
        let html_file = tmp.path().join("page.html");
        std::fs::write(
            &html_file,
            "<html><head><title>CLI Page</title><script>alert(1)</script></head>\
             <body><article><h1 onclick=\"x()\">CLI Hello</h1>\
             <a href=\"https://example.com/n\">Next</a></article></body></html>",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use rb_core::ipc::{bind_private_unix_socket, write_private_token_file};
            let sock = tmp.path().join("ipc").join("daemon.sock");
            let bound = bind_private_unix_socket(&sock).unwrap();
            let token_file = tmp.path().join("ipc").join("daemon.token");
            write_private_token_file(&token_file, &token).unwrap();
            thread::spawn(move || {
                rb_agent_daemon::bind_and_serve_unix_socket(bound, state, Some(64))
            });
            Self {
                endpoint: sock.to_str().unwrap().into(),
                token,
                token_file,
                prof_dir,
                html_file,
                tmp,
            }
        }
        #[cfg(windows)]
        {
            use rb_core::win_ipc::{BoundPrivateRuntimeDir, bind_private_named_pipe};
            let runtime = BoundPrivateRuntimeDir::open_or_create(&tmp.path().join("rt")).unwrap();
            let nonce = SecretToken::generate().unwrap();
            let pipe = format!(r"\\.\pipe\rust-browser-l2cli-{}", &nonce.as_str()[..16]);
            let bound = bind_private_named_pipe(&pipe).unwrap();
            let token_file = runtime.write_token_file("daemon.token", &token).unwrap();
            thread::spawn(move || {
                rb_agent_daemon::bind_and_serve_windows_pipe(bound, state, Some(64))
            });
            Self {
                endpoint: pipe,
                token,
                token_file,
                prof_dir,
                html_file,
                _runtime: runtime,
                tmp,
            }
        }
    }

    fn run(&self, url: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rb-cli"))
            .args([
                "agent-workflow",
                &self.endpoint,
                self.token_file.to_str().unwrap(),
                self.html_file.to_str().unwrap(),
                url,
            ])
            .args(extra)
            .output()
            .unwrap()
    }

    fn ephemeral_dirs(&self) -> usize {
        std::fs::read_dir(&self.prof_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().starts_with("ephemeral-"))
                    .count()
            })
            .unwrap_or(0)
    }

    fn assert_no_leak(&self, out: &Output) {
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for needle in [
            self.token.as_str(),
            QUERY_SECRET,
            "Proxy-Authorization",
            "Basic ",
        ] {
            assert!(!all.contains(needle), "CLI output leaked `{needle}`");
        }
    }
}

#[test]
fn cli_agent_workflow_live_sandboxed_end_to_end_and_destroys_ephemeral_session() {
    if rb_parser_worker::sandbox::active_os_sandbox_name().is_none() {
        return;
    }
    let h = Harness::start(true);
    let out = h.run(&format!("https://example.com/p?token={QUERY_SECRET}"), &[]);
    assert!(
        out.status.success(),
        "agent-workflow failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["session"]["kind"], "Ephemeral");
    assert_eq!(v["workflow"]["url_sanitized"], "https://example.com/p");
    assert_eq!(v["workflow"]["proxy"]["unauthenticated_rejected"], true);
    assert_eq!(v["workflow"]["proxy"]["ssrf_targets_blocked"], true);
    assert!(
        v["workflow"]["reader"]["policy_proof"]["os_sandbox"]
            .as_str()
            .is_some()
    );
    assert_eq!(
        v["workflow"]["semantic"]["content_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        v["workflow"]["reader"]["content_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(
        !v["workflow"]["reader"]["sanitized_html"]
            .as_str()
            .unwrap()
            .contains("onclick")
    );
    assert!(
        v["governor"]["evict_tab_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(v["session_closed"]["closed"], true);
    assert_eq!(v["session_closed"]["ephemeral_destroyed"], true);
    assert_eq!(h.ephemeral_dirs(), 0);
    h.assert_no_leak(&out);
}

#[test]
fn cli_agent_workflow_rejects_human_ssrf_actions_and_closes_session() {
    let h = Harness::start(true);

    // Human profile: refused at session.create.
    let human = h.run("https://example.com/", &["--kind", "Human"]);
    assert_eq!(human.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&human.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["stage"], "session.create");
    h.assert_no_leak(&human);

    // SSRF / dangerous URLs: refused by the workflow; the CLI still closes + destroys the session.
    for url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        let out = h.run(url, &[]);
        assert_eq!(out.status.code(), Some(1), "{url}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["stage"], "workflow.inspect_page");
        assert_eq!(v["session_closed"]["ephemeral_destroyed"], true);
        assert_eq!(h.ephemeral_dirs(), 0, "{url}");
        h.assert_no_leak(&out);
    }

    // High-risk action fails closed.
    let submit = h.run("https://example.com/", &["--action", "SubmitForm"]);
    assert_eq!(submit.status.code(), Some(1));
    assert_eq!(h.ephemeral_dirs(), 0);

    // Unknown flag fails with exit 2 without echoing the value.
    let bad = h.run("https://example.com/", &["--secret-flag", "zzz-value"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("zzz-value"));
}

#[test]
fn cli_agent_workflow_missing_worker_fails_closed() {
    let h = Harness::start(false);
    let out = h.run("https://example.com/", &[]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert!(v["error"].as_str().unwrap().contains("fail-closed"));
    assert_eq!(v["session_closed"]["ephemeral_destroyed"], true);
    assert_eq!(h.ephemeral_dirs(), 0);
    h.assert_no_leak(&out);
    let _ = &h.tmp;
}

#[cfg(unix)]
#[test]
fn cli_agent_workflow_rejects_loose_token_file_before_connecting() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::start(false);
    let loose = h.tmp.path().join("loose.token");
    std::fs::write(&loose, "a".repeat(64)).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rb-cli"))
        .args([
            "agent-workflow",
            &h.endpoint,
            loose.to_str().unwrap(),
            h.html_file.to_str().unwrap(),
            "https://example.com/",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
