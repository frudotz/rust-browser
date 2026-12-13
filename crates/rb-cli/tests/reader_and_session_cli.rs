//! Cross-platform Stage K CLI & worker integration tests for B4 OS-sandboxed `reader-sanitize`
//! and unified Human-profile `desktop-session`.

#[cfg(any(target_os = "macos", windows))]
use std::io::Write;
#[cfg(any(target_os = "macos", windows))]
use std::path::PathBuf;
use std::process::Command;
#[cfg(any(target_os = "macos", windows))]
use std::process::Stdio;

#[cfg(any(target_os = "macos", windows))]
fn sibling_worker_bin() -> PathBuf {
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_rb-cli"));
    let bin_name = if cfg!(windows) {
        "rb-parser-worker.exe"
    } else {
        "rb-parser-worker"
    };
    cli.parent().expect("cli parent dir").join(bin_name)
}

#[test]
fn cli_reader_sanitize_runs_inside_os_sandbox_and_rejects_bad_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let html_path = tmp.path().join("article.html");
    std::fs::write(
        &html_path,
        r#"<html><head><title>Offline Article</title><style>body{color:red}</style><script>alert(1)</script></head>
        <body><article><h1 onclick="pwn()">Hello Reader</h1>
        <img src="https://tracker.example/1x1.png">
        <a href="javascript:alert(2)">Bad</a>
        <a href="https://example.com/safe">Safe Link</a></article></body></html>"#,
    )
    .unwrap();

    let cli = env!("CARGO_BIN_EXE_rb-cli");

    // 1. Valid local HTML file sanitizes cleanly inside the active OS sandbox.
    let ok = Command::new(cli)
        .args([
            "reader-sanitize",
            html_path.to_str().unwrap(),
            "https://example.com/post?token=secret",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "rb-cli reader-sanitize failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(doc["source_url"], "https://example.com/post");
    assert_eq!(doc["title"], "Offline Article");
    assert!(doc["policy_proof"]["os_sandbox"].as_str().is_some());
    assert_eq!(doc["policy_proof"]["network_disabled"], true);
    assert_eq!(doc["policy_proof"]["javascript_disabled"], true);
    let html = doc["sanitized_html"].as_str().unwrap();
    assert!(html.contains("<h1>Hello Reader</h1>"));
    assert!(
        html.contains(
            r#"<a href="https://example.com/safe" rel="noopener noreferrer">Safe Link</a>"#
        )
    );
    assert!(!html.contains("alert("));
    assert!(!html.contains("tracker.example"));
    assert!(!html.contains("onclick"));

    // 2. Disallowed SSRF source URL fails closed with exit code 1 and redacted error.
    let bad_url = Command::new(cli)
        .args([
            "reader-sanitize",
            html_path.to_str().unwrap(),
            "http://169.254.169.254/latest/meta-data/",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_url.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&bad_url.stderr).contains("169.254.169.254"));

    // 3. Extra unknown argument fails closed with exit code 2 without echoing argument.
    let extra_arg = Command::new(cli)
        .args([
            "reader-sanitize",
            html_path.to_str().unwrap(),
            "https://example.com/post",
            "--secret-flag-value",
        ])
        .output()
        .unwrap();
    assert_eq!(extra_arg.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&extra_arg.stderr).contains("secret-flag-value"));

    // 4. Oversized input (> 4 MiB) MUST be rejected with exit code 2.
    let big_path = tmp.path().join("oversized.html");
    std::fs::write(&big_path, vec![b'a'; 4 * 1024 * 1024 + 32]).unwrap();
    let big_out = Command::new(cli)
        .args(["reader-sanitize", big_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(big_out.status.code(), Some(2));

    // 5. Malformed UTF-8 input MUST be rejected with exit code 2.
    let bad_utf8 = tmp.path().join("bad-utf8.html");
    std::fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
    let utf8_out = Command::new(cli)
        .args(["reader-sanitize", bad_utf8.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(utf8_out.status.code(), Some(2));

    // 6. Symlink and FIFO inputs MUST be rejected on Unix (exit code 2, zero hang!).
    #[cfg(unix)]
    {
        let sym = tmp.path().join("link.html");
        std::os::unix::fs::symlink(&html_path, &sym).unwrap();
        let sym_out = Command::new(cli)
            .args(["reader-sanitize", sym.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(2));

        let fifo = tmp.path().join("named.fifo");
        let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let fifo_out = Command::new(cli)
            .args(["reader-sanitize", fifo.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(fifo_out.status.code(), Some(2));
    }

    // 7. Reparse point / symlink / directory junction inputs MUST be rejected on Windows (exit 2).
    #[cfg(windows)]
    {
        let sym = tmp.path().join("reparse.html");
        if std::os::windows::fs::symlink_file(&html_path, &sym).is_ok() {
            let sym_out = Command::new(cli)
                .args(["reader-sanitize", sym.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(sym_out.status.code(), Some(2));
        } else {
            let target_dir = tmp.path().join("jtarget");
            std::fs::create_dir(&target_dir).unwrap();
            let junction = tmp.path().join("junction-reparse");
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junction.to_str().unwrap(),
                    target_dir.to_str().unwrap(),
                ])
                .status()
                .expect("mklink /J");
            assert!(status.success());
            let j_out = Command::new(cli)
                .args(["reader-sanitize", junction.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(j_out.status.code(), Some(2));
        }
    }

    // 8. Negative sandbox-proof test (MAJOR #1): invoking `rb-parser-worker --reader-sanitize`
    // directly WITHOUT the OS sandbox launcher on macOS/Windows MUST report `os_sandbox: null`!
    #[cfg(any(target_os = "macos", windows))]
    {
        let worker = sibling_worker_bin();
        assert!(worker.is_file(), "sibling rb-parser-worker must exist");
        let mut child = Command::new(&worker)
            .arg("--reader-sanitize")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(
                br#"{"url":"https://example.com/","html":"<p>Direct unsandboxed worker</p>"}"#,
            )
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let direct_doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            direct_doc["policy_proof"]["os_sandbox"].is_null(),
            "directly invoked unsandboxed worker must NEVER claim active os_sandbox isolation: {direct_doc}"
        );
    }
}

#[test]
fn cli_desktop_session_boots_shuts_down_and_fails_closed_on_tampered_store() {
    let tmp = tempfile::tempdir().unwrap();
    let profiles_root = tmp.path().join("profiles");
    let cli = env!("CARGO_BIN_EXE_rb-cli");

    // 1. Unknown flag fails closed with exit code 2 and does NOT echo raw flag value.
    let bad_flag = Command::new(cli)
        .args([
            "desktop-session",
            profiles_root.to_str().unwrap(),
            "primary",
            "--bogus-secret-opt",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_flag.stderr).contains("bogus-secret-opt"));

    // 2. Normal boot + clean shutdown succeeds and preserves Normal recovery mode.
    let normal = Command::new(cli)
        .args([
            "desktop-session",
            profiles_root.to_str().unwrap(),
            "primary",
        ])
        .output()
        .unwrap();
    assert!(
        normal.status.success(),
        "rb-cli desktop-session failed: {}",
        String::from_utf8_lossy(&normal.stderr)
    );
    let snap: serde_json::Value = serde_json::from_slice(&normal.stdout).unwrap();
    assert_eq!(snap["ok"], true);
    assert_eq!(snap["profile_kind"], "Human");
    assert_eq!(snap["recovery_mode"], "Normal");
    assert_eq!(snap["session_lease_held"], true);
    assert_eq!(snap["clean_shutdown"], true);

    // 3. Explicit --safe-mode boots in SafeModeLazyRestore and shuts down cleanly.
    let safe = Command::new(cli)
        .args([
            "desktop-session",
            profiles_root.to_str().unwrap(),
            "primary",
            "--safe-mode",
        ])
        .output()
        .unwrap();
    assert!(
        safe.status.success(),
        "rb-cli desktop-session --safe-mode failed: {}",
        String::from_utf8_lossy(&safe.stderr)
    );
    let safe_snap: serde_json::Value = serde_json::from_slice(&safe.stdout).unwrap();
    assert_eq!(safe_snap["ok"], true);
    assert_eq!(safe_snap["recovery_mode"], "SafeModeLazyRestore");
    assert_eq!(safe_snap["extensions_active"], 0);

    // 4. Tampering with authenticated browsing_state.json MUST fail closed (exit 1)!
    let state_file = profiles_root
        .join("human-primary")
        .join("browsing_state.json");
    std::fs::write(&state_file, br#"{"tampered":true}"#).unwrap();
    let tampered = Command::new(cli)
        .args([
            "desktop-session",
            profiles_root.to_str().unwrap(),
            "primary",
        ])
        .output()
        .unwrap();
    assert_eq!(tampered.status.code(), Some(1));
    assert!(tampered.stdout.is_empty());
}
