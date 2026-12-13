//! Cross-platform Stage K CLI integration tests for B4 OS-sandboxed `reader-sanitize` and
//! unified Human-profile `desktop-session`.

use std::process::Command;

#[test]
fn cli_reader_sanitize_runs_inside_os_sandbox_and_rejects_bad_urls_and_symlinks() {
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

    // 2. Disallowed SSRF source URL fails closed with exit code 1.
    let bad_url = Command::new(cli)
        .args([
            "reader-sanitize",
            html_path.to_str().unwrap(),
            "http://169.254.169.254/latest/meta-data/",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_url.status.code(), Some(1));

    // 3. Extra unknown argument fails closed with exit code 2.
    let extra_arg = Command::new(cli)
        .args([
            "reader-sanitize",
            html_path.to_str().unwrap(),
            "https://example.com/post",
            "--unexpected",
        ])
        .output()
        .unwrap();
    assert_eq!(extra_arg.status.code(), Some(2));

    // 4. Symlink input path MUST be rejected (exit code 2).
    #[cfg(unix)]
    {
        let sym = tmp.path().join("link.html");
        std::os::unix::fs::symlink(&html_path, &sym).unwrap();
        let sym_out = Command::new(cli)
            .args(["reader-sanitize", sym.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(2));
    }
}

#[test]
fn cli_desktop_session_boots_and_shuts_down_human_runtime_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let profiles_root = tmp.path().join("profiles");
    let cli = env!("CARGO_BIN_EXE_rb-cli");

    // 1. Unknown flag fails closed with exit code 2.
    let bad_flag = Command::new(cli)
        .args([
            "desktop-session",
            profiles_root.to_str().unwrap(),
            "primary",
            "--bogus",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));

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
}
