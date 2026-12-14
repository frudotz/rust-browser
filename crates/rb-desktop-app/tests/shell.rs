use rb_core::profile::ProfileKind::{Agent, Ephemeral, Human};
use rb_desktop_app::{
    cef_host::{Command, MockEngineAdapter},
    controller::Controller,
    ui_state::BLANK,
};
use rb_extensions::ExtensionRuntimeMode;
use std::{fs, process::Command as Process};
use tempfile::{TempDir, tempdir};

type Shell = Controller<MockEngineAdapter>;
fn boot(root: &TempDir) -> Shell {
    Shell::boot(root.path(), Human, false, MockEngineAdapter::default()).unwrap()
}

#[test]
fn history_is_per_tab_and_new_navigation_truncates_forward_stack() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    let first = app.active().id;
    app.navigate("https://example.org/one").unwrap();
    app.navigate("https://example.org/two").unwrap();
    let second = app.open_tab("http://example.org").unwrap();
    assert!(!app.active().can_go_back);
    app.activate(first).unwrap();
    app.control(Command::Back).unwrap();
    assert_eq!(app.active().url, "https://example.org/one");
    app.control(Command::Forward).unwrap();
    assert_eq!(app.active().url, "https://example.org/two");
    app.control(Command::Back).unwrap();
    app.navigate("https://example.org/three").unwrap();
    assert!(!app.active().can_go_forward);
    app.control(Command::Reload).unwrap();
    app.control(Command::Stop).unwrap();
    assert!(!app.active().is_loading);
    app.close(first).unwrap();
    assert_eq!(app.active().id, second);
    app.close(second).unwrap();
    assert_eq!(app.active().url, BLANK);
    assert!(app.activate(first).is_err());
    app.shutdown().unwrap();
}

#[test]
fn blocked_input_never_creates_or_changes_a_tab() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    for url in [
        "javascript:alert(1)",
        "file:///tmp",
        "data:text/plain,a",
        "https://a\n",
        "https://\u{0}evil",
        &"a".repeat(4097),
    ] {
        assert!(app.navigate(url).is_err());
        assert!(app.open_tab(url).is_err());
        assert!(app.notice.as_ref().unwrap().contains("blocked"));
        assert_eq!(app.shell().tabs().len(), 1);
        assert_eq!(app.active().url, BLANK);
    }
    app.shutdown().unwrap();
}

#[test]
fn lease_crashes_lazy_restore_and_clean_restart() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    assert!(Shell::boot(dir.path(), Human, false, Default::default()).is_err());
    app.navigate("https://example.org/pinned?token=secret")
        .unwrap();
    app.pin().unwrap();
    app.open_tab("https://example.org/other").unwrap();
    drop(app);
    drop(boot(&dir));
    drop(boot(&dir));
    let mut app = boot(&dir);
    assert_eq!(
        app.shell()
            .safe_mode_notice()
            .unwrap()
            .consecutive_unclean_exits,
        3
    );
    assert_eq!(
        app.launch().plan.runtime_mode,
        ExtensionRuntimeMode::Disabled
    );
    assert!(
        app.launch()
            .plan
            .args
            .iter()
            .any(|a| a == "--disable-extensions")
    );
    assert!(
        app.shell()
            .tabs()
            .iter()
            .all(|t| t.is_suspended && !t.is_loading && !t.url.contains("secret"))
    );
    assert!(app.shell().tabs()[0].is_pinned);
    assert!(app.control(Command::Reload).is_err());
    assert!(app.navigate("https://example.org/").is_err());
    app.close(app.active().id).unwrap();
    assert!(app.active().is_suspended);
    app.activate(app.active().id).unwrap();
    assert!(!app.active().is_suspended);
    app.shutdown().unwrap();
    let normal = boot(&dir);
    assert!(!normal.safe_mode());
    assert!(normal.shell().safe_mode_notice().is_none());
    normal.shutdown().unwrap();
}

fn candidate() -> TempDir {
    let src = tempdir().unwrap();
    fs::write(src.path().join("manifest.json"),r#"{"manifest_version":3,"name":"Example","version":"1","permissions":["storage"],"host_permissions":["https://example.org/*"]}"#).unwrap();
    src
}

#[test]
fn explicit_review_including_first_install_and_revoke() {
    let dir = tempdir().unwrap();
    let src = candidate();
    let mut app = boot(&dir);
    app.stage_extension("example", src.path()).unwrap();
    let row = &app.extensions()[0];
    assert_eq!(row.status, "quarantined");
    assert_eq!(row.requested.permissions, ["storage"]);
    assert!(row.additions.contains(&"host:https://example.org/*".into()));
    let digest = row.digest.to_owned();
    assert!(app.approve_extension("example", "wrong").is_err());
    app.reject_extension("example").unwrap();
    assert!(app.approve_extension("example", &digest).is_err());
    app.stage_extension("example", src.path()).unwrap();
    app.shutdown().unwrap();
    let mut safe = Shell::boot(dir.path(), Human, true, Default::default()).unwrap();
    assert!(safe.approve_extension("example", &digest).is_err());
    safe.shutdown().unwrap();
    let mut app = boot(&dir);
    assert!(app.launch().plan.verified_extension_dirs.is_empty());
    app.approve_extension("example", &digest).unwrap();
    assert_eq!(app.extensions()[0].status, "approved");
    app.stage_extension("example", src.path()).unwrap();
    assert_eq!(app.extensions()[0].status, "quarantined");
    app.approve_extension("example", &digest).unwrap();
    app.revoke_extension("example").unwrap();
    app.shutdown().unwrap();
    let app = boot(&dir);
    assert_eq!(app.extensions()[0].status, "blocked");
    assert!(app.launch().plan.verified_extension_dirs.is_empty());
    app.shutdown().unwrap();
}

#[test]
fn tampered_candidate_cannot_be_approved() {
    let dir = tempdir().unwrap();
    let src = candidate();
    let mut app = boot(&dir);
    app.stage_extension("example", src.path()).unwrap();
    let digest = app.extensions()[0].digest.to_owned();
    let path = app
        .launch()
        .plan
        .user_data_dir
        .join("extensions_store")
        .join(format!("example-{}", &digest[..16]))
        .join("manifest.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(path, "{}").unwrap();
    assert!(app.approve_extension("example", &digest).is_err());
    app.shutdown().unwrap();
}

#[test]
fn ephemeral_never_opens_human_stores_or_restores_tabs() {
    let dir = tempdir().unwrap();
    let mut human = boot(&dir);
    human.navigate("https://human.example/").unwrap();
    let mut private = Shell::boot(dir.path(), Ephemeral, false, Default::default()).unwrap();
    let path = private.launch().plan.user_data_dir.clone();
    assert!(!path.starts_with(human.launch().plan.user_data_dir.as_path()));
    assert!(private.launch().bound_proxy().is_some());
    assert_eq!(private.active().url, BLANK);
    assert!(
        private
            .stage_extension("example", candidate().path())
            .is_err()
    );
    private.navigate("https://private.example/").unwrap();
    private.shutdown().unwrap();
    assert!(!path.exists());
    human.shutdown().unwrap();
    let human = boot(&dir);
    assert_eq!(human.active().url, "https://human.example/");
    assert!(
        human
            .shell()
            .history()
            .iter()
            .all(|e| !e.url.contains("private"))
    );
    human.shutdown().unwrap();
    assert!(Shell::boot(dir.path(), Agent, false, Default::default()).is_err());
}

#[test]
fn closing_tabs_keeps_a_selectable_shell_and_session_state_alive() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    app.download("keep.txt", "https://example.org/keep", &b"kept"[..])
        .unwrap();
    let src = candidate();
    app.stage_extension("example", src.path()).unwrap();
    let digest = app.extensions()[0].digest.to_owned();
    assert_eq!(app.extensions()[0].status, "quarantined");

    let first = app.active().id;
    let second = app.open_tab("https://example.org/two").unwrap();
    let third = app.open_tab("https://example.org/three").unwrap();

    // Close the first (background) tab: the active tab is kept.
    app.close(first).unwrap();
    assert_eq!(app.active().id, third);
    assert_eq!(app.shell().tabs().len(), 2);

    // Close the active last tab: selection falls back to the previous tab.
    app.close(third).unwrap();
    assert_eq!(app.active().id, second);

    // Close the active first-of-two tab: selection moves to its successor.
    let fourth = app.open_tab("https://example.org/fourth").unwrap();
    app.activate(second).unwrap();
    app.close(second).unwrap();
    assert_eq!(app.active().id, fourth);

    // Rapid close: the same tab twice is refused without breaking the shell.
    app.close(fourth).unwrap();
    assert!(app.close(fourth).is_err());

    // Closing the only tab leaves one selectable blank tab, and downloads
    // plus the pending extension confirmation survive it.
    assert_eq!(app.shell().tabs().len(), 1);
    assert_eq!(app.active().url, BLANK);
    assert_eq!(app.downloads.notices().count(), 1);
    assert_eq!(app.downloads.open(0).unwrap(), "kept");
    assert_eq!(app.extensions()[0].status, "quarantined");
    assert_eq!(app.extensions()[0].digest, digest);

    // The shell stays usable after the last-tab close.
    app.navigate("https://example.org/after").unwrap();
    assert_eq!(app.active().url, "https://example.org/after");
    app.shutdown().unwrap();
}

#[test]
fn rapid_close_of_every_tab_leaves_one_selectable_tab() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    let mut ids = vec![app.active().id];
    for i in 0..8 {
        ids.push(app.open_tab(&format!("https://example.org/{i}")).unwrap());
    }
    assert_eq!(app.shell().tabs().len(), 9);
    for id in &ids {
        app.close(*id).unwrap();
    }
    assert_eq!(app.shell().tabs().len(), 1);
    assert_eq!(app.active().url, BLANK);
    assert_ne!(app.active().id, ids[0]);
    app.shutdown().unwrap();
}

#[test]
fn download_preview_is_inert_and_verified_and_clear_keeps_the_file() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    app.download("a.txt", "https://example.org/a", &b"hello"[..])
        .unwrap();
    let path = app.downloads.reveal(0).unwrap();
    assert_eq!(app.downloads.open(0).unwrap(), "hello");
    fs::write(&path, "other").unwrap();
    assert!(app.downloads.open(0).is_err());
    app.downloads.clear();
    assert!(path.exists());
    assert!(app.downloads.reveal(0).is_err());
    app.shutdown().unwrap();
}

#[test]
fn cli_smoke_is_isolated_and_structured() {
    let dir = tempdir().unwrap();
    let output = Process::new(env!("CARGO_BIN_EXE_rb-desktop-app"))
        .args(["--headless-smoke", "--profile-root"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["clean_shutdown"], true);
    assert_eq!(summary["safe_mode_recovered"], true);
    assert_eq!(summary["ok"], true);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn repl_switches_sessions_and_resumes_after_explicit_safe_mode() {
    use std::{io::Write, process::Stdio};
    let dir = tempdir().unwrap();
    let mut child = Process::new(env!("CARGO_BIN_EXE_rb-desktop-app"))
        .args(["--interactive-repl", "--profile-root"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"go https://example.org/\nephemeral\nhuman\nsafe\nresume\nquit\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .skip(1)
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows[2]["profile"], "Ephemeral");
    assert_eq!(rows[2]["tabs"][0]["url"], BLANK);
    assert_eq!(rows[3]["tabs"][0]["url"], "https://example.org/");
    assert_eq!(rows[4]["tabs"][0]["is_suspended"], true);
    assert_eq!(rows[5]["safe_mode"], false);
    boot(&dir).shutdown().unwrap();
}

#[test]
fn escalation_and_stale_approval_are_bound_to_the_reviewed_candidate() {
    let dir = tempdir().unwrap();
    let mut app = boot(&dir);
    let src = candidate();
    app.stage_extension("example", src.path()).unwrap();
    let digest = app.extensions()[0].digest.to_string();
    app.approve_extension("example", &digest).unwrap();
    fs::write(src.path().join("manifest.json"),r#"{"manifest_version":3,"name":"Example","version":"2","permissions":["storage","tabs"],"host_permissions":["https://example.org/*","https://other.example/*"]}"#).unwrap();
    app.stage_extension("example", src.path()).unwrap();
    let row = &app.extensions()[0];
    assert_eq!(
        row.additions,
        ["permission:tabs", "host:https://other.example/*"]
    );
    assert!(app.approve_extension("example", &digest).is_err());
    app.shutdown().unwrap();
    let app = boot(&dir);
    assert!(app.launch().plan.verified_extension_dirs.is_empty());
    app.shutdown().unwrap();
}
