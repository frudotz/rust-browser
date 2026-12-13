use crate::{
    Result,
    cef_host::{Command, MockEngineAdapter},
    controller::Controller,
    ui_state::BLANK,
};
use rb_core::profile::ProfileKind;
use serde_json::json;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    io::{self, BufRead},
    path::Path,
};

type Shell = Controller<MockEngineAdapter>;

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeSmokeCompletion {
    LoopbackFixture,
    CleanShutdown,
}

#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
pub(crate) fn native_smoke_after_tab_close(kind: ProfileKind) -> NativeSmokeCompletion {
    if kind == ProfileKind::Ephemeral {
        NativeSmokeCompletion::CleanShutdown
    } else {
        NativeSmokeCompletion::LoopbackFixture
    }
}

pub fn smoke(root: &Path, kind: ProfileKind, safe: bool) -> Result<()> {
    // Never approve test content or simulate crashes in an existing user's profile.
    std::fs::create_dir_all(root)?;
    let sandbox = tempfile::tempdir_in(root)?;
    let result = run_smoke(sandbox.path(), kind, safe);
    close_smoke_profile(sandbox)?;
    println!("{}", result?);
    Ok(())
}

pub(crate) fn close_smoke_profile(sandbox: tempfile::TempDir) -> Result<()> {
    make_directories_removable(sandbox.path())?;
    sandbox.close()?;
    Ok(())
}

fn make_directories_removable(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(path)? {
        make_directories_removable(&entry?.path())?;
    }
    #[cfg(unix)]
    let permissions = std::fs::Permissions::from_mode(metadata.permissions().mode() | 0o700);
    #[cfg(not(unix))]
    let mut permissions = metadata.permissions();
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions)?;
    Ok(())
}

fn run_smoke(root: &Path, kind: ProfileKind, safe: bool) -> Result<serde_json::Value> {
    let mut app = Shell::boot(root, kind, safe, Default::default())?;
    app.navigate("https://example.org/first")?;
    app.navigate("https://example.org/second")?;
    app.control(Command::Back)?;
    if !app.active().url.ends_with("/first") {
        return Err("History failed".into());
    }
    app.control(Command::Forward)?;
    app.control(Command::Reload)?;
    app.control(Command::Stop)?;
    let second = app.open_tab(BLANK)?;
    app.close(second)?;
    if app.navigate("javascript:alert(1)").is_ok() {
        return Err("Policy failed".into());
    }
    app.shutdown()?;
    let mut app = Shell::boot(root, ProfileKind::Human, false, Default::default())?;
    app.navigate("https://example.org/restore")?;
    let src = tempfile::tempdir()?;
    std::fs::write(
        src.path().join("manifest.json"),
        r#"{"manifest_version":3,"version":"1","name":"Smoke fixture","permissions":["storage"]}"#,
    )?;
    app.stage_extension("fixture", src.path())?;
    let row = &app.extensions()[0];
    if row.status != "quarantined" {
        return Err("Unexpected extension state".into());
    }
    let digest = row.digest.to_string();
    app.approve_extension("fixture", &digest)?;
    app.revoke_extension("fixture")?;
    app.download("sample.txt", "https://example.org/file", &b"sample"[..])?;
    let marking = app
        .downloads
        .notices()
        .next()
        .ok_or("Missing download")?
        .os_marking;
    app.shutdown()?;
    let app = Shell::boot(root, ProfileKind::Human, true, Default::default())?;
    if app.shell().safe_mode_notice().is_none() || !app.active().is_suspended {
        return Err("Safe Mode restore failed".into());
    }
    app.shutdown()?;
    let app = Shell::boot(root, ProfileKind::Human, false, Default::default())?;
    if app.safe_mode() || app.active().is_suspended {
        return Err("Recovery failed".into());
    }
    app.shutdown()?;
    Ok(
        json!({"ok":true,"engine":"mock","profile":kind,"navigation":true,"tabs":true,
    "safe_mode_recovered":true,"extension":"quarantined-approved-revoked","download":marking,"clean_shutdown":true}),
    )
}

const HELP: &str = "new [URL], go URL, select ID, close [ID], pin, back, forward, reload, stop, tabs, human, ephemeral, safe, resume, stage ID DIR, extensions, approve ID DIGEST, reject ID, revoke ID, downloads, open INDEX, reveal INDEX, clear, quit";

fn execute(app: &mut Shell, line: &str) -> Result<()> {
    let (verb, args) = line.split_once(' ').unwrap_or((line, ""));
    match verb {
        "new" => {
            app.open_tab(if args.is_empty() { BLANK } else { args })?;
        }
        "go" => app.navigate(args)?,
        "close" => app.close(if args.is_empty() {
            app.active().id
        } else {
            args.parse()?
        })?,
        "select" => app.activate(args.parse()?)?,
        "pin" => app.pin()?,
        "back" => app.control(Command::Back)?,
        "forward" => app.control(Command::Forward)?,
        "reload" => app.control(Command::Reload)?,
        "stop" => app.control(Command::Stop)?,
        "stage" => {
            let (id, path) = args.split_once(' ').ok_or(HELP)?;
            app.stage_extension(id, Path::new(path))?;
        }
        "extensions" => println!("{}", serde_json::to_string(&app.extensions())?),
        "approve" => {
            let (id, digest) = args.split_once(' ').ok_or(HELP)?;
            app.approve_extension(id, digest)?;
        }
        "reject" => app.reject_extension(args)?,
        "revoke" => app.revoke_extension(args)?,
        "downloads" => println!(
            "{}",
            serde_json::to_string(&app.downloads.notices().collect::<Vec<_>>())?
        ),
        "open" => println!("{}", app.downloads.open(args.parse()?)?),
        "reveal" => println!("{:?}", app.downloads.reveal(args.parse()?)?),
        "clear" => app.downloads.clear(),
        "tabs" => {}
        _ => println!("{HELP}"),
    }
    Ok(())
}

fn status(app: &Shell) {
    println!(
        "{}",
        json!({"profile":app.launch().plan.profile_kind,"safe_mode":app.safe_mode(),
        "banner":app.shell().safe_mode_notice(),"active":app.active().id,"tabs":app.shell().tabs()})
    );
}

pub fn repl(root: &Path, mut kind: ProfileKind, safe: bool) -> Result<()> {
    let mut app = Shell::boot(root, kind, safe, Default::default())?;
    println!("Mock engine. Extension decisions take effect on restart. {HELP}");
    status(&app);
    for line in io::stdin().lock().lines() {
        let line = line?;
        match line.as_str() {
            "quit" => break,
            "human" | "ephemeral" | "safe" | "resume" => {
                app.shutdown()?;
                kind = match line.as_str() {
                    "human" => ProfileKind::Human,
                    "ephemeral" => ProfileKind::Ephemeral,
                    _ => kind,
                };
                app = Shell::boot(root, kind, line == "safe", Default::default())?;
            }
            _ => {
                if let Err(e) = execute(&mut app, &line) {
                    eprintln!("Action refused: {e}");
                }
            }
        }
        status(&app);
    }
    app.shutdown()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_native_smoke_transitions_from_tab_close_to_clean_shutdown() {
        let stage = native_smoke_after_tab_close(ProfileKind::Ephemeral);
        assert_eq!(stage, NativeSmokeCompletion::CleanShutdown);
    }
}
