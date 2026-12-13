use rb_core::profile::ProfileKind;
use rb_desktop_app::{Result, driver};
use std::path::PathBuf;

const USAGE: &str = "rb-desktop-app [--profile-root DIR] [--safe-mode] [--ephemeral] [--headless-smoke | --interactive-repl]";

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut root = None;
    let mut kind = ProfileKind::Human;
    let mut safe = false;
    let mut mode = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--profile-root" => {
                root = Some(PathBuf::from(
                    args.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))
                        .ok_or(USAGE)?,
                ))
            }
            #[cfg(all(feature = "gpui-window", target_os = "macos"))]
            "--native-smoke" if mode.is_none() => mode = Some(arg),
            "--safe-mode" => safe = true,
            "--ephemeral" => kind = ProfileKind::Ephemeral,
            "--headless-smoke" | "--interactive-repl" if mode.is_none() => mode = Some(arg),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let root = root.unwrap_or_else(|| std::env::home_dir().unwrap_or_default().join(".rb-desktop"));
    match mode.as_deref() {
        Some("--headless-smoke") => driver::smoke(&root, kind, safe),
        Some("--interactive-repl") => driver::repl(&root, kind, safe),
        #[cfg(all(feature = "gpui-window", target_os = "macos"))]
        None | Some("--native-smoke") => {
            rb_desktop_app::gpui_view::run(root, kind, safe, mode.is_some())
        }
        _ => Err(USAGE.into()),
    }
}
