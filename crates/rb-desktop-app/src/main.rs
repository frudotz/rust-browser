#![cfg_attr(
    all(windows, feature = "gpui-window", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use rb_core::profile::ProfileKind;
use rb_desktop_app::{Result, driver};
use std::path::PathBuf;

#[cfg(all(windows, feature = "gpui-window"))]
mod windows_view;

#[cfg(windows)]
const PRODUCT_NAME: &str = match option_env!("PRODUCT_NAME") {
    Some(name) => name,
    None => include_str!("../PRODUCT_NAME"),
};

#[cfg(not(windows))]
const USAGE: &str = "rb-desktop-app [--profile-root DIR] [--safe-mode] [--ephemeral] [--headless-smoke | --interactive-repl]";

fn main() -> Result<()> {
    #[cfg(windows)]
    let usage = format!(
        "{PRODUCT_NAME} [--profile-root DIR] [--safe-mode] [--ephemeral] [--headless-smoke | --interactive-repl | --native-smoke | --cef-smoke]"
    );
    #[cfg(not(windows))]
    let usage = USAGE;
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
                        .ok_or_else(|| usage.to_string())?,
                ))
            }
            #[cfg(all(feature = "gpui-window", any(windows, target_os = "macos")))]
            "--native-smoke" if mode.is_none() => mode = Some(arg),
            #[cfg(all(windows, feature = "gpui-window"))]
            "--cef-smoke" if mode.is_none() => mode = Some(arg),
            "--safe-mode" => safe = true,
            "--ephemeral" => kind = ProfileKind::Ephemeral,
            "--headless-smoke" | "--interactive-repl" if mode.is_none() => mode = Some(arg),
            "-h" | "--help" => {
                println!("{usage}");
                return Ok(());
            }
            _ => return Err(usage.into()),
        }
    }
    #[cfg(windows)]
    let root = root.unwrap_or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(PRODUCT_NAME)
    });
    #[cfg(not(windows))]
    let root = root.unwrap_or_else(|| std::env::home_dir().unwrap_or_default().join(".rb-desktop"));
    match mode.as_deref() {
        Some("--headless-smoke") => driver::smoke(&root, kind, safe),
        Some("--interactive-repl") => driver::repl(&root, kind, safe),
        #[cfg(all(feature = "gpui-window", target_os = "macos"))]
        None | Some("--native-smoke") => {
            rb_desktop_app::gpui_view::run(root, kind, safe, mode.is_some())
        }
        #[cfg(all(windows, feature = "gpui-window"))]
        Some("--cef-smoke") => windows_view::cef_smoke(),
        #[cfg(all(windows, feature = "gpui-window"))]
        Some("--native-smoke") => windows_view::run(true),
        #[cfg(all(windows, feature = "gpui-window"))]
        None => windows_view::browse(&root, matches!(kind, ProfileKind::Ephemeral)),
        _ => Err(usage.into()),
    }
}
