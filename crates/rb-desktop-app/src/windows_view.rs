//! Windows DirectX shell. No CEF content is accepted until sandbox integration.
use super::PRODUCT_NAME;
use gpui::{App, Context, Render, Window, WindowOptions, div, prelude::*, rgb};
use std::{cell::RefCell, rc::Rc};

struct Shell;

impl Render for Shell {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .justify_center()
            .items_center()
            .bg(rgb(0x172132))
            .text_color(rgb(0xf1f5fa))
            .child(PRODUCT_NAME)
            .child("Windows preview · Web content is unavailable in this build.")
    }
}

pub fn run(smoke: bool) -> rb_desktop_app::Result<()> {
    let outcome = Rc::new(RefCell::new(Err("Window closed before rendering".into())));
    let result = outcome.clone();
    gpui_platform::application()
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let rendered = result.clone();
            let opening = cx.open_window(WindowOptions::default(), move |window, cx| {
                window.set_window_title(PRODUCT_NAME);
                window.on_next_frame(move |window, _| {
                    window.on_next_frame(move |window, _| {
                        *rendered.borrow_mut() = Ok(());
                        if smoke {
                            window.remove_window();
                        }
                    });
                });
                cx.new(|_| Shell)
            });
            cx.spawn(async move |cx| {
                if let Err(error) = opening.await {
                    *result.borrow_mut() = Err(error.to_string().into());
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
    outcome.replace(Ok(()))
}

/// Launch the sandboxed Chrome-style browser window with a persistent profile.
pub fn browse(root: &std::path::Path, ephemeral: bool) -> rb_desktop_app::Result<()> {
    let temp;
    let profile = if ephemeral {
        temp = tempfile::tempdir()?;
        temp.path().to_path_buf()
    } else {
        let dir = root.join("Profile");
        std::fs::create_dir_all(&dir)?;
        dir
    };
    let host = std::env::current_exe()?.with_file_name(format!("{PRODUCT_NAME} Host.exe"));
    let status = std::process::Command::new(host)
        .env("PROBE_PROFILE", &profile)
        .env("PRODUCT_NAME", PRODUCT_NAME)
        .status()?;
    if !status.success() {
        return Err(format!("Browser exited abnormally ({status})").into());
    }
    Ok(())
}

pub fn cef_smoke() -> rb_desktop_app::Result<()> {
    let profile = tempfile::tempdir()?;
    let host = std::env::current_exe()?.with_file_name(format!("{PRODUCT_NAME} Host.exe"));
    let status = std::process::Command::new(host)
        .env("PROBE_SMOKE", "1")
        .env("PROBE_PROFILE", profile.path())
        .env("PRODUCT_NAME", PRODUCT_NAME)
        .status()?;
    if !status.success() {
        return Err(format!("Chrome window probe failed ({status})").into());
    }
    Ok(())
}
