use gpui::{
    App, Bounds, Context, SharedString, Window, WindowBounds, WindowOptions, div, prelude::*, px,
    rgb, size,
};
use std::ffi::CString;
use std::os::raw::{c_char, c_int};

unsafe extern "C" {
    fn stage_d_cef_init(argc: c_int, argv: *mut *mut c_char, cache_dir: *const c_char) -> c_int;
    fn stage_d_open_browser(url: *const c_char, use_chrome_style_views: c_int);
    fn stage_d_cef_shutdown();
}

struct CompanionShell {
    mode_label: SharedString,
    target_url: SharedString,
}

impl Render for CompanionShell {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .p(px(16.0))
            .gap(px(10.0))
            .bg(rgb(0x0f172a))
            .text_color(rgb(0xf8fafc))
            .child(
                div()
                    .text_size(px(14.0))
                    .text_color(rgb(0x38bdf8))
                    .child("rust-browser Stage D — GPUI 0.3 Companion Shell"),
            )
            .child(div().text_size(px(12.0)).child(self.mode_label.clone()))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(rgb(0x94a3b8))
                    .child(self.target_url.clone()),
            )
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let mut cache_dir = String::new();
    let mut use_chrome_style_views = true;
    let mut url = "about:blank".to_string();

    for arg in raw_args.iter().skip(1) {
        if let Some(v) = arg.strip_prefix("--cache-dir=") {
            cache_dir = v.to_string();
        } else if arg == "--mode=parent-view" {
            use_chrome_style_views = false;
        } else if arg == "--mode=chrome-style" {
            use_chrome_style_views = true;
        } else if !arg.starts_with('-') {
            url = arg.clone();
        }
    }

    let mode_label: SharedString = if use_chrome_style_views {
        "Mode: CEF 158 Chrome Style (Views + CEF_CTT_NORMAL) + GPUI 0.3 Coexistence".into()
    } else {
        "Mode: parent_view into GPUI NSWindow (proving Alloy fallback)".into()
    };
    let target_url: SharedString = url.clone().into();

    gpui_platform::application().run(move |cx: &mut App| {
        let c_args: Vec<CString> = raw_args
            .iter()
            .map(|s| CString::new(s.as_str()).unwrap())
            .collect();
        let mut c_ptrs: Vec<*mut c_char> =
            c_args.iter().map(|s| s.as_ptr() as *mut c_char).collect();
        let c_cache = CString::new(cache_dir.as_str()).unwrap();
        let rc = unsafe {
            stage_d_cef_init(
                c_ptrs.len() as c_int,
                c_ptrs.as_mut_ptr(),
                c_cache.as_ptr(),
            )
        };
        if rc != 0 {
            eprintln!("stage_d_cef_init failed rc={rc}");
            std::process::exit(rc);
        }

        let bounds = Bounds::centered(None, size(px(360.0), px(620.0)), cx);
        let ml = mode_label.clone();
        let tu = target_url.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |_, cx| {
                cx.new(|_| CompanionShell {
                    mode_label: ml.clone(),
                    target_url: tu.clone(),
                })
            },
        )
        .detach();

        let c_url = CString::new(url.as_str()).unwrap();
        unsafe {
            stage_d_open_browser(
                c_url.as_ptr(),
                if use_chrome_style_views { 1 } else { 0 },
            );
        }
    });

    unsafe {
        stage_d_cef_shutdown();
    }
}
