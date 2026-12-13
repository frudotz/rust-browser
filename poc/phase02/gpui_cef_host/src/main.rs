use gpui::{
    div, prelude::*, px, rgb, size, App, Bounds, Context, SharedString, Window, WindowBounds,
    WindowOptions,
};
use std::ffi::CString;
use std::os::raw::{c_char, c_int};

unsafe extern "C" {
    fn cef_bridge_init(argc: c_int, argv: *mut *mut c_char, cache_dir: *const c_char, keep_live: c_int) -> c_int;
    fn cef_bridge_attach_to_key_window(urls: *const *const c_char, count: c_int);
    fn cef_bridge_shutdown();
}

struct IntegratedShell {
    tabs: Vec<SharedString>,
    active_url: SharedString,
}

impl Render for IntegratedShell {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let mut bar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(4.0))
            .px(px(8.0))
            .h(px(36.0))
            .bg(rgb(0x111827))
            .overflow_hidden();

        for (i, title) in self.tabs.iter().enumerate() {
            bar = bar.child(
                div()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(if i == 0 { rgb(0x1f2937) } else { rgb(0x111827) })
                    .text_color(if i == 0 { rgb(0xf9fafb) } else { rgb(0x9ca3af) })
                    .text_size(px(12.0))
                    .child(title.clone()),
            );
        }

        let nav = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.0))
            .px(px(12.0))
            .h(px(40.0))
            .bg(rgb(0x1f2937))
            .text_color(rgb(0xe5e7eb))
            .child(div().text_size(px(12.0)).child("←  →  ↻"))
            .child(
                div()
                    .flex_1()
                    .px(px(10.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(rgb(0x0f172a))
                    .text_size(px(12.0))
                    .child(self.active_url.clone()),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(rgb(0x34d399))
                    .child("GPUI 0.3 + Sandboxed CEF 158 (Single Host / Multi-Process Helpers)"),
            );

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(0x0b1120))
            .child(bar)
            .child(nav)
            .child(div().flex_1())
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let mut cache_dir = String::new();
    let mut keep_live: i32 = 0;
    let mut urls: Vec<String> = Vec::new();
    for arg in raw_args.iter().skip(1) {
        if let Some(v) = arg.strip_prefix("--cache-dir=") {
            cache_dir = v.to_string();
        } else if let Some(v) = arg.strip_prefix("--keep=") {
            keep_live = v.parse().unwrap_or(0);
        } else if !arg.starts_with('-') {
            urls.push(arg.clone());
        }
    }
    if urls.is_empty() {
        urls.push("about:blank".to_string());
    }

    let active_url: SharedString = urls[0].clone().into();
    let tabs: Vec<SharedString> = (0..urls.len()).map(|i| format!("Tab {}", i + 1).into()).collect();

    gpui_platform::application().run(move |cx: &mut App| {
        // Initialize CEF AFTER GPUI registers GPUIApplication (cef_bridge_init attaches CefAppProtocol dynamically)
        let c_args: Vec<CString> = raw_args
            .iter()
            .map(|s| CString::new(s.as_str()).unwrap())
            .collect();
        let mut c_ptrs: Vec<*mut c_char> = c_args.iter().map(|s| s.as_ptr() as *mut c_char).collect();
        let c_cache = CString::new(cache_dir.as_str()).unwrap();
        let rc = unsafe {
            cef_bridge_init(c_ptrs.len() as c_int, c_ptrs.as_mut_ptr(), c_cache.as_ptr(), keep_live)
        };
        if rc != 0 {
            eprintln!("cef_bridge_init failed rc={}", rc);
            std::process::exit(rc);
        }

        let bounds = Bounds::centered(None, size(px(1280.0), px(800.0)), cx);
        let tabs_for_win = tabs.clone();
        let url_for_win = active_url.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |_, cx| {
                cx.new(|_| IntegratedShell {
                    tabs: tabs_for_win.clone(),
                    active_url: url_for_win.clone(),
                })
            },
        )
        .detach();

        let c_urls: Vec<CString> = urls.iter().map(|u| CString::new(u.as_str()).unwrap()).collect();
        let url_ptrs: Vec<*const c_char> = c_urls.iter().map(|s| s.as_ptr()).collect();
        unsafe {
            cef_bridge_attach_to_key_window(url_ptrs.as_ptr(), url_ptrs.len() as c_int);
        }
    });

    unsafe {
        cef_bridge_shutdown();
    }
}
