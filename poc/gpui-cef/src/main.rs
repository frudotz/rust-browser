use gpui::{
    div, prelude::*, px, rgb, size, App, Bounds, Context, SharedString, Window, WindowBounds,
    WindowOptions,
};

struct BrowserShell {
    tabs: Vec<(SharedString, SharedString)>,
    active_tab: usize,
    url: SharedString,
}

impl Render for BrowserShell {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let mut tab_bar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(4.0))
            .px(px(8.0))
            .h(px(36.0))
            .bg(rgb(0x111827))
            .overflow_hidden();

        for (i, (title, mem)) in self.tabs.iter().enumerate() {
            let is_active = i == self.active_tab;
            tab_bar = tab_bar.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(4.0))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(if is_active { rgb(0x1f2937) } else { rgb(0x111827) })
                    .text_color(if is_active { rgb(0xf9fafb) } else { rgb(0x9ca3af) })
                    .text_size(px(12.0))
                    .child(title.clone())
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(rgb(0x60a5fa))
                            .child(mem.clone()),
                    ),
            );
        }

        let nav_bar = div()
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
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(rgb(0x0f172a))
                    .text_size(px(13.0))
                    .child(self.url.clone()),
            )
            .child(
                div()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(rgb(0x065f46))
                    .text_color(rgb(0xd1fae5))
                    .text_size(px(11.0))
                    .child("Sandbox: ON · Governor: Active"),
            );

        let viewport = div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgb(0x0b1120))
            .text_color(rgb(0x94a3b8))
            .text_size(px(14.0))
            .child("CEF Native Child NSView Host Area (1280×724)");

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(0x0b1120))
            .child(tab_bar)
            .child(nav_bar)
            .child(viewport)
    }
}

fn main() {
    let tab_count: usize = std::env::var("RB_TABS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);

    gpui_platform::application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.0), px(800.0)), cx);
        let tabs: Vec<(SharedString, SharedString)> = (0..tab_count)
            .map(|i| {
                let title: SharedString = format!("Tab {}", i + 1).into();
                let mem: SharedString = if i == 0 {
                    "32M".into()
                } else {
                    "zzz".into()
                };
                (title, mem)
            })
            .collect();

        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|_| BrowserShell {
                    tabs,
                    active_tab: 0,
                    url: "https://site0.localhost/article?id=0".into(),
                })
            },
        )
        .detach();
        println!("GPUI_READY pid={}", std::process::id());
    });
}
