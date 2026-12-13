use gpui::{
    div, prelude::*, px, rgb, size, App, Bounds, Context, SharedString, Window, WindowBounds,
    WindowOptions,
};
use std::io::{Read, Write};
use std::net::TcpStream;

#[derive(Clone)]
struct DocBlock {
    kind: &'static str,
    text: SharedString,
}

#[derive(Clone)]
struct StaticTab {
    title: SharedString,
    url: SharedString,
    raw_bytes: usize,
    blocks: Vec<DocBlock>,
}

fn fetch_http_local(host_port: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(host_port).expect("connect local server");
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        path
    );
    stream.write_all(req.as_bytes()).expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read resp");
    let text = String::from_utf8_lossy(&buf).into_owned();
    if let Some(pos) = text.find("\r\n\r\n") {
        text[pos + 4..].to_string()
    } else {
        text
    }
}

fn extract_blocks(html: &str) -> Vec<DocBlock> {
    let mut out = Vec::new();
    for (tag, kind) in [("h1", "h1"), ("h2", "h2"), ("p", "p"), ("code", "code")] {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        let mut rest = html;
        while let Some(s) = rest.find(&open) {
            rest = &rest[s + open.len()..];
            let Some(gt) = rest.find('>') else { break };
            rest = &rest[gt + 1..];
            let Some(e) = rest.find(&close) else { break };
            let inner = rest[..e].trim();
            if !inner.is_empty() {
                // Strip any nested inline tags simply
                let mut clean = String::with_capacity(inner.len());
                let mut in_tag = false;
                for ch in inner.chars() {
                    match ch {
                        '<' => in_tag = true,
                        '>' => in_tag = false,
                        _ if !in_tag => clean.push(ch),
                        _ => {}
                    }
                }
                if !clean.is_empty() {
                    out.push(DocBlock {
                        kind,
                        text: clean.into(),
                    });
                }
            }
            rest = &rest[e + close.len()..];
        }
    }
    out
}

struct StaticReaderApp {
    tabs: Vec<StaticTab>,
    active: usize,
}

impl Render for StaticReaderApp {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let mut bar = div()
            .flex()
            .flex_row()
            .gap(px(4.0))
            .px(px(8.0))
            .h(px(34.0))
            .items_center()
            .bg(rgb(0x111827))
            .overflow_hidden();

        for (i, t) in self.tabs.iter().enumerate() {
            bar = bar.child(
                div()
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .bg(if i == self.active { rgb(0x1f2937) } else { rgb(0x111827) })
                    .text_color(if i == self.active { rgb(0xf8fafc) } else { rgb(0x9ca3af) })
                    .text_size(px(11.0))
                    .child(t.title.clone()),
            );
        }

        let cur = &self.tabs[self.active];
        let mut content = div()
            .flex_1()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .p(px(20.0))
            .bg(rgb(0xfafafa))
            .text_color(rgb(0x18181b))
            .overflow_hidden();

        content = content.child(
            div()
                .text_size(px(11.0))
                .text_color(rgb(0x059669))
                .child(format!(
                    "Native Rust Reader (Zero JS / Zero Blink) · {} tabs loaded · active {} bytes · {} blocks · {}",
                    self.tabs.len(),
                    cur.raw_bytes,
                    cur.blocks.len(),
                    cur.url
                )),
        );

        for blk in cur.blocks.iter().take(24) {
            let el = match blk.kind {
                "h1" => div().text_size(px(22.0)).child(blk.text.clone()),
                "h2" => div().text_size(px(16.0)).text_color(rgb(0x1e3a8a)).child(blk.text.clone()),
                "code" => div()
                    .p(px(6.0))
                    .rounded(px(4.0))
                    .bg(rgb(0x18181b))
                    .text_color(rgb(0xe4e4e7))
                    .text_size(px(12.0))
                    .child(blk.text.clone()),
                _ => div().text_size(px(13.0)).child(blk.text.clone()),
            };
            content = content.child(el);
        }

        div().flex().flex_col().size_full().child(bar).child(content)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host_port = args.get(1).cloned().expect("usage: static_reader 127.0.0.1:PORT COUNT");
    let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(12);

    let mut tabs = Vec::with_capacity(count);
    for i in 0..count {
        let path = format!("/article?id={}&oac=1", i);
        let html = fetch_http_local(&host_port, &path);
        let raw_bytes = html.len();
        let blocks = extract_blocks(&html);
        tabs.push(StaticTab {
            title: format!("Article {}", i).into(),
            url: format!("http://static{}.localhost:{}{}", i, host_port.split(':').nth(1).unwrap_or("80"), path).into(),
            raw_bytes,
            blocks,
        });
    }
    let total_blocks: usize = tabs.iter().map(|t| t.blocks.len()).sum();

    gpui_platform::application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.0), px(800.0)), cx);
        let tabs_clone = tabs.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|_| StaticReaderApp {
                    tabs: tabs_clone,
                    active: 0,
                })
            },
        )
        .detach();
        println!(
            "STATIC_READER_READY pid={} tabs={} blocks={}",
            std::process::id(),
            count,
            total_blocks
        );
    });
}
