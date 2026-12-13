use anyrender::ImageRenderer;
use anyrender_tiny_skia::TinySkiaImageRenderer;
use anyrender_vello_cpu::VelloCpuImageRenderer;
use blitz_dom::{BaseDocument, DocumentConfig};
use blitz_html::HtmlDocument;
use blitz_paint::paint_scene;
use blitz_traits::net::DummyNetProvider;
use blitz_traits::shell::{ColorScheme, Viewport};
use std::fs;
use std::sync::Arc;
use std::time::Instant;

fn load_and_resolve(html: &str, width: u32, height: u32) -> (BaseDocument, f64) {
    let t0 = Instant::now();
    let cfg = DocumentConfig {
        viewport: Some(Viewport::new(width, height, 1.0, ColorScheme::Light)),
        base_url: Some("https://doc.local/".to_string()),
        net_provider: Some(Arc::new(DummyNetProvider)),
        ..Default::default()
    };
    let mut doc: BaseDocument = HtmlDocument::from_html(html, cfg).into();
    doc.resolve_frame(blitz_traits::time::Timestamp::default());
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    (doc, ms)
}

fn non_white_pixels(rgba: &[u8]) -> usize {
    rgba.chunks_exact(4)
        .filter(|px| px[0] < 245 || px[1] < 245 || px[2] < 245)
        .count()
}

fn bench_renderer<R: ImageRenderer>(doc: &mut BaseDocument, w: u32, h: u32) -> (f64, Vec<f64>, usize, u64) {
    let mut renderer = R::new(w, h);
    let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];

    // First paint at scroll y=0
    let t0 = Instant::now();
    renderer.render(
        |scene| {
            paint_scene(scene, doc, 1.0, w, h, 0, 0);
        },
        &mut buf,
    );
    let first_paint_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let first_non_white = non_white_pixels(&buf);

    // 30 scroll repaint steps across the document
    let mut scroll_times = Vec::with_capacity(30);
    let mut diff_checksum: u64 = 0;
    let prev_sample: Vec<u8> = buf.iter().step_by(257).copied().collect();
    for step in 1..=30u32 {
        let y_off = step * 120;
        let ts = Instant::now();
        renderer.render(
            |scene| {
                paint_scene(scene, doc, 1.0, w, h, 0, y_off);
            },
            &mut buf,
        );
        scroll_times.push(ts.elapsed().as_secs_f64() * 1000.0);
        if step == 10 {
            let cur_sample: Vec<u8> = buf.iter().step_by(257).copied().collect();
            diff_checksum = prev_sample
                .iter()
                .zip(cur_sample.iter())
                .filter(|(a, b)| a != b)
                .count() as u64;
        }
    }
    (first_paint_ms, scroll_times, first_non_white, diff_checksum)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let backend = args.get(1).map(|s| s.as_str()).unwrap_or("tiny_skia");
    let hold_sec: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    let html_paths: Vec<String> = args.iter().skip(3).cloned().collect();
    assert!(!html_paths.is_empty(), "usage: blitz-doc-bench <tiny_skia|vello_cpu> <hold_sec> <file1.html> ...");

    let w = 1280u32;
    let h = 800u32;

    let mut docs: Vec<BaseDocument> = Vec::with_capacity(html_paths.len());
    let mut parse_resolve_ms = Vec::with_capacity(html_paths.len());
    for p in &html_paths {
        let html = fs::read_to_string(p).expect("read html file");
        let (doc, ms) = load_and_resolve(&html, w, h);
        parse_resolve_ms.push(ms);
        docs.push(doc);
    }

    // Paint active document (docs[0]) and benchmark 30 scroll repaints
    let (first_paint_ms, mut scroll_times, non_white, scroll_diff_samples) = match backend {
        "vello_cpu" => bench_renderer::<VelloCpuImageRenderer>(&mut docs[0], w, h),
        _ => bench_renderer::<TinySkiaImageRenderer>(&mut docs[0], w, h),
    };
    scroll_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = scroll_times[scroll_times.len() / 2];
    let p95 = scroll_times[(scroll_times.len() * 95) / 100];
    let total_parse_ms: f64 = parse_resolve_ms.iter().sum();

    println!(
        "BLITZ_READY pid={} backend={} docs={} first_resolve_ms={:.2} total_resolve_ms={:.2} first_paint_ms={:.2} scroll_p50_ms={:.2} scroll_p95_ms={:.2} non_white_px={} scroll_diff_samples={}",
        std::process::id(),
        backend,
        docs.len(),
        parse_resolve_ms[0],
        total_parse_ms,
        first_paint_ms,
        p50,
        p95,
        non_white,
        scroll_diff_samples
    );

    // Hold docs in memory briefly so external proc_pid_rusage + macOS footprint can sample cleanly
    std::thread::sleep(std::time::Duration::from_secs(hold_sec));
    // Keep docs alive until after sleep
    std::hint::black_box(docs.len());
}
