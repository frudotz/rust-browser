#!/usr/bin/env python3
"""Phase 0.2 WP-B: Real Blitz 0.3.0-beta.7 (tiny-skia & vello_cpu) vs Headed Chrome 158 Benchmark.

Generates realistic rich HTML/CSS documents (CSS Grid/Flexbox, HTML tables with colspan & rowspan,
inline SVG architecture diagrams, embedded PNG raster images, hyperlinks, code blocks, and
Turkish UTF-8 editorial prose) and benchmarks:
  - Blitz 0.3.0-beta.7 (DummyNetProvider, zero network, tiny_skia & vello_cpu) at 1, 12, 20 docs (n=3)
  - Matched Headed Chrome 158.0.8127.108 on the EXACT same 1, 12, 20 rich HTML/CSS documents (n=3)
"""
import base64
import http.server
import json
import os
import re
import shutil
import socketserver
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import zlib
from pathlib import Path

ROOT = Path.cwd().resolve()
CACHE = ROOT / '.cache'
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
OUT_FILE = ROOT / 'benchmarks' / 'phase02' / 'blitz_doc_engine_results.json'


def make_png_b64(w: int, h: int, seed: int) -> str:
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        rv = (y * 5 + seed * 29) & 0xFF
        for x in range(w):
            raw.extend([(rv + x) & 0xFF, (rv ^ (x * 3)) & 0xFF, ((x + y + seed) * 7) & 0xFF])
    def ch(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
    png = b'\x89PNG\r\n\x1a\n' + ch(b'IHDR', ihdr) + ch(b'IDAT', zlib.compress(bytes(raw), 1)) + ch(b'IEND', b'')
    return base64.b64encode(png).decode('ascii')


def make_rich_document(idx: int, png_b64: str) -> str:
    # Realistic Wikipedia/MDN/GitHub-README hybrid with Flexbox, Grid, colspan/rowspan tables,
    # inline SVG diagram, embedded PNG raster, hyperlinks, code blocks, and Turkish UTF-8 text.
    sections = []
    for s in range(18):
        rows = []
        for r in range(4):
            if r == 0:
                rows.append(
                    f'<tr><td rowspan="2">Grup-{s}</td><td>Ölçüm-{s}-{r}</td>'
                    f'<td colspan="2">Değer {(idx * 17 + s * 11) % 997} MiB · Doğrulandı</td></tr>'
                )
            elif r == 1:
                rows.append(
                    f'<tr><td>Alt-{s}-{r}</td><td>{(idx + s * 3) % 100}%</td><td><code>ok</code></td></tr>'
                )
            else:
                rows.append(
                    f'<tr><td>Satır-{s}-{r}</td><td>Türkçe: çğıöşüÇĞİÖŞÜ</td>'
                    f'<td><a href="#sec-{s}">Bölüm {s}</a></td><td>{(r * 31 + idx) % 500} ms</td></tr>'
                )
        sections.append(f"""
        <section id="sec-{s}" class="card">
          <h2>{s + 1}. Sistem Mimarisi ve Belge Motoru Değerlendirmesi ({idx})</h2>
          <p>Bu belge gerçek teknik dokümantasyon, Wikipedia ve MDN benzeri düzen karmaşıklığını temsil eder.
          Stylo CSS kaskadı, Taffy Flexbox/Grid yerleşimi, satır içi SVG diyagramları, birleştirilmiş hücreli
          HTML tabloları (<code>colspan</code> / <code>rowspan</code>) ve Türkçe UTF-8 karakter şekillendirmesi
          birlikte ölçülür. <a href="https://example.invalid/doc/{idx}/sec/{s}">Referans bağlantı {s}</a>.</p>
          <table>
            <thead><tr><th>Kategori</th><th>Özellik</th><th>Metrik</th><th>Durum</th></tr></thead>
            <tbody>{''.join(rows)}</tbody>
          </table>
          <pre><code>pub fn resolve_document_{s}(tab_id: u64) -&gt; usize {{ (tab_id as usize) * 4096 + {s} }}</code></pre>
        </section>""")

    return f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>Teknik Belge {idx} — Rust Tarayıcı Araştırması</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #f8fafc; color: #0f172a; line-height: 1.6; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 18px 28px; display: flex; justify-content: space-between; align-items: center; }}
  .layout {{ display: grid; grid-template-columns: 220px 1fr; gap: 20px; max-width: 1180px; margin: 20px auto; padding: 0 16px; }}
  nav {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; font-size: 13px; }}
  nav a {{ display: block; color: #2563eb; text-decoration: none; padding: 4px 0; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 18px; margin-bottom: 16px; }}
  .media-row {{ display: flex; gap: 16px; align-items: center; margin: 14px 0; }}
  .hero {{ width: 420px; height: 240px; border-radius: 6px; border: 1px solid #cbd5e1; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }}
  thead th {{ background: #f1f5f9; }}
  pre {{ background: #1e293b; color: #e2e8f0; padding: 12px; border-radius: 6px; font-size: 12px; overflow: hidden; }}
</style></head>
<body>
<header>
  <h1>Teknik Rapor #{idx}: Hafif Yerel Belge Motoru</h1>
  <span>Tier 1 · Salt Okunur · UTF-8</span>
</header>
<div class="layout">
  <nav>
    <strong>İçindekiler</strong>
    {''.join(f'<a href="#sec-{k}">Bölüm {k + 1}</a>' for k in range(10))}
  </nav>
  <main>
    <div class="card">
      <div class="media-row">
        <img class="hero" src="data:image/png;base64,{png_b64}" width="420" height="240" alt="Şema {idx}">
        <svg width="320" height="200" viewBox="0 0 320 200" xmlns="http://www.w3.org/2000/svg">
          <rect x="4" y="4" width="312" height="192" rx="8" fill="#eff6ff" stroke="#3b82f6" stroke-width="2"/>
          <rect x="24" y="30" width="80" height="44" rx="6" fill="#2563eb"/>
          <rect x="124" y="30" width="80" height="44" rx="6" fill="#0d9488"/>
          <rect x="224" y="30" width="72" height="44" rx="6" fill="#7c3aed"/>
          <line x1="104" y1="52" x2="124" y2="52" stroke="#1e293b" stroke-width="2"/>
          <line x1="204" y1="52" x2="224" y2="52" stroke="#1e293b" stroke-width="2"/>
          <circle cx="160" cy="136" r="34" fill="#dbeafe" stroke="#1d4ed8" stroke-width="2"/>
        </svg>
      </div>
    </div>
    {''.join(sections)}
  </main>
</div>
</body></html>"""


def build_blitz():
    env = {
        **os.environ,
        'PATH': f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        'CARGO_HOME': str(CACHE / 'cargo-home'),
        'CARGO_TARGET_DIR': str(CACHE / 'target'),
    }
    subprocess.check_call(
        ['cargo', 'build', '--release', '--manifest-path', 'poc/phase02/blitz_doc_engine/Cargo.toml'],
        env=env,
    )
    b = CACHE / 'target' / 'release' / 'blitz-doc-bench'
    assert b.exists()
    print(f'Built blitz-doc-bench ({b.stat().st_size / 1048576:.2f} MiB)!', flush=True)
    return b


def run_blitz(binary: Path, backend: str, files: list):
    p = subprocess.Popen([str(binary), backend, '3', *[str(f) for f in files]],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = p.stdout.readline().strip()
    if not line.startswith('BLITZ_READY'):
        p.kill(); _, err = p.communicate(timeout=5)
        raise RuntimeError(f'Blitz failed: {line} / {err[:500]}')
    time.sleep(0.8)
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(p.pid)], text=True))
    fp_tmp = tempfile.mktemp(suffix='.json')
    cats = {}
    try:
        subprocess.run(['/usr/bin/footprint', '-j', fp_tmp, '-p', str(p.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
        fp = json.load(open(fp_tmp))
        for k, v in fp['processes'][0]['categories'].items():
            val = (v.get('dirty', 0) + v.get('swapped', 0)) / 1048576
            if val >= 0.2:
                cats[k] = round(val, 2)
    finally:
        if os.path.exists(fp_tmp):
            os.remove(fp_tmp)
    p.wait(timeout=10)
    kv = dict(re.findall(r'(\w+)=([^\s]+)', line))
    mib = round(sum(v['footprint'] for v in ru.values()) / 1048576, 3)
    return {
        'rusage_mib': mib,
        'first_resolve_ms': float(kv['first_resolve_ms']),
        'total_resolve_ms': float(kv['total_resolve_ms']),
        'first_paint_ms': float(kv['first_paint_ms']),
        'scroll_p50_ms': float(kv['scroll_p50_ms']),
        'scroll_p95_ms': float(kv['scroll_p95_ms']),
        'non_white_px': int(kv['non_white_px']),
        'scroll_diff_samples': int(kv['scroll_diff_samples']),
        'top_vm_cats_mib': dict(sorted(cats.items(), key=lambda x: -x[1])[:6]),
    }


def run_chrome_rich(urls: list):
    script = """
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const urls = JSON.parse(process.env.URLS_JSON)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-chr-rich-'))
const c = spawn(process.env.CHROME, [
  '--remote-debugging-pipe', '--user-data-dir=' + dir, '--no-first-run', '--no-default-browser-check',
  '--window-size=1280,800', '--mute-audio', 'about:blank'
], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] })
let id = 0, buf = '', pending = new Map()
c.stdio[4].setEncoding('utf8').on('data', d => {
  const parts = (buf + d).split('\\0'); buf = parts.pop()
  for (const p of parts) { if (!p) continue; const m = JSON.parse(p); pending.get(m.id)?.(m); pending.delete(m.id) }
})
const call = (method, params = {}, sessionId) => new Promise((res, rej) => {
  const n = ++id, t = setTimeout(() => rej(new Error('to ' + method)), 25000)
  pending.set(n, m => { clearTimeout(t); m.error ? rej(new Error(m.error.message)) : res(m.result) })
  c.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\\0')
})
try {
  const { targetInfos } = await call('Target.getTargets')
  const first = targetInfos.find(t => t.type === 'page')
  const s0 = (await call('Target.attachToTarget', { targetId: first.targetId, flatten: true })).sessionId
  await call('Page.navigate', { url: urls[0] }, s0)
  for (let k = 0; k < 120; k++) {
    await sleep(25)
    try { if ((await call('Runtime.evaluate', { expression: 'document.readyState==="complete"', returnByValue: true }, s0)).result?.value) break } catch {}
  }
  for (let i = 1; i < urls.length; i++) {
    const { targetId } = await call('Target.createTarget', { url: 'about:blank', background: true })
    const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
    await call('Page.navigate', { url: urls[i] }, sessionId)
    for (let k = 0; k < 120; k++) {
      await sleep(25)
      try { if ((await call('Runtime.evaluate', { expression: 'document.readyState==="complete"', returnByValue: true }, sessionId)).result?.value) break } catch {}
    }
  }
  await call('Target.activateTarget', { targetId: first.targetId })
  await sleep(2500)
  const tree = JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(c.pid)], { encoding: 'utf8' }))
  const total = Object.values(tree).reduce((s, p) => s + p.footprint, 0) / 1048576
  console.log(JSON.stringify({ total_mib: +total.toFixed(3), procs: Object.keys(tree).length }))
} finally {
  try { await call('Browser.close') } catch { c.kill('SIGKILL') }
  await sleep(400)
  fs.rmSync(dir, { recursive: true, force: true })
}
"""
    out = subprocess.check_output(['node', '--input-type=module', '-e', script],
                                  env={**os.environ, 'CHROME': CHROME, 'URLS_JSON': json.dumps(urls)}, text=True)
    return json.loads(out.strip().splitlines()[-1])


def main():
    binary = build_blitz()
    bin_mib = round(binary.stat().st_size / 1048576, 2)

    corpus_dir = Path(tempfile.mkdtemp(prefix='rb-rich-corpus-'))
    pngs = [make_png_b64(420, 240, s) for s in range(4)]
    doc_files = []
    doc_map = {}
    for i in range(20):
        html = make_rich_document(i, pngs[i % 4])
        fp = corpus_dir / f'doc_{i}.html'
        fp.write_text(html, encoding='utf-8')
        doc_files.append(fp)
        doc_map[f'/doc_{i}.html'] = html.encode('utf-8')
    avg_html_kb = round(sum(len(v) for v in doc_map.values()) / len(doc_map) / 1024, 1)

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            body = doc_map.get(self.path, b'<h1>404</h1>')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Origin-Agent-Cluster', '?1')
            self.end_headers()
            self.wfile.write(body)

    class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = TS(('127.0.0.1', 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        results = {}
        for n in (1, 12, 20):
            files_n = doc_files[:n]
            urls_n = [f'http://rich{i}.localhost:{port}/doc_{i}.html' for i in range(n)]

            ts_runs = [run_blitz(binary, 'tiny_skia', files_n) for _ in range(3)]
            vc_runs = [run_blitz(binary, 'vello_cpu', files_n) for _ in range(3)]
            ch_runs = [run_chrome_rich(urls_n) for _ in range(3)]

            ts_med = round(statistics.median(r['rusage_mib'] for r in ts_runs), 2)
            vc_med = round(statistics.median(r['rusage_mib'] for r in vc_runs), 2)
            ch_med = round(statistics.median(r['total_mib'] for r in ch_runs), 2)
            # Also report realistic combined GPUI shell (~30.9 MiB) + Blitz worker estimate clearly labeled
            save_worker_pct = round((1 - ts_med / ch_med) * 100, 2)
            save_with_gpui_pct = round((1 - (ts_med + 30.88) / ch_med) * 100, 2)

            results[str(n)] = {
                'blitz_tiny_skia': {
                    'median_mib': ts_med,
                    'median_first_resolve_ms': round(statistics.median(r['first_resolve_ms'] for r in ts_runs), 2),
                    'median_first_paint_ms': round(statistics.median(r['first_paint_ms'] for r in ts_runs), 2),
                    'median_scroll_p50_ms': round(statistics.median(r['scroll_p50_ms'] for r in ts_runs), 2),
                    'median_scroll_p95_ms': round(statistics.median(r['scroll_p95_ms'] for r in ts_runs), 2),
                    'non_white_px': ts_runs[0]['non_white_px'],
                    'scroll_diff_samples': ts_runs[0]['scroll_diff_samples'],
                    'runs': ts_runs,
                },
                'blitz_vello_cpu': {
                    'median_mib': vc_med,
                    'median_first_paint_ms': round(statistics.median(r['first_paint_ms'] for r in vc_runs), 2),
                    'median_scroll_p50_ms': round(statistics.median(r['scroll_p50_ms'] for r in vc_runs), 2),
                    'median_scroll_p95_ms': round(statistics.median(r['scroll_p95_ms'] for r in vc_runs), 2),
                    'non_white_px': vc_runs[0]['non_white_px'],
                    'runs': vc_runs,
                },
                'chrome158_headed': {
                    'median_mib': ch_med,
                    'runs': ch_runs,
                },
                'worker_only_save_vs_chrome_pct': save_worker_pct,
                'modeled_worker_plus_gpui31m_save_vs_chrome_pct': save_with_gpui_pct,
            }
            print(
                f'[{n:2d} rich docs] Chrome158={ch_med:6.1f}M | Blitz(tiny-skia)={ts_med:5.1f}M '
                f'(paint={results[str(n)]["blitz_tiny_skia"]["median_first_paint_ms"]:5.1f}ms scroll_p95={results[str(n)]["blitz_tiny_skia"]["median_scroll_p95_ms"]:4.1f}ms px={ts_runs[0]["non_white_px"]}) | '
                f'Blitz(vello_cpu)={vc_med:5.1f}M (paint={results[str(n)]["blitz_vello_cpu"]["median_first_paint_ms"]:5.1f}ms scroll_p95={results[str(n)]["blitz_vello_cpu"]["median_scroll_p95_ms"]:4.1f}ms) | '
                f'worker_save={save_worker_pct:.1f}% (+GPUI31M={save_with_gpui_pct:.1f}%)',
                flush=True,
            )

        OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
        OUT_FILE.write_text(json.dumps({
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'blitz_version': '0.3.0-beta.7',
            'binary_mib': bin_mib,
            'avg_doc_html_kb': avg_html_kb,
            'net_provider': 'DummyNetProvider (zero network / file access)',
            'features_exercised': ['html5ever', 'stylo_css_cascade', 'taffy_flexbox_grid', 'tables_colspan_rowspan', 'inline_svg_usvg', 'png_raster_decode', 'hyperlinks', 'turkish_utf8_parley', 'scroll_repaint_1280x800'],
            'results': results,
        }, indent=2))
        print('SAVED', OUT_FILE, flush=True)
    finally:
        srv.shutdown()
        shutil.rmtree(corpus_dir, ignore_errors=True)


if __name__ == '__main__':
    main()
