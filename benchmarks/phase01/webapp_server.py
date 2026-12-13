#!/usr/bin/env python3
"""Deterministic local multi-origin web app fixture server for Phase 0.1 benchmarks.

Serves 5 realistic web app archetypes over *.localhost with Origin-Agent-Cluster: ?1
so Chromium assigns distinct Site Isolation renderer processes per origin, mimicking
real cross-site desktop browsing without external network variance.
"""
import http.server
import socketserver
import struct
import sys
import zlib
from urllib.parse import urlparse, parse_qs


def make_png(width: int, height: int, seed: int) -> bytes:
    """Generate a deterministic non-trivial PNG so image decoding allocates real raster buffers."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type None
        row_val = (y * 7 + seed * 31) & 0xFF
        for x in range(width):
            raw.append((row_val + x) & 0xFF)
            raw.append((row_val ^ (x * 3)) & 0xFF)
            raw.append(((x + y + seed) * 5) & 0xFF)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 1)) + chunk(b"IEND", b"")


PNG_CACHE = {}


def get_png(seed: int) -> bytes:
    if seed not in PNG_CACHE:
        PNG_CACHE[seed] = make_png(800, 500, seed)  # ~1.6 MiB decoded RGBA
    return PNG_CACHE[seed]


def render_minimal(idx: int) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Minimal {idx}</title></head>
<body><main><h1 id="doc">Minimal-{idx}</h1><p>Site isolation fixed baseline.</p></main>
<script>window.rbArchetype='minimal';window.rbId={idx};window.rbReady=true;</script>
</body></html>"""


def render_article(idx: int) -> str:
    sections = []
    for s in range(32):
        rows = "".join(
            f"<tr><td>Metric-{s}-{r}</td><td>{(idx*13+s*7+r)%997}</td><td>Verified</td></tr>"
            for r in range(4)
        )
        sections.append(
            f"<section><h2>Section {s}: Systems Architecture Note {idx}</h2>"
            f"<p>Deterministic editorial prose block {s} for tab {idx}. Modern browsers isolate "
            f"renderers per site to enforce process-level security boundaries across untrusted origins, "
            f"allocating DOM trees, style structures, layout fragments, font caches, and paint display lists.</p>"
            f"<table><thead><tr><th>Key</th><th>Value</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table>"
            f"<pre><code>fn isolate_origin_{s}(tab: u32) -> usize {{ tab as usize * 1024 + {s} }}</code></pre>"
            f"</section>"
        )
    body = "\n".join(sections)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Article {idx}</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 820px; margin: 0 auto; padding: 24px; line-height: 1.6; color: #1a1a1a; background: #fafafa; }}
  .hero {{ width: 100%; height: auto; border-radius: 8px; display: block; margin: 16px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; }}
  th, td {{ border: 1px solid #d4d4d8; padding: 6px 8px; text-align: left; font-size: 13px; }}
  pre {{ background: #18181b; color: #e4e4e7; padding: 12px; border-radius: 6px; overflow-x: auto; }}
</style></head>
<body>
<article>
  <h1 id="doc">Article-{idx}</h1>
  <img class="hero" src="/img/{idx % 8}.png" width="800" height="500" alt="Hero {idx}">
  {body}
</article>
<script>
  window.rbArchetype='article';
  window.rbId={idx};
  window.rbScrollCount=0;
  window.addEventListener('scroll', () => {{ window.rbScrollCount++; }}, {{passive:true}});
  window.rbReady=true;
</script>
</body></html>"""


def render_spa(idx: int) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SPA Dashboard {idx}</title>
<style>
  :root {{ --accent: #2563eb; --bg: #0f172a; --card: #1e293b; --fg: #f8fafc; }}
  body {{ margin: 0; font-family: system-ui, sans-serif; background: var(--bg); color: var(--fg); }}
  header {{ padding: 14px 20px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; padding: 16px; }}
  .card {{ background: var(--card); border: 1px solid #334155; border-radius: 8px; padding: 10px; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 6px; border-radius: 999px; background: var(--accent); font-size: 11px; }}
</style></head>
<body>
<header><strong id="doc">SPA-{idx}</strong><span id="ticks">ticks:0</span></header>
<div id="shadow-host"></div>
<div id="grid" class="grid"></div>
<script>
  window.rbArchetype = 'spa';
  window.rbId = {idx};
  // Realistic SPA in-memory store (~6-8 MiB retained JS heap objects & strings)
  window.__STORE__ = {{
    tabId: {idx},
    ticks: 0,
    records: [],
    index: new Map(),
    buffers: [new Uint8Array(1024 * 512), new Float64Array(65536)]
  }};
  for (let i = 0; i < 2500; i++) {{
    const rec = {{
      id: 'rec-' + {idx} + '-' + i,
      title: 'Issue #' + i + ' in workspace ' + {idx} + ' :: ' + 'payload-segment-'.repeat(8),
      tags: ['perf', 'renderer', 'tab-' + ({idx} % 10), 'bucket-' + (i % 16)],
      metrics: {{ cpu: (i * 1.3) % 100, mem: 120 + (i % 500), latency: (i * 7) % 250 }},
      body: ('Detailed application state item ' + i + ' for origin ' + {idx} + '. ').repeat(10)
    }};
    window.__STORE__.records.push(rec);
    window.__STORE__.index.set(rec.id, rec);
  }}
  // Render 300 DOM cards
  const grid = document.getElementById('grid');
  const frag = document.createDocumentFragment();
  for (let i = 0; i < 300; i++) {{
    const r = window.__STORE__.records[i];
    const el = document.createElement('div');
    el.className = 'card';
    el.innerHTML = '<div><strong>' + r.id + '</strong> <span class="badge">' + r.metrics.mem + '</span></div><p>' + r.title.slice(0, 80) + '</p>';
    frag.appendChild(el);
  }}
  grid.appendChild(frag);
  // Shadow DOM widget
  const sh = document.getElementById('shadow-host').attachShadow({{mode: 'open'}});
  sh.innerHTML = '<style>p{{padding:8px 20px;margin:0;color:#94a3b8;font-size:12px}}</style><p id="shadow-text">Shadow ready for SPA-{idx}</p>';
  // Live 1Hz background state update timer
  const tickEl = document.getElementById('ticks');
  window.__TIMER__ = setInterval(() => {{
    window.__STORE__.ticks++;
    tickEl.textContent = 'ticks:' + window.__STORE__.ticks;
  }}, 1000);
  try {{ sessionStorage.setItem('rb_spa_id', String({idx})); }} catch (e) {{}}
  window.rbReady = true;
</script>
</body></html>"""


def render_editor(idx: int) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Editor {idx}</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 760px; margin: 24px auto; padding: 0 20px; }}
  input, textarea {{ width: 100%; box-sizing: border-box; padding: 10px; margin: 8px 0; font-size: 14px; border: 1px solid #cbd5e1; border-radius: 6px; }}
  #richtext {{ min-height: 220px; border: 1px solid #94a3b8; border-radius: 6px; padding: 12px; background: #fff; }}
</style></head>
<body>
<h1 id="doc">Editor-{idx}</h1>
<form id="draft-form">
  <label>Subject <input id="subject" name="subject" value="Draft document {idx}"></label>
  <label>Notes <textarea id="notes" name="notes" rows="6">Initial draft content for tab {idx}.</textarea></label>
</form>
<div id="richtext" contenteditable="true">Rich text buffer {idx}.</div>
<script>
  window.rbArchetype = 'editor';
  window.rbId = {idx};
  window.rbUndoStack = Array.from({{length: 200}}, (_, i) => ({{rev: i, text: 'rev-' + i + '-' + 'x'.repeat(256)}}));
  window.rbDirty = false;
  for (const el of [document.getElementById('subject'), document.getElementById('notes'), document.getElementById('richtext')]) {{
    el.addEventListener('input', () => {{ window.rbDirty = true; }});
  }}
  window.rbReady = true;
</script>
</body></html>"""


def render_canvas(idx: int) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Canvas &amp; WebGL {idx}</title>
<style>
  body {{ margin: 0; padding: 16px; background: #111827; color: #f3f4f6; font-family: system-ui, sans-serif; }}
  .gallery {{ display: flex; gap: 12px; flex-wrap: wrap; margin-top: 12px; }}
  .gallery img {{ width: 320px; height: 200px; object-fit: cover; border-radius: 6px; }}
</style></head>
<body>
<h1 id="doc">Canvas-{idx}</h1>
<canvas id="c2d" width="1280" height="720" style="width:640px;height:360px;border:1px solid #374151"></canvas>
<canvas id="cgl" width="512" height="512" style="width:256px;height:256px;border:1px solid #374151"></canvas>
<div class="gallery">
  <img src="/img/{idx % 8}.png" width="800" height="500" alt="img1">
  <img src="/img/{(idx + 1) % 8}.png" width="800" height="500" alt="img2">
  <img src="/img/{(idx + 2) % 8}.png" width="800" height="500" alt="img3">
</div>
<script>
  window.rbArchetype = 'canvas';
  window.rbId = {idx};
  const c2d = document.getElementById('c2d');
  const ctx = c2d.getContext('2d');
  // Paint rich 2D canvas
  const grad = ctx.createLinearGradient(0, 0, 1280, 720);
  grad.addColorStop(0, '#1d4ed8');
  grad.addColorStop(1, '#9333ea');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 1280, 720);
  for (let i = 0; i < 400; i++) {{
    ctx.fillStyle = 'rgba(255,255,255,0.15)';
    ctx.fillRect((i * 47 + {idx} * 13) % 1240, (i * 29) % 680, 40, 40);
  }}
  // WebGL context + texture allocation
  const cgl = document.getElementById('cgl');
  const gl = cgl.getContext('webgl2') || cgl.getContext('webgl');
  window.rbWebGL = Boolean(gl);
  if (gl) {{
    gl.clearColor(0.1, 0.2, 0.35, 1.0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    const tex = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, tex);
    const pixels = new Uint8Array(512 * 512 * 4);
    for (let i = 0; i < pixels.length; i += 4) {{ pixels[i] = (i + {idx}) & 255; pixels[i+3] = 255; }}
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 512, 512, 0, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
  }}
  window.rbFrames = 0;
  function tick() {{
    window.rbFrames++;
    ctx.fillStyle = 'rgba(15,23,42,0.05)';
    ctx.fillRect(0, 0, 120, 40);
    ctx.fillStyle = '#f8fafc';
    ctx.fillText('F:' + window.rbFrames, 12, 24);
    requestAnimationFrame(tick);
  }}
  requestAnimationFrame(tick);
  window.rbReady = true;
</script>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        idx = int(qs.get("id", ["0"])[0])
        oac = qs.get("oac", ["1"])[0] != "0"

        if parsed.path.startswith("/img/") and parsed.path.endswith(".png"):
            seed = int(parsed.path[5:-4])
            data = get_png(seed)
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/minimal":
            html = render_minimal(idx)
        elif parsed.path == "/article":
            html = render_article(idx)
        elif parsed.path == "/spa":
            html = render_spa(idx)
        elif parsed.path == "/editor":
            html = render_editor(idx)
        elif parsed.path == "/canvas":
            html = render_canvas(idx)
        else:
            html = render_minimal(idx)

        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if oac:
            self.send_header("Origin-Agent-Cluster", "?1")
        self.end_headers()
        self.wfile.write(body)


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    with ThreadedTCPServer(("127.0.0.1", port), Handler) as srv:
        actual_port = srv.server_address[1]
        print(f"READY {actual_port}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
