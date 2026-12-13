#!/usr/bin/env python3
"""Phase 0.2 WP-C & WP-D: Adaptive 3-Tier Engine Routing Real Measurement + Bootstrap 95% CI.

Measures:
  1. Tier 1 (Blitz) -> Tier 2 (Sandboxed CEF / Chrome) on-demand cold-spawn upgrade latency (n=5)
  2. True concurrent mixed 20-tab workload (12 rich HTML/CSS docs + 8 dynamic SPA/editor/canvas, n=3):
     - Single Engine: Headed Chrome 158 (20 tabs)
     - Adaptive A: Real Blitz 0.3.0-beta.7 (12 rich docs) + GPUI+CEF 158 (8 dynamic, evict to hotpool keep=3)
     - Adaptive B: Real Blitz 0.3.0-beta.7 (12 rich docs) + Headed Chrome 158 (8 dynamic live)
  3. 10,000-iteration Bootstrap 95% Confidence Intervals across ALL measured classes
     (Class E, Class K-Filter, Class K-Discard/HotPool, Class K-Reader/Adaptive) per resource-efficiency.md.
"""
import json
import os
import random
import select
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path.cwd().resolve()
CACHE = ROOT / '.cache'
BLITZ_BIN = CACHE / 'target' / 'release' / 'blitz-doc-bench'
GPUI_CEF_BIN = CACHE / 'GpuiCefHost.app' / 'Contents' / 'MacOS' / 'GpuiCefHost'
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
OUT_FILE = ROOT / 'benchmarks' / 'phase02' / 'adaptive_and_ci_results.json'


def sample_mib(pid: int) -> float:
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(pid)], text=True))
    return round(sum(v['footprint'] for v in ru.values()) / 1048576, 3)


def bootstrap_ci(values: list, n_boot: int = 10000, seed: int = 2026):
    rng = random.Random(seed)
    k = len(values)
    means = []
    for _ in range(n_boot):
        s = [values[rng.randrange(k)] for _ in range(k)]
        means.append(sum(s) / k)
    means.sort()
    return {
        'n': k,
        'median': round(statistics.median(values), 2),
        'mean': round(sum(values) / k, 2),
        'min': round(min(values), 2),
        'max': round(max(values), 2),
        'ci95_low': round(means[int(0.025 * n_boot)], 2),
        'ci95_high': round(means[int(0.975 * n_boot)], 2),
    }


def measure_cold_upgrade_latency(port: int):
    """Measure real cold-spawn latency to launch Tier 2 Sandboxed GPUI+CEF on-demand for a JS SPA."""
    url = f'http://upg0.localhost:{port}/spa?id=0&oac=1'
    times = []
    for rep in range(1, 6):
        cdir = tempfile.mkdtemp(prefix='rb-upg-')
        t0 = time.monotonic()
        p = subprocess.Popen(
            [str(GPUI_CEF_BIN), '--use-mock-keychain', f'--cache-dir={cdir}', '--keep=0', url],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        try:
            for line in p.stdout:
                if line.startswith('GPUI_CEF_LOADED'):
                    times.append(round((time.monotonic() - t0) * 1000, 1))
                    break
        finally:
            p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
            shutil.rmtree(cdir, ignore_errors=True)
    times_sorted = sorted(times)
    p50 = round(statistics.median(times), 1)
    p95 = times_sorted[min(len(times_sorted) - 1, int(0.95 * len(times_sorted)))]
    print(f'TIER 1->2 COLD UPGRADE (GPUI+CEF SPA, n=5): p50={p50}ms p95={p95}ms samples={times}', flush=True)
    return {'n': len(times), 'p50_ms': p50, 'p95_ms': p95, 'samples_ms': times}


def run_chrome_20(urls: list):
    script = """
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const urls = JSON.parse(process.env.URLS_JSON)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-adp-chr-'))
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
    return json.loads(out.strip().splitlines()[-1])['total_mib']


def run_adaptive_concurrent(rich_files: list, dyn_urls: list):
    """Run Blitz 0.3.0-beta.7 (12 rich docs, vello_cpu) CONCURRENTLY with GPUI+CEF (8 dynamic, evict to keep=3)."""
    p_blitz = subprocess.Popen([str(BLITZ_BIN), 'vello_cpu', '25', *[str(f) for f in rich_files]],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = p_blitz.stdout.readline().strip()
    assert line.startswith('BLITZ_READY'), f'Blitz failed: {line}'

    cdir = tempfile.mkdtemp(prefix='rb-adp-gc-')
    p_gc = subprocess.Popen(
        [str(GPUI_CEF_BIN), '--use-mock-keychain', f'--cache-dir={cdir}', '--keep=3', *dyn_urls],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    peak_combined = None
    hotpool_combined = None
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < 40:
            r, _, _ = select.select([p_gc.stdout], [], [], 1.0)
            if not r:
                continue
            l = p_gc.stdout.readline().strip()
            if l.startswith('GPUI_CEF_LOADED'):
                time.sleep(2.0)
                bm = sample_mib(p_blitz.pid)
                gm = sample_mib(p_gc.pid)
                peak_combined = {'blitz_mib': bm, 'gpui_cef_mib': gm, 'total_mib': round(bm + gm, 3)}
            elif l.startswith('GPUI_CEF_EVICT_CONFIRMED'):
                time.sleep(3.0)
                bm = sample_mib(p_blitz.pid)
                gm = sample_mib(p_gc.pid)
                hotpool_combined = {'blitz_mib': bm, 'gpui_cef_mib': gm, 'total_mib': round(bm + gm, 3)}
                break
        assert peak_combined and hotpool_combined
        return peak_combined, hotpool_combined
    finally:
        for pr in (p_gc, p_blitz):
            pr.terminate()
            try: pr.wait(timeout=5)
            except subprocess.TimeoutExpired: pr.kill(); pr.wait()
        shutil.rmtree(cdir, ignore_errors=True)


def main():
    import sys
    sys.path.insert(0, 'benchmarks/phase02')
    import bench_blitz_vs_chrome as BB
    import http.server, socketserver, threading

    # Serve 12 rich docs + reuse webapp_server for 8 dynamic tabs
    corpus_dir = Path(tempfile.mkdtemp(prefix='rb-adp-docs-'))
    pngs = [BB.make_png_b64(420, 240, s) for s in range(4)]
    rich_files = []
    doc_map = {}
    for i in range(12):
        html = BB.make_rich_document(i, pngs[i % 4])
        fp = corpus_dir / f'doc_{i}.html'
        fp.write_text(html, encoding='utf-8')
        rich_files.append(fp)
        doc_map[f'/doc_{i}.html'] = html.encode('utf-8')

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = doc_map.get(self.path, b'<h1>404</h1>')
            self.send_response(200); self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(b))); self.send_header('Cache-Control', 'no-store')
            self.send_header('Origin-Agent-Cluster', '?1'); self.end_headers(); self.wfile.write(b)

    class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    doc_srv = TS(('127.0.0.1', 0), H)
    doc_port = doc_srv.server_address[1]
    threading.Thread(target=doc_srv.serve_forever, daemon=True).start()

    dyn_srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    dyn_port = int(dyn_srv.stdout.readline().split()[1])

    rich_urls = [f'http://r{i}.localhost:{doc_port}/doc_{i}.html' for i in range(12)]
    dyn_archs = ['spa', 'editor', 'canvas', 'spa', 'editor', 'canvas', 'spa', 'canvas']
    dyn_urls = [f'http://d{i}.localhost:{dyn_port}/{dyn_archs[i]}?id={i}&oac=1' for i in range(8)]
    all_20 = rich_urls + dyn_urls

    try:
        upgrade = measure_cold_upgrade_latency(dyn_port)

        pairs = []
        for rep in range(1, 6):
            # Balanced AB / BA order (n=5 paired!)
            if rep % 2 == 1:
                chr20 = run_chrome_20(all_20)
                adp_peak, adp_hot = run_adaptive_concurrent(rich_files, dyn_urls)
            else:
                adp_peak, adp_hot = run_adaptive_concurrent(rich_files, dyn_urls)
                chr20 = run_chrome_20(all_20)
            save_peak = round((1 - adp_peak['total_mib'] / chr20) * 100, 2)
            save_hot = round((1 - adp_hot['total_mib'] / chr20) * 100, 2)
            pairs.append({
                'rep': rep,
                'chrome20_mib': chr20,
                'adaptive_peak_8dyn_12blitz': adp_peak,
                'adaptive_hotpool3_12blitz': adp_hot,
                'save_peak_pct': save_peak,
                'save_hotpool3_pct': save_hot,
            })
            print(
                f'[ADAPTIVE rep {rep}] Chrome20={chr20:.1f}M | Blitz12+GPUI_CEF(8live)={adp_peak["total_mib"]:.1f}M ({save_peak:+.1f}%) | '
                f'Blitz12+GPUI_CEF(keep=3)={adp_hot["total_mib"]:.1f}M ({save_hot:+.1f}%)',
                flush=True,
            )

        # Compute Bootstrap 95% CI across ALL Phase 0.1 + 0.2 classes!
        lc = json.loads(Path('benchmarks/phase01/lifecycle_results.json').read_text())
        ra = json.loads(Path('benchmarks/phase02/restore_adblock_results.json').read_text())
        bz = json.loads(Path('benchmarks/phase02/blitz_doc_engine_results.json').read_text())

        ci_summary = {
            'Class_E_E2_freeze_purge_20tabs': bootstrap_ci([x['e2_total_save_pct'] for x in lc['freezeRuns']]),
            'Class_E_E3_same_site_5sites_20tabs': bootstrap_ci([x['total_save_pct'] for x in lc['sameSiteRuns']]),
            'Class_K_Filter_DNR_adblock_10news': bootstrap_ci([x['ramSavePct'] for x in ra['gate_U2_adblock_ab']['pairs']]),
            'Class_K_K1a_protected_discard_20tabs': bootstrap_ci([x['k1a_total_save_pct'] for x in lc['discardRuns']]),
            'Class_K_K1b_all_bg_discard_20tabs': bootstrap_ci([x['k1b_total_save_pct'] for x in lc['discardRuns']]),
            'Class_K_Adaptive_Blitz12_plus_Gpuicef8Live': bootstrap_ci([p['save_peak_pct'] for p in pairs]),
            'Class_K_Adaptive_Blitz12_plus_GpuicefKeep3': bootstrap_ci([p['save_hotpool3_pct'] for p in pairs]),
            'Class_K_Reader_Blitz20_vs_Chrome20_worker_only': bootstrap_ci([
                round((1 - bz['results']['20']['blitz_vello_cpu']['runs'][i]['rusage_mib'] /
                       bz['results']['20']['chrome158_headed']['runs'][i]['total_mib']) * 100, 2)
                for i in range(3)
            ]),
        }

        out = {
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'tier1_to_tier2_cold_upgrade_ms': upgrade,
            'adaptive_mixed_20_pairs': pairs,
            'bootstrap_95ci_by_class': ci_summary,
        }
        OUT_FILE.write_text(json.dumps(out, indent=2))
        print('\n=== BOOTSTRAP 95% CI SUMMARY BY FUNCTIONAL CLASS ===')
        for k, v in ci_summary.items():
            print(f'  {k:46s}: med={v["median"]:5.2f}% | 95% CI=[{v["ci95_low"]:5.2f}%, {v["ci95_high"]:5.2f}%] (n={v["n"]})')
        print('SAVED', OUT_FILE)
    finally:
        doc_srv.shutdown()
        dyn_srv.terminate(); dyn_srv.wait()
        shutil.rmtree(corpus_dir, ignore_errors=True)


if __name__ == '__main__':
    main()
