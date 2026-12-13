#!/usr/bin/env python3
"""Phase 0.1 WP5: Isolated Offline Servo v0.9.0 Evaluation (Memory, Multiprocess, Compatibility).

Runs Servo v0.9.0 (aarch64-apple-darwin) strictly against local deterministic fixtures
(webapp_server.py on 127.0.0.1, zero external network). Records:
  1. Sandbox flag (-M -S) panic verification on aarch64-apple-darwin
  2. Physical footprint across all 5 archetypes (minimal, article, spa, editor, canvas)
     in both headed and headless modes, plus multiprocess (-M) mode
  3. WebDriver / JS feature compatibility check (DOM, JS, Shadow DOM, Canvas2D, WebGL2, contenteditable)
"""
import json
import os
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path

SERVO = '/private/tmp/rb-p01-work/servo/Servo.app/Contents/MacOS/servoshell'
ARCHETYPES = ['minimal', 'article', 'spa', 'editor', 'canvas']


def sample_tree(pid: int):
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(pid)], text=True))
    total = sum(v['footprint'] for v in ru.values()) / 1048576
    cpu = sum(v['cpu_ticks'] for v in ru.values()) * 125 / 3 / 1e6
    return {'total_mib': round(total, 3), 'procs': len(ru), 'cpu_ms': round(cpu, 2)}


def test_sandbox_panic():
    p = subprocess.Popen([SERVO, '-M', '-S', '--headless', 'data:text/html,<h1>Test</h1>'],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(2.5)
    p.kill()
    out, err = p.communicate(timeout=5)
    combined = (out + '\n' + err).strip()
    panicked = 'Sandboxing is not supported' in combined
    first_line = next((l for l in combined.splitlines() if 'Sandboxing' in l), combined[:200])
    return {'sandbox_supported_arm64': False, 'panic_verified': panicked, 'message': first_line}


def measure_servo_url(url: str, extra_flags=None, wait_sec=3.5):
    flags = list(extra_flags or [])
    p = subprocess.Popen([SERVO, '--window-size', '1280x800', *flags, url],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(wait_sec)
        alive = (p.poll() is None)
        snap = sample_tree(p.pid) if alive else None
        return {'alive': alive, 'exit_code': p.poll(), 'snap': snap}
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def webdriver_compat(port: int):
    """Test real DOM/JS/ShadowDOM/Canvas2D/WebGL2/Form compatibility in Servo v0.9.0 via WebDriver."""
    wd_port = 17911
    p = subprocess.Popen([SERVO, '--headless', '--window-size', '1280x800', f'--webdriver={wd_port}', 'about:blank'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = {}
    try:
        # Wait for WebDriver ready
        ready = False
        for _ in range(40):
            try:
                urllib.request.urlopen(f'http://127.0.0.1:{wd_port}/status', timeout=1).read()
                ready = True
                break
            except Exception:
                time.sleep(0.2)
        if not ready:
            return {'webdriver_ready': False}

        def wd(method, path, body=None):
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(
                f'http://127.0.0.1:{wd_port}{path}', data=data, method=method,
                headers={'Content-Type': 'application/json'} if data else {},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode())

        sess = wd('POST', '/session', {'capabilities': {}})['value']['sessionId']
        for arch in ARCHETYPES:
            url = f'http://servo0.localhost:{port}/{arch}?id=0&oac=1'
            t0 = time.monotonic()
            wd('POST', f'/session/{sess}/url', {'url': url})
            time.sleep(1.2)
            load_ms = round((time.monotonic() - t0) * 1000, 1)
            chk = wd('POST', f'/session/{sess}/execute/sync', {
                'script': """return {
                    ready: Boolean(window.rbReady),
                    archetype: window.rbArchetype || null,
                    doc: document.getElementById('doc')?.textContent || null,
                    spaRecords: window.__STORE__ ? window.__STORE__.records.length : null,
                    shadowText: document.getElementById('shadow-host')?.shadowRoot?.getElementById('shadow-text')?.textContent || null,
                    webgl: typeof window.rbWebGL !== 'undefined' ? window.rbWebGL : null,
                    canvasFrames: typeof window.rbFrames !== 'undefined' ? window.rbFrames : null,
                    contentEditable: document.getElementById('richtext')?.isContentEditable ?? null,
                    imgLoaded: Array.from(document.images).map(i => i.complete && i.naturalWidth > 0)
                };""",
                'args': [],
            })['value']
            results[arch] = {'load_ms': load_ms, **chk}
        try:
            wd('DELETE', f'/session/{sess}')
        except Exception:
            pass
        return {'webdriver_ready': True, 'archetypes': results}
    except Exception as e:
        return {'webdriver_ready': False, 'error': str(e), 'partial': results}
    finally:
        p.terminate()
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def main():
    os.system('pkill -9 -f servoshell 2>/dev/null || true')
    srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline().split()[1])
    try:
        sb = test_sandbox_panic()
        print('SANDBOX CHECK:', sb, flush=True)

        headed_res = {}
        headless_res = {}
        for arch in ARCHETYPES:
            url = f'http://servo0.localhost:{port}/{arch}?id=0&oac=1'
            h_runs = [measure_servo_url(url, [], 3.5) for _ in range(3)]
            z_runs = [measure_servo_url(url, ['--headless'], 3.0) for _ in range(3)]
            h_med = round(statistics.median(r['snap']['total_mib'] for r in h_runs if r['snap']), 2)
            z_med = round(statistics.median(r['snap']['total_mib'] for r in z_runs if r['snap']), 2)
            headed_res[arch] = {'median_mib': h_med, 'runs': h_runs}
            headless_res[arch] = {'median_mib': z_med, 'runs': z_runs}
            print(f'  Servo {arch:8s}: headed={h_med:6.2f} MiB | headless={z_med:6.2f} MiB', flush=True)

        # Also measure multiprocess (-M, without -S) on article & spa
        mp_res = {}
        for arch in ('article', 'spa'):
            url = f'http://servo0.localhost:{port}/{arch}?id=0&oac=1'
            runs = [measure_servo_url(url, ['-M'], 3.5) for _ in range(3)]
            mibs = [r['snap']['total_mib'] for r in runs if r['snap']]
            procs = [r['snap']['procs'] for r in runs if r['snap']]
            mp_res[arch] = {
                'median_mib': round(statistics.median(mibs), 2) if mibs else None,
                'median_procs': statistics.median(procs) if procs else None,
                'runs': runs,
            }
            print(f'  Servo -M {arch:7s}: headed={mp_res[arch]["median_mib"]} MiB ({mp_res[arch]["median_procs"]} procs)', flush=True)

        compat = webdriver_compat(port)
        print('WEBDRIVER COMPAT:', json.dumps(compat, indent=2), flush=True)

        out = {
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'servo_version': '0.9.0-d3c09dcb1',
            'platform': 'aarch64-apple-darwin',
            'sandbox_check': sb,
            'headed_single_process': headed_res,
            'headless_single_process': headless_res,
            'headed_multiprocess_unsandboxed': mp_res,
            'webdriver_compat': compat,
        }
        Path('benchmarks/phase01/servo_results.json').write_text(json.dumps(out, indent=2))
    finally:
        srv.terminate()
        srv.wait()
        os.system('pkill -9 -f servoshell 2>/dev/null || true')


if __name__ == '__main__':
    main()
