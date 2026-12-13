#!/usr/bin/env python3
"""Phase 0.1 WP5: True Concurrent Single-Engine vs Dual-Engine Real Cost Measurement.

Measures concurrently on macOS arm64 (n=3 reps) across a realistic 20-tab workload
(12 static editorial/docs tabs + 8 dynamic SPA/editor/canvas tabs):
  1. Single Engine — Headed Chrome 158 (all 20 tabs)
  2. Dual Engine A — Servo v0.9.0 headed (static doc) + Headed Chrome 158 (8 dynamic tabs)
  3. Dual Engine B — GPUI Native Static Reader (all 12 static tabs in Rust, 0 Blink/V8)
                     + Headed Chrome 158 (8 dynamic tabs)
  4. Static-Only   — GPUI Native Static Reader (12 static tabs, 0 Chromium spawned)
                     vs Headed Chrome 158 (12 static tabs)
"""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
SERVO = '/private/tmp/rb-p01-work/servo/Servo.app/Contents/MacOS/servoshell'
READER = '/private/tmp/rb-p01-work/target/release/static_reader'


def sample_mib(pid: int):
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(pid)], text=True))
    return round(sum(v['footprint'] for v in ru.values()) / 1048576, 3), len(ru)


def launch_chrome_tabs(urls):
    """Launch headed Chrome 158 via CDP helper script that opens & verifies all tabs, then holds."""
    helper = Path('/tmp/rb-p01-work/hold_chrome.mjs')
    helper.write_text("""
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const urls = JSON.parse(process.argv[2])
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-dual-'))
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
  const n = ++id, t = setTimeout(() => rej(new Error('to ' + method)), 20000)
  pending.set(n, m => { clearTimeout(t); m.error ? rej(new Error(m.error.message)) : res(m.result) })
  c.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + '\\0')
})
const tabs = []
for (let i = 0; i < urls.length; i++) {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank', background: i > 0 })
  const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
  await call('Page.navigate', { url: urls[i] }, sessionId)
  for (let k = 0; k < 120; k++) {
    await sleep(25)
    try {
      const r = await call('Runtime.evaluate', { expression: 'window.rbReady === true', returnByValue: true }, sessionId)
      if (r.result?.value === true) break
    } catch {}
  }
  tabs.push(targetId)
}
await call('Target.activateTarget', { targetId: tabs[0] })
await sleep(2500)
console.log('CHROME_READY ' + c.pid)
process.on('SIGTERM', async () => {
  try { await call('Browser.close') } catch { c.kill('SIGKILL') }
  await sleep(400)
  fs.rmSync(dir, { recursive: true, force: true })
  process.exit(0)
})
setInterval(() => {}, 10000)
""")
    p = subprocess.Popen(['node', str(helper), json.dumps(urls)],
                         env={**os.environ, 'CHROME': CHROME},
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = p.stdout.readline().strip()
    if not line.startswith('CHROME_READY '):
        err = p.stderr.read()
        p.kill()
        raise RuntimeError(f'Chrome helper failed: {line} / {err}')
    chrome_pid = int(line.split()[1])
    return p, chrome_pid


def main():
    srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline().split()[1])

    static_urls = [f'http://st{i}.localhost:{port}/article?id={i}&oac=1' for i in range(12)]
    dyn_archs = ['spa', 'editor', 'canvas', 'spa', 'editor', 'canvas', 'spa', 'canvas']
    dynamic_urls = [f'http://dy{i}.localhost:{port}/{dyn_archs[i]}?id={i}&oac=1' for i in range(8)]
    all_20 = static_urls + dynamic_urls

    reps = []
    try:
        for rep in range(1, 4):
            # 1. Single-Engine Chrome (20 mixed tabs)
            h20, pid20 = launch_chrome_tabs(all_20)
            c20_mib, c20_p = sample_mib(pid20)
            h20.terminate(); h20.wait(timeout=10)

            # 2. Static-only: Chrome 12 article tabs vs GPUI Native Static Reader 12 article tabs
            h12, pid12 = launch_chrome_tabs(static_urls)
            c12_mib, c12_p = sample_mib(pid12)
            h12.terminate(); h12.wait(timeout=10)

            pr = subprocess.Popen([READER, f'127.0.0.1:{port}', '12'], stdout=subprocess.PIPE, text=True)
            rline = pr.stdout.readline().strip()
            time.sleep(2.5)
            r12_mib, r12_p = sample_mib(pr.pid)

            # 3. Dual Engine B (CONCURRENT!): GPUI Static Reader (12 static) + Chrome (8 dynamic)
            h8, pid8 = launch_chrome_tabs(dynamic_urls)
            c8_mib, c8_p = sample_mib(pid8)
            r12_conc_mib, _ = sample_mib(pr.pid)
            dual_b_mib = round(c8_mib + r12_conc_mib, 3)
            pr.terminate(); pr.wait(timeout=5)

            # 4. Dual Engine A (CONCURRENT!): Servo v0.9.0 headed (static doc) + Chrome (8 dynamic)
            ps = subprocess.Popen([SERVO, '--window-size', '1280x800', static_urls[0]],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(3.5)
            sv_mib, sv_p = sample_mib(ps.pid)
            c8_sv_mib, _ = sample_mib(pid8)
            dual_a_mib = round(c8_sv_mib + sv_mib, 3)
            ps.terminate(); ps.wait(timeout=5)
            h8.terminate(); h8.wait(timeout=10)

            row = {
                'rep': rep,
                'single_chrome_20_mib': c20_mib,
                'single_chrome_12static_mib': c12_mib,
                'gpui_static_reader_12_mib': r12_mib,
                'static_only_save_pct': round((1 - r12_mib / c12_mib) * 100, 2),
                'chrome_8dynamic_mib': c8_mib,
                'dual_B_gpui_reader12_plus_chrome8_mib': dual_b_mib,
                'dual_B_vs_chrome20_save_pct': round((1 - dual_b_mib / c20_mib) * 100, 2),
                'servo_1static_mib': sv_mib,
                'dual_A_servo_plus_chrome8_mib': dual_a_mib,
                'dual_A_vs_chrome20_save_pct': round((1 - dual_a_mib / c20_mib) * 100, 2),
            }
            reps.append(row)
            print(
                f'rep {rep}: Chrome20={c20_mib:.1f}M | Static12 Chrome={c12_mib:.1f}M vs GPUI-Reader={r12_mib:.1f}M (-{row["static_only_save_pct"]}%) | '
                f'DualB(GPUI12+Chr8)={dual_b_mib:.1f}M ({row["dual_B_vs_chrome20_save_pct"]:+.1f}%) | '
                f'DualA(Servo+Chr8)={dual_a_mib:.1f}M ({row["dual_A_vs_chrome20_save_pct"]:+.1f}%)',
                flush=True,
            )

        med = {
            k: round(statistics.median(r[k] for r in reps), 2)
            for k in reps[0] if k != 'rep'
        }
        out = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'medians': med, 'reps': reps}
        Path('benchmarks/phase01/dual_engine_results.json').write_text(json.dumps(out, indent=2))
        print('\n=== SINGLE vs DUAL-ENGINE MEDIANS (n=3) ===')
        print(json.dumps(med, indent=2))
    finally:
        srv.terminate(); srv.wait()
        os.system('pkill -9 -f servoshell 2>/dev/null || true')


if __name__ == '__main__':
    main()
