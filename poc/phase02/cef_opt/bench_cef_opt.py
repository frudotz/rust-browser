#!/usr/bin/env python3
"""Phase 0.2 WP-A: CEF 158.0.7 Alloy Root-Cause Optimization, Reclamation & Security Lab.

Tests:
  1. Negative macOS Seatbelt sandbox proof (archives raw stderr log)
  2. Fail-closed TLS self-signed certificate rejection proof (ERR_CERT_AUTHORITY_INVALID)
  3. Matched Headed Chrome 158.0.8127.108 baseline (1, 5, 10, 20 tabs, n=3) on identical fixtures
  4. CEF 158.0.7 Alloy comparison (n=3):
     - cef_1tab, cef_5tab, cef_10tab
     - cef_naive_20 (all 20 views attached)
     - cef_detached_20 (1 attached + 19 was_hidden(1) + removeFromSuperview)
     - cef_hotpool keep=1, keep=3, keep=5 over 3 repeated open->evict->reopen cycles
       waiting for ALL on_before_close confirmations!
"""
import json
import os
import shutil
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
import http.server
from pathlib import Path

ROOT = Path.cwd().resolve()
CACHE = ROOT / '.cache'
CEF_DIR = CACHE / 'cef-158.0.7'
APP = CACHE / 'CefOpt.app'
SRC = ROOT / 'poc' / 'phase02' / 'cef_opt'
OUT_DIR = ROOT / 'benchmarks' / 'phase02'
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'


def write_plist(path: Path, name: str, bid: str, is_helper: bool):
    extra = '<key>LSUIElement</key><string>1</string>' if is_helper else ''
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>{bid}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.2</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSHighResolutionCapable</key><true/>
  {extra}
</dict></plist>
""")


def build_bundle(app_path: Path, symlink_fw: bool = False):
    if app_path.exists():
        shutil.rmtree(app_path)
    macos = app_path / 'Contents' / 'MacOS'
    fws = app_path / 'Contents' / 'Frameworks'
    macos.mkdir(parents=True)
    fws.mkdir(parents=True)

    fw_src = CEF_DIR / 'Release' / 'Chromium Embedded Framework.framework'
    fw_dst = fws / 'Chromium Embedded Framework.framework'
    if symlink_fw:
        os.symlink(fw_src, fw_dst)
    else:
        subprocess.check_call(['cp', '-cR', str(fw_src), str(fw_dst)])

    inc = ['-I', str(CEF_DIR), '-std=c++17', '-O2', '-DOS_MAC', '-DWRAPPING_CEF_SHARED']
    loader_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_library_loader_mac.mm')
    sandbox_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_sandbox_context_mac.mm')
    dylib_cc = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'libcef_dll_dylib.cc')

    app_name = app_path.stem
    subprocess.check_call([
        'clang++', *inc, '-fobjc-arc',
        str(SRC / 'main.mm'), loader_mm, dylib_cc,
        '-framework', 'Cocoa', '-framework', 'Foundation',
        '-o', str(macos / app_name),
    ])
    write_plist(app_path / 'Contents' / 'Info.plist', app_name, f'org.rustbrowser.{app_name.lower()}', False)

    helper_tmp = CACHE / f'{app_name}HelperBin'
    subprocess.check_call([
        'clang++', *inc,
        str(SRC / 'helper.mm'), loader_mm, sandbox_mm, dylib_cc,
        '-framework', 'Foundation',
        '-o', str(helper_tmp),
    ])
    for suffix, bid_suf in [
        ('Helper', 'helper'),
        ('Helper (GPU)', 'helper.gpu'),
        ('Helper (Renderer)', 'helper.renderer'),
        ('Helper (Plugin)', 'helper.plugin'),
        ('Helper (Alerts)', 'helper.alerts'),
    ]:
        hname = f'{app_name} {suffix}'
        happ = fws / f'{hname}.app'
        (happ / 'Contents' / 'MacOS').mkdir(parents=True)
        shutil.copy2(helper_tmp, happ / 'Contents' / 'MacOS' / hname)
        write_plist(happ / 'Contents' / 'Info.plist', hname, f'org.rustbrowser.{app_name.lower()}.{bid_suf}', True)
    helper_tmp.unlink(missing_ok=True)


def sample_cef(root_pid: int):
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(root_pid)], text=True))
    ps = subprocess.check_output(['ps', '-axo', 'pid=,command='], text=True)
    cmds = {}
    for l in ps.splitlines():
        parts = l.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            cmds[int(parts[0])] = parts[1]

    by_role = {'browser': 0.0, 'gpu': 0.0, 'renderer': 0.0, 'utility': 0.0, 'other': 0.0}
    counts = {'browser': 0, 'gpu': 0, 'renderer': 0, 'utility': 0, 'other': 0}
    seatbelt_by_role = {'gpu': 0, 'renderer': 0, 'utility': 0}
    no_sandbox = False
    for pid_s, info in ru.items():
        pid = int(pid_s)
        mib = info['footprint'] / 1048576
        cmd = cmds.get(pid, '')
        if '--no-sandbox' in cmd:
            no_sandbox = True
        if pid == root_pid:
            role = 'browser'
        elif '--type=gpu-process' in cmd:
            role = 'gpu'
        elif '--type=renderer' in cmd:
            role = 'renderer'
        elif '--type=utility' in cmd:
            role = 'utility'
        else:
            role = 'other'
        if role in seatbelt_by_role and '--seatbelt-client=' in cmd:
            seatbelt_by_role[role] += 1
        by_role[role] += mib
        counts[role] += 1

    # Also grab macOS footprint IOSurface / graphics breakdown for GPU process
    gpu_pids = [int(p) for p in ru if '--type=gpu-process' in cmds.get(int(p), '')]
    gpu_cats = {}
    if gpu_pids:
        fp_tmp = tempfile.mktemp(suffix='.json')
        try:
            subprocess.run(['/usr/bin/footprint', '-j', fp_tmp, '-p', str(gpu_pids[0])],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)
            fp = json.load(open(fp_tmp))
            for k, v in fp['processes'][0]['categories'].items():
                val = (v.get('dirty', 0) + v.get('swapped', 0)) / 1048576
                if val >= 0.5:
                    gpu_cats[k] = round(val, 2)
        except Exception:
            pass
        finally:
            if os.path.exists(fp_tmp):
                os.remove(fp_tmp)

    return {
        'total_mib': round(sum(by_role.values()), 3),
        'proc_count': len(ru),
        'by_role_mib': {k: round(v, 3) for k, v in by_role.items()},
        'counts': counts,
        'seatbelt_client_by_role': seatbelt_by_role,
        'no_sandbox_flag_seen': no_sandbox,
        'gpu_vm_cats_mib': dict(sorted(gpu_cats.items(), key=lambda kv: -kv[1])[:6]),
    }


def run_seatbelt_negative_test():
    """Verify macOS Seatbelt actively blocks helper dlopen outside bundle and archive raw log."""
    broken_app = CACHE / 'CefSeatbeltNeg.app'
    build_bundle(broken_app, symlink_fw=True)
    cache_dir = tempfile.mkdtemp(prefix='rb-sb-neg-')
    try:
        p = subprocess.Popen(
            [str(broken_app / 'Contents' / 'MacOS' / 'CefSeatbeltNeg'), f'--cache-dir={cache_dir}', 'data:text/html,<h1>Neg</h1>'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(4.0)
        p.kill()
        _, err = p.communicate(timeout=5)
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        log_path = OUT_DIR / 'cef_seatbelt_negative.log'
        log_path.write_text(err)
        blocked = ('file system sandbox blocked open()' in err) or ('sandbox_extension_issue_file_to_process failed' in err)
        helper_fail = 'CEF_HELPER_LOAD_FAIL' in err
        print(f'SEATBELT NEGATIVE TEST: blocked={blocked} helper_fail={helper_fail} log_bytes={len(err)}', flush=True)
        return {'sandbox_blocked_outside_open': blocked, 'helper_fail_closed': helper_fail, 'log_file': 'benchmarks/phase02/cef_seatbelt_negative.log'}
    finally:
        shutil.rmtree(cache_dir, ignore_errors=True)
        shutil.rmtree(broken_app, ignore_errors=True)


def run_tls_negative_test():
    """Verify CEF rejects self-signed HTTPS cert fail-closed (ERR_CERT_AUTHORITY_INVALID = -202)."""
    td = tempfile.mkdtemp(prefix='rb-tls-')
    cert_f = Path(td) / 'cert.pem'
    key_f = Path(td) / 'key.pem'
    subprocess.check_call([
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-keyout', str(key_f), '-out', str(cert_f),
        '-days', '1', '-nodes', '-subj', '/CN=selfsigned.localhost',
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    served_count = [0]
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            served_count[0] += 1
            b = b'<html><body>SHOULD_NOT_LOAD</body></html>'
            self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

    srv = http.server.HTTPServer(('127.0.0.1', 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_f), str(key_f))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    cache_dir = tempfile.mkdtemp(prefix='rb-cef-tls-')
    try:
        p = subprocess.Popen(
            [str(APP / 'Contents' / 'MacOS' / 'CefOpt'), '--use-mock-keychain', f'--cache-dir={cache_dir}', '--mode=tls_check', f'https://127.0.0.1:{port}/'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(5.0)
        p.kill()
        out, err = p.communicate(timeout=5)
        err_lines = [l.strip() for l in (out + '\n' + err).splitlines() if l.strip()]
        rejected = any('net_error -202' in l or 'CEF_LOAD_ERROR' in l for l in err_lines)
        loaded = any('CEF_ALL_LOADED' in l for l in err_lines) or served_count[0] > 0
        print(f'TLS SELF-SIGNED TEST: rejected={rejected} loaded={loaded} server_hits={served_count[0]}', flush=True)
        return {'self_signed_rejected': rejected, 'page_loaded': loaded, 'server_http_hits': served_count[0], 'evidence': [l for l in err_lines if 'net_error' in l or 'CEF_LOAD_ERROR' in l][:4]}
    finally:
        srv.shutdown()
        shutil.rmtree(td, ignore_errors=True)
        shutil.rmtree(cache_dir, ignore_errors=True)


def run_cef_mode(urls, mode: str, keep: int = 1, cycles: int = 1, timeout_sec: int = 90):
    cache_dir = tempfile.mkdtemp(prefix=f'rb-cef-{mode}-')
    cmd = [
        str(APP / 'Contents' / 'MacOS' / 'CefOpt'),
        '--use-mock-keychain',
        f'--cache-dir={cache_dir}',
        f'--mode={mode}',
        f'--keep={keep}',
        f'--cycles={cycles}',
        *urls,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    events = []
    cycle_snaps = []
    import select
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout_sec:
            r, _, _ = select.select([p.stdout], [], [], 1.0)
            if not r:
                if p.poll() is not None:
                    break
                continue
            line = p.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            events.append(line)
            if line.startswith('CEF_ALL_LOADED'):
                time.sleep(2.5)
                s = sample_cef(p.pid)
                cycle_snaps.append({'stage': 'loaded', 'event': line, 'snap': s})
                if mode in ('naive', 'detached'):
                    break
            elif line.startswith('CEF_EVICT_CONFIRMED'):
                time.sleep(3.5)
                s = sample_cef(p.pid)
                cycle_snaps.append({'stage': 'evicted', 'event': line, 'snap': s})
                if f'cycle={cycles - 1}' in line:
                    break
        if not cycle_snaps:
            raise TimeoutError(f'CEF {mode} produced no snapshots; events={events}')
    finally:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
        shutil.rmtree(cache_dir, ignore_errors=True)
    return {'mode': mode, 'keep': keep, 'cycles': cycles, 'events': events, 'snapshots': cycle_snaps}


def run_matched_headed_chrome(urls):
    """Run headed Chrome 158.0.8127.108 on the exact same URLs (n=1 call)."""
    script = """
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const urls = JSON.parse(process.env.URLS_JSON)
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rb-chr158-'))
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
try {
  // Navigate initial about:blank tab to urls[0] so there is NO extra blank tab!
  const { targetInfos } = await call('Target.getTargets')
  const first = targetInfos.find(t => t.type === 'page')
  const s0 = (await call('Target.attachToTarget', { targetId: first.targetId, flatten: true })).sessionId
  await call('Page.navigate', { url: urls[0] }, s0)
  for (let k = 0; k < 120; k++) {
    await sleep(25)
    try { if ((await call('Runtime.evaluate', { expression: 'window.rbReady===true', returnByValue: true }, s0)).result?.value) break } catch {}
  }
  for (let i = 1; i < urls.length; i++) {
    const { targetId } = await call('Target.createTarget', { url: 'about:blank', background: true })
    const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true })
    await call('Page.navigate', { url: urls[i] }, sessionId)
    for (let k = 0; k < 120; k++) {
      await sleep(25)
      try { if ((await call('Runtime.evaluate', { expression: 'window.rbReady===true', returnByValue: true }, sessionId)).result?.value) break } catch {}
    }
  }
  await call('Target.activateTarget', { targetId: first.targetId })
  await sleep(2500)
  const { processInfo } = await call('SystemInfo.getProcessInfo')
  const roles = Object.fromEntries(processInfo.map(p => [p.id, p.type]))
  const tree = JSON.parse(execFileSync('python3', ['benchmarks/sample.py', String(c.pid)], { encoding: 'utf8' }))
  const by_role = { browser: 0, gpu: 0, renderer: 0, other: 0 }
  const counts = { browser: 0, gpu: 0, renderer: 0, other: 0 }
  for (const [pid, info] of Object.entries(tree)) {
    const m = info.footprint / 1048576
    const r = roles[pid] || 'other'
    const k = r === 'browser' ? 'browser' : (r === 'GPU' ? 'gpu' : (r === 'renderer' ? 'renderer' : 'other'))
    by_role[k] += m; counts[k] += 1
  }
  const total = Object.values(by_role).reduce((a, b) => a + b, 0)
  console.log(JSON.stringify({ total_mib: +total.toFixed(3), proc_count: Object.keys(tree).length, by_role_mib: Object.fromEntries(Object.entries(by_role).map(([k, v]) => [k, +v.toFixed(3)])), counts }))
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
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    build_bundle(APP, symlink_fw=False)
    print('Built CefOpt.app (no_sandbox=0, APFS bundle)!', flush=True)

    sb_neg = run_seatbelt_negative_test()
    tls_neg = run_tls_negative_test()

    srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline().split()[1])
    archs = ['article', 'spa', 'editor', 'canvas', 'minimal']
    make_urls = lambda n: [f'http://opt{i}.localhost:{port}/{archs[i % 5]}?id={i}&oac=1' for i in range(n)]

    try:
        # 1. Matched Headed Chrome 158 vs CEF 158 Alloy (1, 5, 10, 20 tabs, n=3)
        chrome_matched = {}
        cef_naive = {}
        cef_detached = {}
        for n in (1, 5, 10, 20):
            urls = make_urls(n)
            c_runs = [run_matched_headed_chrome(urls) for _ in range(3)]
            chrome_matched[str(n)] = {
                'median_total_mib': round(statistics.median(r['total_mib'] for r in c_runs), 2),
                'median_gpu_mib': round(statistics.median(r['by_role_mib']['gpu'] for r in c_runs), 2),
                'median_rend_mib': round(statistics.median(r['by_role_mib']['renderer'] for r in c_runs), 2),
                'runs': c_runs,
            }
            cn_runs = [run_cef_mode(urls, 'naive')['snapshots'][0]['snap'] for _ in range(3)]
            cef_naive[str(n)] = {
                'median_total_mib': round(statistics.median(r['total_mib'] for r in cn_runs), 2),
                'median_gpu_mib': round(statistics.median(r['by_role_mib']['gpu'] for r in cn_runs), 2),
                'median_rend_mib': round(statistics.median(r['by_role_mib']['renderer'] for r in cn_runs), 2),
                'runs': cn_runs,
            }
            cd_runs = [run_cef_mode(urls, 'detached')['snapshots'][0]['snap'] for _ in range(3)]
            cef_detached[str(n)] = {
                'median_total_mib': round(statistics.median(r['total_mib'] for r in cd_runs), 2),
                'median_gpu_mib': round(statistics.median(r['by_role_mib']['gpu'] for r in cd_runs), 2),
                'median_rend_mib': round(statistics.median(r['by_role_mib']['renderer'] for r in cd_runs), 2),
                'runs': cd_runs,
            }
            print(
                f'[{n:2d} tabs] Chrome158={chrome_matched[str(n)]["median_total_mib"]:6.1f}M (gpu={chrome_matched[str(n)]["median_gpu_mib"]:5.1f}) | '
                f'CEF-Naive={cef_naive[str(n)]["median_total_mib"]:6.1f}M (gpu={cef_naive[str(n)]["median_gpu_mib"]:5.1f}) | '
                f'CEF-Detached={cef_detached[str(n)]["median_total_mib"]:6.1f}M (gpu={cef_detached[str(n)]["median_gpu_mib"]:5.1f})',
                flush=True,
            )

        # 2. Hot-Pool Eviction & Repeated Open->Evict->Reopen Cycles (keep = 1, 3, 5; 3 cycles each!)
        urls20 = make_urls(20)
        hotpool = {}
        for keep in (1, 3, 5):
            res = run_cef_mode(urls20, 'hotpool', keep=keep, cycles=3, timeout_sec=140)
            hotpool[f'keep_{keep}'] = res
            print(f'=== CEF HOT-POOL keep={keep} (3 repeated 20->evict->20 cycles) ===', flush=True)
            for s in res['snapshots']:
                sn = s['snap']
                print(f'  {s["stage"]:7s} | {s["event"]:48s} | total={sn["total_mib"]:6.1f}M gpu={sn["by_role_mib"]["gpu"]:5.1f}M rend={sn["by_role_mib"]["renderer"]:6.1f}M ({sn["counts"]["renderer"]:2d}p)', flush=True)

        out = {
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'cef_version': '158.0.7+g8900448+chromium-158.0.8127.108',
            'chrome_version': '158.0.8127.108',
            'seatbelt_negative_test': sb_neg,
            'tls_negative_test': tls_neg,
            'chrome_matched_headed': chrome_matched,
            'cef_naive': cef_naive,
            'cef_detached_hidden': cef_detached,
            'cef_hotpool_3cycles': hotpool,
        }
        (OUT_DIR / 'cef_opt_results.json').write_text(json.dumps(out, indent=2))
        print('SAVED benchmarks/phase02/cef_opt_results.json', flush=True)
    finally:
        srv.terminate(); srv.wait()


if __name__ == '__main__':
    main()
