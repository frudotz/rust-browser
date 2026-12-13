#!/usr/bin/env python3
"""Build sandboxed CEF 158.0.7 Alloy macOS .app bundle and benchmark 1/5/10/20 tabs + eviction."""
import json
import os
import select
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

WORK = Path('/private/tmp/rb-p01-work')
CEF_DIR = WORK / 'cef'
APP = WORK / 'CefBench.app'
SRC_DIR = Path('poc/gpui-cef/cef_host')


def write_plist(path: Path, name: str, bid: str, is_helper: bool):
    extra = '<key>LSUIElement</key><string>1</string>' if is_helper else ''
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>{bid}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSHighResolutionCapable</key><true/>
  {extra}
</dict></plist>
""")


def build_bundle():
    if APP.exists():
        shutil.rmtree(APP)
    macos = APP / 'Contents' / 'MacOS'
    fws = APP / 'Contents' / 'Frameworks'
    macos.mkdir(parents=True)
    fws.mkdir(parents=True)

    # APFS copy-on-write clone of Chromium Embedded Framework.framework INTO the bundle
    # (macOS Seatbelt sandbox blocks helper processes from following symlinks outside the .app bundle!)
    fw_src = CEF_DIR / 'Release' / 'Chromium Embedded Framework.framework'
    fw_dst = fws / 'Chromium Embedded Framework.framework'
    subprocess.check_call(['cp', '-cR', str(fw_src), str(fw_dst)])

    inc = ['-I', str(CEF_DIR), '-std=c++17', '-O2', '-DOS_MAC', '-DWRAPPING_CEF_SHARED']
    loader_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_library_loader_mac.mm')
    sandbox_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_sandbox_context_mac.mm')
    dylib_cc = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'libcef_dll_dylib.cc')

    # Compile main executable
    main_bin = macos / 'CefBench'
    subprocess.check_call([
        'clang++', *inc, '-fobjc-arc',
        str(SRC_DIR / 'main.mm'), loader_mm, dylib_cc,
        '-framework', 'Cocoa', '-framework', 'Foundation',
        '-o', str(main_bin),
    ])
    write_plist(APP / 'Contents' / 'Info.plist', 'CefBench', 'org.rustbrowser.cefbench', False)

    # Compile helper executable once, then place in all 5 CEF helper bundles
    helper_tmp = WORK / 'CefBenchHelperBin'
    subprocess.check_call([
        'clang++', *inc,
        str(SRC_DIR / 'helper.mm'), loader_mm, sandbox_mm, dylib_cc,
        '-framework', 'Foundation',
        '-o', str(helper_tmp),
    ])

    helpers = [
        ('CefBench Helper', 'org.rustbrowser.cefbench.helper'),
        ('CefBench Helper (GPU)', 'org.rustbrowser.cefbench.helper.gpu'),
        ('CefBench Helper (Renderer)', 'org.rustbrowser.cefbench.helper.renderer'),
        ('CefBench Helper (Plugin)', 'org.rustbrowser.cefbench.helper.plugin'),
        ('CefBench Helper (Alerts)', 'org.rustbrowser.cefbench.helper.alerts'),
    ]
    for hname, hbid in helpers:
        happ = fws / f'{hname}.app'
        (happ / 'Contents' / 'MacOS').mkdir(parents=True)
        shutil.copy2(helper_tmp, happ / 'Contents' / 'MacOS' / hname)
        write_plist(happ / 'Contents' / 'Info.plist', hname, hbid, True)

    print('Built sandboxed CefBench.app successfully!', flush=True)


def sample_tree_with_cmd(root_pid: int):
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(root_pid)], text=True))
    ps_out = subprocess.check_output(['ps', '-axo', 'pid=,command='], text=True)
    cmds = {}
    for line in ps_out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            cmds[int(parts[0])] = parts[1]

    by_role = {'browser': 0.0, 'gpu': 0.0, 'renderer': 0.0, 'utility': 0.0, 'other': 0.0}
    counts = {'browser': 0, 'gpu': 0, 'renderer': 0, 'utility': 0, 'other': 0}
    sandbox_flags = {'no_sandbox_seen': False, 'renderer_procs': 0}

    for pid_s, info in ru.items():
        pid = int(pid_s)
        mib = info['footprint'] / 1048576
        cmd = cmds.get(pid, '')
        if '--no-sandbox' in cmd:
            sandbox_flags['no_sandbox_seen'] = True
        if pid == root_pid:
            role = 'browser'
        elif '--type=gpu-process' in cmd:
            role = 'gpu'
        elif '--type=renderer' in cmd:
            role = 'renderer'
            sandbox_flags['renderer_procs'] += 1
        elif '--type=utility' in cmd:
            role = 'utility'
        else:
            role = 'other'
        by_role[role] += mib
        counts[role] += 1

    total = sum(by_role.values())
    return {
        'total_mib': round(total, 3),
        'proc_count': len(ru),
        'by_role_mib': {k: round(v, 3) for k, v in by_role.items()},
        'counts': counts,
        'sandbox_flags': sandbox_flags,
    }


def run_cef_case(port: int, n_tabs: int, evict_after: int = 0):
    archetypes = ['article', 'spa', 'editor', 'canvas', 'minimal']
    urls = [f'http://cef{i}.localhost:{port}/{archetypes[i % 5]}?id={i}&oac=1' for i in range(n_tabs)]
    cache_dir = tempfile.mkdtemp(prefix='rb-cef-cache-')
    cmd = [
        str(APP / 'Contents' / 'MacOS' / 'CefBench'),
        f'--cache-dir={cache_dir}',
        *( [f'--evict-after={evict_after}'] if evict_after > 0 else [] ),
        *urls,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    loaded = False
    evicted = False
    before_snap = None
    after_snap = None
    stderr_lines = []
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < 35:
            rlist, _, _ = select.select([p.stdout], [], [], 1.0)
            if not rlist:
                if p.poll() is not None:
                    break
                continue
            line = p.stdout.readline()
            if not line:
                break
            line = line.strip()
            if line.startswith('CEF_ALL_LOADED'):
                loaded = True
                time.sleep(2.5)
                before_snap = sample_tree_with_cmd(p.pid)
                if evict_after == 0:
                    break
            elif line.startswith('CEF_EVICTED'):
                evicted = True
                time.sleep(3.5)
                after_snap = sample_tree_with_cmd(p.pid)
                break
        if not loaded:
            p.terminate()
            _, err = p.communicate(timeout=5)
            raise RuntimeError(f'CEF failed to load {n_tabs} tabs. stderr={err[:600]}')
    finally:
        p.terminate()
        try:
            _, err = p.communicate(timeout=8)
            stderr_lines = [l for l in err.splitlines() if 'SANDBOX' in l or 'FAIL' in l]
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        shutil.rmtree(cache_dir, ignore_errors=True)
    return {'n_tabs': n_tabs, 'before': before_snap, 'after_evict': after_snap, 'evicted': evicted, 'stderr_notes': stderr_lines}


def main():
    build_bundle()
    srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline().split()[1])
    try:
        results = {}
        for n in (1, 5, 10, 20):
            reps = []
            for r in range(1, 4):
                ev = 4 if n == 20 else 0
                res = run_cef_case(port, n, evict_after=ev)
                reps.append(res)
                b = res['before']
                msg = f'CEF {n:2d} tabs rep {r}: total={b["total_mib"]:6.2f}M (browser={b["by_role_mib"]["browser"]:5.1f} gpu={b["by_role_mib"]["gpu"]:5.1f} rend={b["by_role_mib"]["renderer"]:6.1f} [{b["counts"]["renderer"]}p] util={b["by_role_mib"]["utility"]:4.1f}) no_sandbox={b["sandbox_flags"]["no_sandbox_seen"]}'
                if res['after_evict']:
                    a = res['after_evict']
                    save = (1 - a['total_mib'] / b['total_mib']) * 100
                    msg += f' | EVICT 19bg -> {a["total_mib"]:6.2f}M (-{save:.1f}%, rend={a["counts"]["renderer"]}p {a["by_role_mib"]["renderer"]:5.1f}M)'
                print(msg, flush=True)
            med_total = round(statistics.median(x['before']['total_mib'] for x in reps), 3)
            med_browser = round(statistics.median(x['before']['by_role_mib']['browser'] for x in reps), 3)
            med_gpu = round(statistics.median(x['before']['by_role_mib']['gpu'] for x in reps), 3)
            med_rend = round(statistics.median(x['before']['by_role_mib']['renderer'] for x in reps), 3)
            med_evict = round(statistics.median(x['after_evict']['total_mib'] for x in reps), 3) if n == 20 else None
            results[str(n)] = {
                'median_total_mib': med_total,
                'median_browser_mib': med_browser,
                'median_gpu_mib': med_gpu,
                'median_renderer_mib': med_rend,
                'median_after_evict_19bg_mib': med_evict,
                'reps': reps,
            }

        out_path = Path('benchmarks/phase01/cef158_alloy_results.json')
        out_path.write_text(json.dumps({
            'cef_version': '158.0.7+g8900448+chromium-158.0.8127.108',
            'runtime_style': 'CEF_RUNTIME_STYLE_ALLOY',
            'sandbox_enabled': True,
            'results': results,
        }, indent=2))
        print('\n=== CEF 158.0.7 ALLOY SANDBOXED MEDIANS (n=3) ===')
        for n, d in results.items():
            print(f'  {n:2s} tabs: total={d["median_total_mib"]:6.2f}M | browser={d["median_browser_mib"]:5.1f}M | gpu={d["median_gpu_mib"]:5.1f}M | rend={d["median_renderer_mib"]:6.1f}M | after_evict={d["median_after_evict_19bg_mib"]}')
    finally:
        srv.terminate()
        srv.wait()


if __name__ == '__main__':
    main()
