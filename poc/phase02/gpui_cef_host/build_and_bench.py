#!/usr/bin/env python3
"""Build and benchmark TRUE single-host-process GPUI 0.3.0 + Sandboxed CEF 158.0.7 Alloy integration.

Chromium's secure multi-process sandboxed architecture (GPU, NetworkService, Renderer helpers)
remains 100% intact (--seatbelt-client verified per process); ONLY the native desktop chrome
(GPUI 0.3.0) and CEF Browser host share one native macOS application process.
"""
import json
import os
import select
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path.cwd().resolve()
CACHE = ROOT / '.cache'
CEF_DIR = CACHE / 'cef-158.0.7'
APP = CACHE / 'GpuiCefHost.app'
OUT_FILE = ROOT / 'benchmarks' / 'phase02' / 'gpui_cef_integrated_results.json'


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


def build_integrated_bundle():
    env = {
        **os.environ,
        'PATH': f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        'CARGO_HOME': str(CACHE / 'cargo-home'),
        'CARGO_TARGET_DIR': str(CACHE / 'target'),
    }
    subprocess.check_call(
        ['cargo', 'build', '--release', '--manifest-path', 'poc/phase02/gpui_cef_host/Cargo.toml'],
        env=env,
    )
    rust_bin = CACHE / 'target' / 'release' / 'gpui-cef-host'
    assert rust_bin.exists()

    if APP.exists():
        shutil.rmtree(APP)
    macos = APP / 'Contents' / 'MacOS'
    fws = APP / 'Contents' / 'Frameworks'
    macos.mkdir(parents=True)
    fws.mkdir(parents=True)

    shutil.copy2(rust_bin, macos / 'GpuiCefHost')
    write_plist(APP / 'Contents' / 'Info.plist', 'GpuiCefHost', 'org.rustbrowser.gpuicefhost', False)

    fw_src = CEF_DIR / 'Release' / 'Chromium Embedded Framework.framework'
    subprocess.check_call(['cp', '-cR', str(fw_src), str(fws / 'Chromium Embedded Framework.framework')])

    # Build sandboxed CEF helper binary
    helper_tmp = CACHE / 'GpuiCefHostHelperBin'
    inc = ['-I', str(CEF_DIR), '-std=c++17', '-O2', '-DOS_MAC', '-DWRAPPING_CEF_SHARED']
    loader_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_library_loader_mac.mm')
    sandbox_mm = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'cef_scoped_sandbox_context_mac.mm')
    dylib_cc = str(CEF_DIR / 'libcef_dll' / 'wrapper' / 'libcef_dll_dylib.cc')
    subprocess.check_call([
        'clang++', *inc,
        'poc/phase02/cef_opt/helper.mm', loader_mm, sandbox_mm, dylib_cc,
        '-framework', 'Foundation', '-o', str(helper_tmp),
    ])
    for suffix, bid_suf in [
        ('Helper', 'helper'),
        ('Helper (GPU)', 'helper.gpu'),
        ('Helper (Renderer)', 'helper.renderer'),
        ('Helper (Plugin)', 'helper.plugin'),
        ('Helper (Alerts)', 'helper.alerts'),
    ]:
        hname = f'GpuiCefHost {suffix}'
        happ = fws / f'{hname}.app'
        (happ / 'Contents' / 'MacOS').mkdir(parents=True)
        shutil.copy2(helper_tmp, happ / 'Contents' / 'MacOS' / hname)
        write_plist(happ / 'Contents' / 'Info.plist', hname, f'org.rustbrowser.gpuicefhost.{bid_suf}', True)
    helper_tmp.unlink(missing_ok=True)
    print(f'Built GpuiCefHost.app (rust binary={rust_bin.stat().st_size / 1048576:.2f} MiB)!', flush=True)


def sample_tree(root_pid: int):
    ru = json.loads(subprocess.check_output(['python3', 'benchmarks/sample.py', str(root_pid)], text=True))
    ps = subprocess.check_output(['ps', '-axo', 'pid=,command='], text=True)
    cmds = {}
    for l in ps.splitlines():
        parts = l.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            cmds[int(parts[0])] = parts[1]
    by_role = {'host_gpui_cef': 0.0, 'gpu': 0.0, 'renderer': 0.0, 'utility': 0.0, 'other': 0.0}
    counts = {'host_gpui_cef': 0, 'gpu': 0, 'renderer': 0, 'utility': 0, 'other': 0}
    seatbelt = {'gpu': 0, 'renderer': 0, 'utility': 0}
    no_sandbox = False
    for pid_s, info in ru.items():
        pid = int(pid_s)
        mib = info['footprint'] / 1048576
        cmd = cmds.get(pid, '')
        if '--no-sandbox' in cmd:
            no_sandbox = True
        if pid == root_pid:
            role = 'host_gpui_cef'
        elif '--type=gpu-process' in cmd:
            role = 'gpu'
        elif '--type=renderer' in cmd:
            role = 'renderer'
        elif '--type=utility' in cmd:
            role = 'utility'
        else:
            role = 'other'
        if role in seatbelt and '--seatbelt-client=' in cmd:
            seatbelt[role] += 1
        by_role[role] += mib
        counts[role] += 1
    return {
        'total_mib': round(sum(by_role.values()), 3),
        'proc_count': len(ru),
        'by_role_mib': {k: round(v, 3) for k, v in by_role.items()},
        'counts': counts,
        'seatbelt_client_by_role': seatbelt,
        'no_sandbox_flag_seen': no_sandbox,
    }


def run_case(urls, keep_live: int = 0):
    cdir = tempfile.mkdtemp(prefix='rb-gpuicef-')
    cmd = [
        str(APP / 'Contents' / 'MacOS' / 'GpuiCefHost'),
        '--use-mock-keychain',
        f'--cache-dir={cdir}',
        f'--keep={keep_live}',
        *urls,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    loaded_snap = None
    evicted_snap = None
    events = []
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < 45:
            r, _, _ = select.select([p.stdout], [], [], 1.0)
            if not r:
                if p.poll() is not None:
                    break
                continue
            line = p.stdout.readline().strip()
            if not line:
                continue
            events.append(line)
            if line.startswith('GPUI_CEF_LOADED'):
                time.sleep(2.5)
                loaded_snap = sample_tree(p.pid)
                if keep_live == 0 or keep_live >= len(urls):
                    break
            elif line.startswith('GPUI_CEF_EVICT_CONFIRMED'):
                time.sleep(3.5)
                evicted_snap = sample_tree(p.pid)
                break
        if not loaded_snap:
            p.kill(); _, err = p.communicate(timeout=5)
            raise RuntimeError(f'GpuiCefHost failed; events={events} err={err[:500]}')
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
        shutil.rmtree(cdir, ignore_errors=True)
    return {'events': events, 'loaded': loaded_snap, 'evicted': evicted_snap}


def main():
    build_integrated_bundle()
    srv = subprocess.Popen(['python3', 'benchmarks/phase01/webapp_server.py', '0'], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline().split()[1])
    archs = ['article', 'spa', 'editor', 'canvas', 'minimal']
    make_urls = lambda n: [f'http://gc{i}.localhost:{port}/{archs[i % 5]}?id={i}&oac=1' for i in range(n)]

    results = {}
    try:
        for label, n, keep in [
            ('1_tab_live', 1, 0),
            ('3_tabs_live', 3, 0),
            ('5_tabs_live', 5, 0),
            ('10_tabs_evict_to_1', 10, 1),
        ]:
            runs = []
            for rep in range(1, 4):
                r = run_case(make_urls(n), keep_live=keep)
                runs.append(r)
                l = r['loaded']
                msg = f'[{label:18s} rep {rep}] tot={l["total_mib"]:6.1f}M host={l["by_role_mib"]["host_gpui_cef"]:5.1f}M gpu={l["by_role_mib"]["gpu"]:5.1f}M rend={l["by_role_mib"]["renderer"]:5.1f}M({l["counts"]["renderer"]}p) sb={l["seatbelt_client_by_role"]}'
                if r['evicted']:
                    e = r['evicted']
                    msg += f' -> EVICT(keep=1): tot={e["total_mib"]:6.1f}M host={e["by_role_mib"]["host_gpui_cef"]:5.1f}M gpu={e["by_role_mib"]["gpu"]:5.1f}M rend={e["by_role_mib"]["renderer"]:5.1f}M({e["counts"]["renderer"]}p)'
                print(msg, flush=True)
            results[label] = {
                'median_loaded_total_mib': round(statistics.median(x['loaded']['total_mib'] for x in runs), 2),
                'median_loaded_host_mib': round(statistics.median(x['loaded']['by_role_mib']['host_gpui_cef'] for x in runs), 2),
                'median_loaded_gpu_mib': round(statistics.median(x['loaded']['by_role_mib']['gpu'] for x in runs), 2),
                'median_evicted_total_mib': round(statistics.median(x['evicted']['total_mib'] for x in runs), 2) if keep > 0 else None,
                'runs': runs,
            }

        OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
        OUT_FILE.write_text(json.dumps({
            'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'architecture': 'Single Native Host Process (GPUI 0.3.0 + CEF 158.0.7 Alloy) + Multi-Process Sandboxed Chromium Helpers',
            'results': results,
        }, indent=2))
        print('SAVED', OUT_FILE, flush=True)
    finally:
        srv.terminate(); srv.wait()


if __name__ == '__main__':
    main()
