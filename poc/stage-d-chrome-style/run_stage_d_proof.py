#!/usr/bin/env python3
"""Stage D Live Experimental Proof on macOS ARM64 (M7/M8 hardened):
1. Exp 1 (`parent-view`): Proves `parent_view` inside GPUI NSWindow forces `CEF_RUNTIME_STYLE_ALLOY` (2).
2. Exp 2 (`chrome-style` baseline, NO extensions): Establishes server-side baseline (`ad_server_hits >= 1`,
   `ok_server_hits >= 1`, `adBlocked == false`).
3. Exp 3 (`chrome-style` WITH unmodified MV3 extensions validated via `rb-cli validate-extension`):
   - `mv3-dnr-blocker` (`declarativeNetRequest`): proves server-side `ad_server_hits == 0` AND
     `ok_server_hits >= 1` AND client `adBlocked == true`.
   - `mv3-activetab-minimal` (`activeTab` + `scripting`, ZERO `host_permissions`, ZERO `<all_urls>`):
     service worker reports startup + calls `chrome.scripting.executeScript({ world: 'MAIN', ... })`
     WITHOUT inspecting `tab.url`, and posts the exact Chrome rejection error to `/sw-report`,
     positively proving execution attempt AND native rejection!
4. Samples live `proc_pid_rusage` (`ri_phys_footprint`) and `--seatbelt-client=` per helper role.
5. Captures runtime CEF version and Cargo GPUI version directly (no hardcoded version strings).
"""
import http.server
import json
import os
import re
import select
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path.cwd().resolve()
CACHE = ROOT / ".cache"
CEF_DIR = CACHE / "cef-158.0.7"
APP = CACHE / "StageDChromeStyle.app"
OUT_FILE = ROOT / "docs" / "research" / "stage-d-chrome-style-results.json"


def write_plist(path: Path, name: str, bid: str, is_helper: bool):
    extra = "<key>LSUIElement</key><string>1</string>" if is_helper else ""
    path.write_text(
        f"""<?xml version="1.0" encoding="UTF-8"?>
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
"""
    )


def detect_gpui_version():
    lock_dst = ROOT / "poc" / "stage-d-chrome-style" / "Cargo.lock"
    if lock_dst.exists():
        txt = lock_dst.read_text()
        m = re.search(r'\[\[package\]\]\s+name\s*=\s*"gpui"\s+version\s*=\s*"([^"]+)"', txt)
        if m:
            return m.group(1)
    txt = (ROOT / "poc" / "stage-d-chrome-style" / "Cargo.toml").read_text()
    m = re.search(r'gpui\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"', txt)
    return m.group(1) if m else "unknown"


def package_bundle(rust_bin, app, cef_dir, name, bundle_id):
    if app.exists():
        shutil.rmtree(app)
    macos = app / "Contents" / "MacOS"
    fws = app / "Contents" / "Frameworks"
    macos.mkdir(parents=True)
    fws.mkdir(parents=True)

    shutil.copy2(rust_bin, macos / name)
    write_plist(
        app / "Contents" / "Info.plist",
        name,
        bundle_id,
        False,
    )

    fw_src = cef_dir / "Release" / "Chromium Embedded Framework.framework"
    subprocess.check_call(
        ["cp", "-cR", str(fw_src), str(fws / "Chromium Embedded Framework.framework")]
    )

    helper_tmp = app.parent / (name + "HelperBin")
    inc = ["-I", str(cef_dir), "-std=c++17", "-O2", "-DOS_MAC", "-DWRAPPING_CEF_SHARED"]
    loader_mm = str(cef_dir / "libcef_dll" / "wrapper" / "cef_scoped_library_loader_mac.mm")
    sandbox_mm = str(cef_dir / "libcef_dll" / "wrapper" / "cef_scoped_sandbox_context_mac.mm")
    dylib_cc = str(cef_dir / "libcef_dll" / "wrapper" / "libcef_dll_dylib.cc")
    subprocess.check_call(
        [
            "clang++",
            *inc,
            "poc/phase02/cef_opt/helper.mm",
            loader_mm,
            sandbox_mm,
            dylib_cc,
            "-framework",
            "Foundation",
            "-o",
            str(helper_tmp),
        ]
    )
    for suffix, bid_suf in [
        ("Helper", "helper"),
        ("Helper (GPU)", "helper.gpu"),
        ("Helper (Renderer)", "helper.renderer"),
        ("Helper (Plugin)", "helper.plugin"),
        ("Helper (Alerts)", "helper.alerts"),
    ]:
        hname = f"{name} {suffix}"
        happ = fws / f"{hname}.app"
        (happ / "Contents" / "MacOS").mkdir(parents=True)
        shutil.copy2(helper_tmp, happ / "Contents" / "MacOS" / hname)
        write_plist(
            happ / "Contents" / "Info.plist",
            hname,
            f"{bundle_id}.{bid_suf}",
            True,
        )
    helper_tmp.unlink(missing_ok=True)


def build_bundle():
    env = {
        **os.environ,
        "PATH": f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        "CARGO_HOME": str(CACHE / "cargo-home"),
        "CARGO_TARGET_DIR": str(CACHE / "target"),
    }
    lock_src = ROOT / "poc" / "phase02" / "gpui_cef_host" / "Cargo.lock"
    lock_dst = ROOT / "poc" / "stage-d-chrome-style" / "Cargo.lock"
    if lock_src.exists() and not lock_dst.exists():
        shutil.copy2(lock_src, lock_dst)

    subprocess.check_call(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            "poc/stage-d-chrome-style/Cargo.toml",
        ],
        env=env,
    )
    rust_bin = CACHE / "target" / "release" / "stage-d-chrome-style"
    assert rust_bin.exists(), f"missing built binary {rust_bin}"

    package_bundle(rust_bin, APP, CEF_DIR, "StageDChromeStyle", "org.rustbrowser.stagedchromestyle")
    resolved_gpui_version = detect_gpui_version()
    # Remove temporary Cargo.lock copy from poc dir to keep git status clean
    lock_dst.unlink(missing_ok=True)
    print(f"Built StageDChromeStyle.app (bin={rust_bin.stat().st_size / 1048576:.2f} MiB, gpui={resolved_gpui_version})", flush=True)
    return resolved_gpui_version


def create_synthetic_mv3_extensions(base: Path, report_port: int):
    ext_dnr = base / "mv3-dnr-blocker"
    ext_dnr.mkdir(parents=True)
    (ext_dnr / "manifest.json").write_text(
        json.dumps(
            {
                "manifest_version": 3,
                "name": "RB Synthetic MV3 DNR Blocker",
                "version": "1.0.0",
                "permissions": ["declarativeNetRequest"],
                "declarative_net_request": {
                    "rule_resources": [
                        {"id": "ruleset_1", "enabled": True, "path": "rules.json"}
                    ]
                },
            },
            indent=2,
        )
    )
    (ext_dnr / "rules.json").write_text(
        json.dumps(
            [
                {
                    "id": 1,
                    "priority": 1,
                    "action": {"type": "block"},
                    "condition": {
                        "urlFilter": "/ads/mv3-blocked.js",
                        "resourceTypes": ["xmlhttprequest", "script", "other"],
                    },
                }
            ],
            indent=2,
        )
    )

    ext_at = base / "mv3-activetab-minimal"
    ext_at.mkdir(parents=True)
    (ext_at / "manifest.json").write_text(
        json.dumps(
            {
                "manifest_version": 3,
                "name": "RB Synthetic MV3 ActiveTab Minimal",
                "version": "1.0.0",
                "permissions": ["activeTab", "scripting"],
                "action": {"default_title": "Minimal ActiveTab"},
                "background": {"service_worker": "sw.js"},
            },
            indent=2,
        )
    )
    # M7 fix: DO NOT inspect `tab.url` (unavailable without `tabs` permission!); unconditionally
    # attempt `chrome.scripting.executeScript` in `world: 'MAIN'` on `info.status === 'complete'`
    # and report both startup and the exact Chrome rejection error to `/sw-report`!
    (ext_at / "sw.js").write_text(
        f"""const REPORT_URL = 'http://127.0.0.1:{report_port}/sw-report';
function report(payload) {{
  fetch(REPORT_URL, {{
    method: 'POST',
    mode: 'no-cors',
    headers: {{ 'Content-Type': 'text/plain' }},
    body: JSON.stringify(payload),
  }}).catch(() => {{}});
}}
report({{ event: 'sw_started' }});

chrome.tabs.onUpdated.addListener((tabId, info) => {{
  if (info.status === 'complete') {{
    report({{ event: 'execute_script_attempt', tabId }});
    chrome.scripting.executeScript({{
      target: {{ tabId }},
      world: 'MAIN',
      func: () => {{ window.__rbUnauthorizedInjected = true; }}
    }}).then(() => {{
      report({{ event: 'execute_script_result', tabId, rejected: false, error: null }});
    }}).catch((err) => {{
      report({{ event: 'execute_script_result', tabId, rejected: true, error: String(err) }});
    }});
  }}
}});
"""
    )
    return ext_dnr, ext_at


def validate_with_rb_cli(ext_dir: Path):
    env = {
        **os.environ,
        "PATH": f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        "CARGO_HOME": str(CACHE / "cargo-home"),
        "CARGO_TARGET_DIR": str(CACHE / "target-stage-c"),
    }
    subprocess.check_call(["cargo", "build", "-p", "rb-cli"], env=env, stdout=subprocess.DEVNULL)
    cli = CACHE / "target-stage-c" / "debug" / "rb-cli"
    out = subprocess.check_output([str(cli), "validate-extension", str(ext_dir)], text=True)
    data = json.loads(out)
    assert data["ok"] is True, f"rb-cli rejected valid MV3 extension: {data}"
    return data


class FixtureState:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.ad_server_hits = 0
            self.ok_server_hits = 0
            self.sw_reports = []

    def snapshot(self):
        with self.lock:
            return {
                "ad_server_hits": self.ad_server_hits,
                "ok_server_hits": self.ok_server_hits,
                "sw_reports": list(self.sw_reports),
            }


def start_fixture_server(state: FixtureState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            if self.path == "/sw-report":
                cl = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(cl) if cl > 0 else b"{}"
                try:
                    obj = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    obj = {"raw": raw.decode("utf-8", errors="replace")}
                with state.lock:
                    state.sw_reports.append(obj)
                self.send_response(204)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self):
            if self.path == "/test.html":
                body = b"""<!doctype html><html><head><title>Stage D MV3 Test</title></head><body>
<h1>Stage D CEF 158 Chrome Style + MV3</h1>
<script>
window.__rbUnauthorizedInjected = false;
setTimeout(async () => {
  let adBlocked = false;
  let okLoaded = false;
  try {
    const r1 = await fetch('/ads/mv3-blocked.js');
    adBlocked = !r1.ok;
  } catch (_) {
    adBlocked = true;
  }
  try {
    const r2 = await fetch('/ok.js');
    okLoaded = r2.ok && (await r2.text()).includes('OK_MARKER');
  } catch (_) {
    okLoaded = false;
  }
  console.log('STAGE_D_MV3_PROBE ' + JSON.stringify({
    adBlocked,
    okLoaded,
    unauthorizedInjected: Boolean(window.__rbUnauthorizedInjected),
  }));
}, 1000);
</script></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/ads/mv3-blocked.js":
                with state.lock:
                    state.ad_server_hits += 1
                body = b"console.log('AD_NOT_BLOCKED');"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/ok.js":
                with state.lock:
                    state.ok_server_hits += 1
                body = b"// OK_MARKER"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def sample_tree(root_pid: int):
    ru = json.loads(
        subprocess.check_output(["python3", "benchmarks/sample.py", str(root_pid)], text=True)
    )
    ps = subprocess.check_output(["ps", "-axo", "pid=,command="], text=True)
    cmds = {}
    for line in ps.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            cmds[int(parts[0])] = parts[1]
    by_role = {"host_gpui_cef": 0.0, "gpu": 0.0, "renderer": 0.0, "utility": 0.0, "other": 0.0}
    counts = {"host_gpui_cef": 0, "gpu": 0, "renderer": 0, "utility": 0, "other": 0}
    seatbelt = {"gpu": 0, "renderer": 0, "utility": 0}
    no_sandbox = False
    for pid_s, info in ru.items():
        pid = int(pid_s)
        mib = info["footprint"] / 1048576.0
        cmd = cmds.get(pid, "")
        if "--no-sandbox" in cmd:
            no_sandbox = True
        if pid == root_pid:
            role = "host_gpui_cef"
        elif "--type=gpu-process" in cmd:
            role = "gpu"
        elif "--type=renderer" in cmd:
            role = "renderer"
        elif "--type=utility" in cmd:
            role = "utility"
        else:
            role = "other"
        if role in seatbelt and "--seatbelt-client=" in cmd:
            seatbelt[role] += 1
        by_role[role] += mib
        counts[role] += 1
    return {
        "total_mib": round(sum(by_role.values()), 3),
        "proc_count": len(ru),
        "by_role_mib": {k: round(v, 3) for k, v in by_role.items()},
        "counts": counts,
        "seatbelt_client_by_role": seatbelt,
        "no_sandbox_flag_seen": no_sandbox,
    }


def run_experiment(
    label: str,
    mode: str,
    url: str,
    state: FixtureState,
    ext_dirs=None,
    wait_for_probe: bool = False,
):
    state.reset()
    cdir = tempfile.mkdtemp(prefix=f"rb-staged-{label}-")
    cmd = [
        str(APP / "Contents" / "MacOS" / "StageDChromeStyle"),
        "--use-mock-keychain",
        f"--cache-dir={cdir}",
        f"--mode={mode}",
    ]
    if ext_dirs:
        cmd.append(f"--load-extension={','.join(str(p) for p in ext_dirs)}")
    cmd.append(url)

    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    events = []
    mv3_probe = None
    snapshot = None
    runtime_cef_version = None
    try:
        t0 = time.monotonic()
        loaded = False
        while time.monotonic() - t0 < 25:
            r, _, _ = select.select([p.stdout], [], [], 0.5)
            if r:
                line = p.stdout.readline().strip()
                if not line:
                    if p.poll() is not None:
                        break
                    continue
                events.append(line)
                print(f"[{label}] {line}", flush=True)
                if line.startswith("STAGE_D_CEF_VERSION "):
                    runtime_cef_version = line.split("STAGE_D_CEF_VERSION ", 1)[1]
                if line.startswith("STAGE_D_LOAD_END"):
                    loaded = True
                if "STAGE_D_MV3_PROBE " in line:
                    raw_json = line.split("STAGE_D_MV3_PROBE ", 1)[1]
                    mv3_probe = json.loads(raw_json)
                    time.sleep(0.6)
                    snapshot = sample_tree(p.pid)
                    break
            elif loaded and not wait_for_probe:
                time.sleep(1.0)
                snapshot = sample_tree(p.pid)
                break
            elif p.poll() is not None:
                break
        if snapshot is None and p.poll() is None:
            snapshot = sample_tree(p.pid)
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        stderr = p.stderr.read() if p.stderr else ""
        shutil.rmtree(cdir, ignore_errors=True)
    return {
        "label": label,
        "mode": mode,
        "runtime_cef_version": runtime_cef_version,
        "events": events,
        "mv3_probe": mv3_probe,
        "server_observed": state.snapshot(),
        "process_tree": snapshot,
        "stderr_tail": stderr.splitlines()[-10:],
    }


def main():
    resolved_gpui_version = build_bundle()
    ext_root = Path(tempfile.mkdtemp(prefix="rb-stage-d-exts-"))
    state = FixtureState()
    httpd, port = start_fixture_server(state)
    try:
        ext_dnr, ext_at = create_synthetic_mv3_extensions(ext_root, port)
        dnr_validation = validate_with_rb_cli(ext_dnr)
        at_validation = validate_with_rb_cli(ext_at)
        test_url = f"http://127.0.0.1:{port}/test.html"

        print("=== Exp 1: parent_view into GPUI NSWindow (proving Alloy fallback) ===", flush=True)
        exp_parent = run_experiment(
            "parent-view", "parent-view", test_url, state, ext_dirs=None, wait_for_probe=False
        )

        print("=== Exp 2: CEF Chrome Style WITHOUT extensions (DNR server baseline) ===", flush=True)
        exp_baseline = run_experiment(
            "chrome-style-baseline",
            "chrome-style",
            test_url,
            state,
            ext_dirs=None,
            wait_for_probe=True,
        )

        print("=== Exp 3: CEF Chrome Style + GPUI 0.3 + Real MV3 Extensions ===", flush=True)
        exp_chrome = run_experiment(
            "chrome-style-mv3",
            "chrome-style",
            test_url,
            state,
            ext_dirs=[ext_dnr, ext_at],
            wait_for_probe=True,
        )

        result = {
            "runtime_cef_version": exp_chrome["runtime_cef_version"],
            "cargo_gpui_version": resolved_gpui_version,
            "rb_cli_mv3_validations": {
                "mv3_dnr_blocker": dnr_validation,
                "mv3_activetab_minimal": at_validation,
            },
            "experiment_parent_view_alloy_fallback": exp_parent,
            "experiment_chrome_style_no_ext_baseline": exp_baseline,
            "experiment_chrome_style_gpui_mv3": exp_chrome,
        }
        OUT_FILE.write_text(json.dumps(result, indent=2) + "\n")
        print(f"Saved evidence to {OUT_FILE}", flush=True)

        # Hard verification assertions (M7 & M8)
        assert any("host_runtime_style=2(ALLOY)" in e for e in exp_parent["events"])
        assert exp_baseline["server_observed"]["ad_server_hits"] >= 1, (
            f"Baseline without DNR must hit /ads/mv3-blocked.js: {exp_baseline['server_observed']}"
        )
        assert exp_baseline["server_observed"]["ok_server_hits"] >= 1
        assert exp_baseline["mv3_probe"]["adBlocked"] is False

        assert any(
            "win_style=1(CHROME)" in e and "bv_style=1(CHROME)" in e and "chrome_toolbar=1" in e
            for e in exp_chrome["events"]
        )
        assert any("host_runtime_style=1(CHROME)" in e for e in exp_chrome["events"])
        assert exp_chrome["process_tree"]["no_sandbox_flag_seen"] is False
        for role in ("gpu", "renderer", "utility"):
            assert (
                exp_chrome["process_tree"]["seatbelt_client_by_role"][role]
                == exp_chrome["process_tree"]["counts"][role]
            ), f"Un-sandboxed helper in role {role}: {exp_chrome['process_tree']}"

        # Server-side ground truth for MV3 DNR blocking
        assert exp_chrome["server_observed"]["ad_server_hits"] == 0, (
            f"MV3 DNR leaked ad request to server: {exp_chrome['server_observed']}"
        )
        assert exp_chrome["server_observed"]["ok_server_hits"] >= 1
        assert exp_chrome["mv3_probe"]["adBlocked"] is True
        assert exp_chrome["mv3_probe"]["okLoaded"] is True
        assert exp_chrome["mv3_probe"]["unauthorizedInjected"] is False

        # M7: Positive service-worker proof that executeScript ran AND was natively rejected by Chrome Style!
        sw_reports = exp_chrome["server_observed"]["sw_reports"]
        assert any(r.get("event") == "sw_started" for r in sw_reports), f"SW did not start: {sw_reports}"
        assert any(r.get("event") == "execute_script_attempt" for r in sw_reports), (
            f"SW did not attempt executeScript: {sw_reports}"
        )
        rejections = [
            r for r in sw_reports if r.get("event") == "execute_script_result" and r.get("rejected") is True
        ]
        assert rejections, f"Expected Chrome Style to reject unprompted activeTab executeScript: {sw_reports}"
        print(f"VERIFIED SW REJECTION: {rejections[0]}", flush=True)
        print("ALL STAGE D LIVE CHROME STYLE + GPUI + MV3 + SEATBELT ASSERTIONS PASSED!", flush=True)
    finally:
        httpd.shutdown()
        shutil.rmtree(ext_root, ignore_errors=True)


if __name__ == "__main__":
    main()
