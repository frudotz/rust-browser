#!/usr/bin/env python3
"""Stage H Live Kernel-Verified Active CEF 158 Renderer Process Sandbox Proof (macOS ARM64).

Launches the stock CEF 158.0.7 Chrome Style + GPUI 0.3.0 bundle (`.cache/StageDChromeStyle.app`)
against a live local HTTP fixture executing JavaScript, then queries the macOS kernel directly
via `libSystem.B.dylib::sandbox_check(pid, ...)` across EVERY active `--type=renderer`,
`--type=gpu-process`, and `--type=utility` child process in the live process tree.
"""
import ctypes
import http.server
import json
import os
import platform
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
APP_BIN = CACHE / "StageDChromeStyle.app" / "Contents" / "MacOS" / "StageDChromeStyle"
OUT_FILE = ROOT / "docs" / "research" / "stage-h-renderer-sandbox-results.json"

SANDBOX_FILTER_NONE = 0
SANDBOX_CHECK_NO_REPORT = 0x40000000


def load_sandbox_check():
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    fn = ctypes.CFUNCTYPE(
        ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, use_errno=True
    )(("sandbox_check", lib))
    return fn


def query_kernel_sandbox(fn, pid: int):
    # Query macOS kernel Seatbelt directly using non-variadic SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT.
    flags = SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT
    sandbox_active = fn(pid, None, SANDBOX_FILTER_NONE)
    net_out_denied = fn(pid, b"network-outbound", flags)
    file_write_denied = fn(pid, b"file-write-data", flags)
    process_fork_denied = fn(pid, b"process-fork", flags)
    return {
        "sandbox_active": sandbox_active == 1,
        "network_outbound_denied": net_out_denied == 1,
        "file_write_data_denied": file_write_denied == 1,
        "process_fork_denied": process_fork_denied == 1,
        "raw_codes": {
            "sandbox_active": sandbox_active,
            "network_outbound": net_out_denied,
            "file_write_data": file_write_denied,
            "process_fork": process_fork_denied,
        },
    }


def start_fixture_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path == "/renderer-probe.html":
                body = b"""<!doctype html><html><head><title>Stage H Renderer Sandbox Proof</title></head><body>
<h1>Stage H Live CEF 158 Renderer Sandbox Proof</h1>
<script>
const computed = Array.from({length: 16}, (_, i) => i * i).reduce((a, b) => a + b, 0);
console.log('STAGE_H_RENDERER_JS_ALIVE ' + JSON.stringify({ computed, ua: navigator.userAgent }));
</script></body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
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


def collect_tree_pids(root_pid: int):
    """Enumerate EVERY descendant PID of `root_pid` via `ps` (never silently dropping PIDs)."""
    ps = subprocess.check_output(["ps", "-axo", "pid=,ppid=,command="], text=True)
    children = {}
    cmds = {}
    for line in ps.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            pid = int(parts[0])
            ppid = int(parts[1])
            cmds[pid] = parts[2]
            children.setdefault(ppid, []).append(pid)

    tree = []
    stack = [root_pid]
    seen = set()
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in cmds:
            continue
        seen.add(cur)
        tree.append(cur)
        stack.extend(children.get(cur, []))
    tree.sort()
    return tree, cmds


def inspect_live_tree(fn, root_pid: int):
    tree_pids, cmds = collect_tree_pids(root_pid)
    ru = json.loads(
        subprocess.check_output(["python3", "benchmarks/sample.py", str(root_pid)], text=True)
    )

    processes = []
    no_sandbox_seen = False
    disable_gpu_sandbox_seen = False
    for pid in tree_pids:
        cmd = cmds.get(pid, "")
        if "--no-sandbox" in cmd:
            no_sandbox_seen = True
        if "--disable-gpu-sandbox" in cmd:
            disable_gpu_sandbox_seen = True

        if pid == root_pid:
            role = "host_gpui_cef"
        elif "--type=renderer" in cmd:
            role = "renderer"
        elif "--type=gpu-process" in cmd:
            role = "gpu"
        elif "--type=utility" in cmd:
            role = "utility"
        else:
            role = "other"

        subtype = None
        for token in cmd.split():
            if token.startswith("--utility-sub-type="):
                subtype = token.split("=", 1)[1]
                break

        info = ru.get(str(pid))
        footprint_mib = round(info["footprint"] / 1048576.0, 3) if info else None
        kernel_check = query_kernel_sandbox(fn, pid)
        processes.append(
            {
                "pid": pid,
                "role": role,
                "utility_sub_type": subtype,
                "has_seatbelt_client_flag": "--seatbelt-client=" in cmd,
                "footprint_mib": footprint_mib,
                "kernel_sandbox_check": kernel_check,
            }
        )

    renderers = [p for p in processes if p["role"] == "renderer"]
    gpus = [p for p in processes if p["role"] == "gpu"]
    utilities = [p for p in processes if p["role"] == "utility"]

    all_renderers_seatbelt_and_unfiltered_denied = bool(renderers) and all(
        r["has_seatbelt_client_flag"]
        and r["kernel_sandbox_check"]["sandbox_active"]
        and r["kernel_sandbox_check"]["network_outbound_denied"]
        and r["kernel_sandbox_check"]["file_write_data_denied"]
        and r["kernel_sandbox_check"]["process_fork_denied"]
        for r in renderers
    )
    all_helpers_seatbelt_active = bool(renderers and gpus) and all(
        h["has_seatbelt_client_flag"] and h["kernel_sandbox_check"]["sandbox_active"]
        for h in (renderers + gpus + utilities)
    )

    return {
        "process_count": len(processes),
        "renderer_count": len(renderers),
        "gpu_count": len(gpus),
        "utility_count": len(utilities),
        "no_sandbox_flag_seen": no_sandbox_seen,
        "disable_gpu_sandbox_flag_seen": disable_gpu_sandbox_seen,
        "all_observed_renderers_seatbelt_active_and_unfiltered_denied": all_renderers_seatbelt_and_unfiltered_denied,
        "all_helpers_kernel_seatbelt_active": all_helpers_seatbelt_active,
        "processes": processes,
    }


def main():
    assert platform.machine() == "arm64", f"Expected macOS arm64, got {platform.machine()}"
    assert APP_BIN.is_file(), f"Missing Stage D CEF bundle binary: {APP_BIN}"
    sandbox_fn = load_sandbox_check()
    httpd, port = start_fixture_server()
    cdir = tempfile.mkdtemp(prefix="rb-stageh-renderer-")
    url = f"http://127.0.0.1:{port}/renderer-probe.html"

    cmd = [
        str(APP_BIN),
        "--use-mock-keychain",
        f"--cache-dir={cdir}",
        "--mode=chrome-style",
        url,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    runtime_cef_version = None
    chrome_runtime_style_seen = False
    js_probe = None
    expected_load_end_seen = False
    snapshot = None

    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < 20:
            r, _, _ = select.select([p.stdout], [], [], 0.25)
            if r:
                line = p.stdout.readline().strip()
                if not line:
                    if p.poll() is not None:
                        break
                    continue
                print(f"[stage-h] {line}", flush=True)
                if line.startswith("STAGE_D_CEF_VERSION "):
                    runtime_cef_version = line.split("STAGE_D_CEF_VERSION ", 1)[1]
                if "host_runtime_style=1(CHROME)" in line:
                    chrome_runtime_style_seen = True
                if line.startswith(f"STAGE_D_LOAD_END status=200 url={url}"):
                    expected_load_end_seen = True
                if "STAGE_H_RENDERER_JS_ALIVE " in line:
                    payload = line.split("STAGE_H_RENDERER_JS_ALIVE ", 1)[1]
                    js_probe = json.loads(payload)
            if expected_load_end_seen and js_probe is not None:
                time.sleep(0.5)
                snapshot = inspect_live_tree(sandbox_fn, p.pid)
                break
        if snapshot is None and p.poll() is None:
            snapshot = inspect_live_tree(sandbox_fn, p.pid)
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        httpd.shutdown()
        shutil.rmtree(cdir, ignore_errors=True)

    assert runtime_cef_version == "cef=158.0.7 chrome=158.0.8127.108", (
        f"Unexpected runtime CEF version: {runtime_cef_version}"
    )
    assert chrome_runtime_style_seen, "Did not observe host_runtime_style=1(CHROME)"
    assert expected_load_end_seen, f"Did not observe STAGE_D_LOAD_END status=200 url={url}"
    assert js_probe is not None and js_probe.get("computed") == 1240, f"Unexpected JS probe: {js_probe}"
    assert snapshot is not None, "Failed to inspect live CEF process tree"
    assert not snapshot["no_sandbox_flag_seen"], "--no-sandbox detected!"
    assert not snapshot["disable_gpu_sandbox_flag_seen"], "--disable-gpu-sandbox detected!"
    assert snapshot["renderer_count"] >= 1, "No active --type=renderer process observed!"
    assert snapshot["all_observed_renderers_seatbelt_active_and_unfiltered_denied"], (
        f"Observed renderer failed kernel sandbox_check: {snapshot}"
    )
    assert snapshot["all_helpers_kernel_seatbelt_active"], (
        f"Helper failed kernel Seatbelt check: {snapshot}"
    )

    result = {
        "stage": "Stage H — Live macOS ARM64 CEF 158 Observed Renderer Seatbelt Proof",
        "platform": platform.platform(),
        "machine": platform.machine(),
        "runtime_cef_version": runtime_cef_version,
        "chrome_runtime_style_verified": chrome_runtime_style_seen,
        "expected_http_200_load_end_verified": expected_load_end_seen,
        "browser_js_execution_computed": js_probe["computed"],
        "verification_method": "libSystem.B.dylib::sandbox_check(pid, operation, SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT)",
        "method_scope_note": (
            "sandbox_check(pid, NULL, 0) == 1 confirms Seatbelt is active on each observed PID. "
            "SANDBOX_FILTER_NONE operation queries check unfiltered policy defaults (not exhaustive "
            "per-path/per-destination proofs; e.g. NetworkService also reports network_outbound=1 "
            "unfiltered while permitting fine-grained network operations). Browser JS execution "
            "proves active page execution during sampling without attributing to a single renderer PID."
        ),
        "summary": {
            "process_count": snapshot["process_count"],
            "renderer_count": snapshot["renderer_count"],
            "gpu_count": snapshot["gpu_count"],
            "utility_count": snapshot["utility_count"],
            "no_sandbox_flag_seen": snapshot["no_sandbox_flag_seen"],
            "disable_gpu_sandbox_flag_seen": snapshot["disable_gpu_sandbox_flag_seen"],
            "all_observed_renderers_seatbelt_active_and_unfiltered_denied": snapshot[
                "all_observed_renderers_seatbelt_active_and_unfiltered_denied"
            ],
            "all_helpers_kernel_seatbelt_active": snapshot["all_helpers_kernel_seatbelt_active"],
        },
        "processes": [
            {k: v for k, v in proc.items() if k != "pid"} for proc in snapshot["processes"]
        ],
    }
    OUT_FILE.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"OK: wrote live kernel-verified renderer sandbox proof to {OUT_FILE}")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
