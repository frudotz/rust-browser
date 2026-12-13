#!/usr/bin/env python3
"""Paired kernel or live CEF renderer observations. Use only trusted CEF builds."""
import argparse
import http.server
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
HOST = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}.get(platform.system())
PINS = json.loads((ROOT / "pins.json").read_text())
CEF = PINS["cef_version"].split("+")[0]
CHROME = PINS["chromium_cef_version"]


class ProbeError(Exception):
    """A static, path-free diagnostic suitable for the evidence file."""


def require(condition, reason):
    if not condition:
        raise ProbeError(reason)


def cli(*args):
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    exe = target / "debug" / ("rb-cli.exe" if HOST == "windows" else "rb-cli")
    require(exe.is_file(), "build rb-cli with cargo build -p rb-cli")
    result = subprocess.run(
        [exe, "verify-renderer-sandbox", "--json", *args],
        capture_output=True, timeout=30, check=False,
    )
    data = json.loads(result.stdout)
    if "--identity-only" in args:
        pid_index = args.index("--pid") + 1
        pid = int(args[pid_index])
        require(result.returncode == 0 and data.get("platform") == HOST
                and data.get("pid") == pid and type(data.get("start_time")) is int
                and data["start_time"] > 0, "process identity unavailable")
        return data
    require(data.get("platform") == HOST and result.returncode in (0, 1),
            "kernel inspection failed or unsupported")
    require(data.get("sandbox_verified") is (result.returncode == 0),
            "inconsistent verifier result")
    return data


def process_identity(pid):
    return cli("--identity-only", "--pid", str(pid))["start_time"]


def output(command):
    return subprocess.check_output(command, timeout=15, stderr=subprocess.DEVNULL,
                                   encoding="utf-8", errors="replace")


def powershell(script):
    return output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                   "$ErrorActionPreference='Stop'; [Console]::OutputEncoding="
                   "[System.Text.UTF8Encoding]::new(); " + script])


def process_tree(root):
    children, commands = {}, {}
    if HOST == "windows":
        rows = json.loads(powershell(
            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,"
            "CommandLine | ConvertTo-Json -Compress"))
        for row in rows:
            pid = row["ProcessId"]
            commands[pid] = row["CommandLine"]
            children.setdefault(row["ParentProcessId"], []).append(pid)
    else:
        for line in output(["ps", "-axww", "-o", "pid=,ppid=,command="]).splitlines():
            parts = line.split(None, 2)
            if len(parts) >= 2:
                pid = int(parts[0])
                commands[pid] = parts[2] if len(parts) == 3 else None
                children.setdefault(int(parts[1]), []).append(pid)
    tree, identities, pending = {}, {}, [root]
    while pending:
        pid = pending.pop()
        require(commands.get(pid) and pid not in tree, "incomplete process tree")
        tree[pid] = commands[pid].split()
        if pid == root or "--type=renderer" in tree[pid]:
            identities[pid] = process_identity(pid)
        pending.extend(children.get(pid, []))
    return tree, identities


def cef_library(pid):
    if HOST == "macos":
        names = output(["lsof", "-a", "-p", str(pid), "-d", "txt", "-Fn"])
        files = [line[1:] for line in names.splitlines() if line.startswith("n")]
        expected = "Chromium Embedded Framework"
    elif HOST == "linux":
        maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
        files = [line.split(None, 5)[5] for line in maps
                 if "x" in line.split()[1] and len(line.split(None, 5)) == 6]
        expected = "libcef.so"
    else:
        files = powershell(f"(Get-Process -Id {pid}).Modules.FileName").splitlines()
        expected = "libcef.dll"
    matches = {Path(f).resolve() for f in files if Path(f).name.lower() == expected.lower()}
    require(len(matches) == 1, "missing or ambiguous mapped CEF library")
    return matches.pop()


def verify_version(library):
    # Load only the supplied build's mapped library, isolated from the harness.
    version = output([sys.executable, "-c",
                      "import ctypes,sys; v=ctypes.CDLL(sys.argv[1]).cef_version_info; "
                      "print('.'.join(str(v(i)) for i in (0,1,2,4,5,6,7)))", library])
    require(version.strip() == f"{CEF}.{CHROME}", "unexpected CEF or Chromium version")


def fixture():
    alive = threading.Event()
    nonce = secrets.token_hex(16)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/" + nonce:
                body = (f"<script>fetch('/{nonce}/'+Array.from({{length:16}},"
                        "(_,i)=>i*i).reduce((a,b)=>a+b,0))</script>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == f"/{nonce}/1240":
                self.send_response(204)
                self.end_headers()
                alive.set()
            else:
                self.send_error(404)

    server = QuietThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, alive, f"http://127.0.0.1:{server.server_port}/{nonce}"


class QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


def inspect_tree(browser, binary, negative):
    tree, identities = process_tree(browser.pid)
    pids = sorted(pid for pid, args in tree.items()
                  if pid != browser.pid and "--type=renderer" in args)
    require(pids, "no live renderer descendants")
    require(set(identities) == {browser.pid, *pids}
            and process_tree(browser.pid) == (tree, identities),
            "process tree changed during discovery")
    if not negative:
        require(not any(token.split("=")[0] in {"--no-sandbox", "--disable-gpu-sandbox"}
                        for args in tree.values() for token in args),
                "sandbox disabled on positive run")
    require(process_identity(browser.pid) == identities[browser.pid],
            "browser process identity changed")
    library = cef_library(browser.pid)
    require(process_identity(browser.pid) == identities[browser.pid],
            "browser process identity changed during module inspection")
    require(library.is_relative_to(binary.parent.parent if HOST == "macos" else binary.parent),
            "CEF library outside supplied distribution")
    verify_version(library)
    require(process_identity(browser.pid) == identities[browser.pid],
            "browser process identity changed during module verification")
    renderers = []
    for pid in pids:
        start_time = identities[pid]
        require(process_identity(pid) == start_time, "renderer process identity changed")
        require(("--no-sandbox" in tree[pid]) == negative, "unexpected renderer flags")
        require(cef_library(pid) == library, "renderer library mismatch")
        require(process_identity(pid) == start_time,
                "renderer process identity changed during module inspection")
        image = binary
        if HOST == "macos":
            name = binary.name + " Helper (Renderer)"
            image = binary.parent.parent / "Frameworks" / (name + ".app") / "Contents/MacOS" / name
        args = ["--pid", str(pid), "--executable", str(image)]
        if HOST == "linux":
            args.extend(["--parent-pid", str(browser.pid)])
        args.extend(["--start-time", str(start_time)])
        data = cli(*args)
        obs = data["observation"]
        require(obs["pid"] == pid and obs["start_time"] == start_time, "process identity mismatch")
        require(process_identity(pid) == start_time,
                "renderer process identity changed during kernel inspection")
        if negative:
            require(data["sandbox_verified"] is False and data.get("rejection_reason"),
                    "unsandboxed renderer passed verification")
            if HOST == "macos":
                require(obs["seatbelt_profile_applied"] is False, "Seatbelt remained active")
            if HOST == "linux":
                status = obs["status"]
                require(status["seccomp"] == 0 or (status["seccomp"] in (1, 2)
                        and status["no_new_privs"] is False),
                        "expected a control without the seccomp or NoNewPrivs restriction")
            if HOST == "windows":
                require(obs["integrity_rid"] >= 0x2000, "expected Medium or higher control")
            obs["rejection_reason"] = data["rejection_reason"]
        else:
            require(data["sandbox_verified"] is True, "renderer failed kernel policy")
            if HOST == "linux":
                ns = obs["different_namespaces"]
                require(ns["pid"] and ns["net"], "missing PID or network isolation")
            if HOST == "windows":
                require(obs["integrity_rid"] <= 0x1000 and obs["integrity_restricted"] is True
                        and obs["token_restricted_or_app_container"] is True
                        and (obs["app_container"] or obs["restricted_token"]),
                        "missing Windows integrity or token restriction")
            if HOST == "macos":
                require(any(t.startswith("--seatbelt-client=") for t in tree[pid]),
                        "missing Seatbelt client")
        renderers.append(obs)
    after, after_identities = process_tree(browser.pid)
    require(pids == sorted(pid for pid, args in after.items() if "--type=renderer" in args)
            and all(tree[pid] == after[pid] for pid in pids)
            and after_identities == identities
            and browser.poll() is None,
            "renderer tree changed during sampling")
    return {"browser_pid": browser.pid, "browser_start_time": identities[browser.pid],
            "no_sandbox": negative, "renderers": renderers,
            "cef_module_verified": True, "fixture_js_executed": True}


def run_cef(binary, negative):
    with tempfile.TemporaryDirectory(prefix="rb-l3-") as cache:
        server, alive, url = fixture()
        command = [binary, "--use-mock-keychain", "--disable-background-networking",
                   "--no-first-run", f"--cache-dir={cache}", f"--user-data-dir={cache}"]
        if negative:
            command.append("--no-sandbox")
        command.extend(["--mode=chrome-style", f"--url={url}", url])
        try:
            browser = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 25
                while not alive.wait(0.1):
                    require(browser.poll() is None and time.monotonic() < deadline,
                            "CEF did not execute local fixture")
                time.sleep(0.5)
                return inspect_tree(browser, binary, negative)
            finally:
                if browser.poll() is None:
                    browser.terminate()
                    try:
                        browser.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        browser.kill()
                        browser.wait(timeout=5)
        finally:
            server.shutdown()
            server.server_close()


def verify(args):
    require(HOST and args.platform in ("auto", HOST), "platform does not match this host")
    if args.mode == "kernel-self-test":
        data = cli("--self-test")
        require(data["scope"] == "KernelHarnessOnly" and data["sandbox_verified"] is True
                and data["negative_control_detected"] is True, "kernel controls failed")
        if HOST == "linux":
            require(data["positive"]["socket_denied"] is True
                    and data["negative"]["socket_denied"] is False,
                    "missing paired socket control")
        return data
    default = ROOT / ".cache/StageDChromeStyle.app/Contents/MacOS/StageDChromeStyle"
    binary = (args.cef_binary or default).resolve()
    require(binary.is_file(), "supply a trusted CEF host executable with --cef-binary")
    positive = run_cef(binary, False)
    negative = run_cef(binary, True)
    pids = [pid for run in (positive, negative)
            for pid in [run["browser_pid"], *(r["pid"] for r in run["renderers"])]]
    require(len(pids) == len(set(pids)), "PID reuse across runs")
    evidence = {"scope": "LiveCefRenderer", "platform": HOST, "cef_version": CEF,
                "chromium_version": CHROME, "renderer_pid": positive["renderers"][0]["pid"],
                "sandbox_verified": True, "negative_control_detected": True,
                "positive": positive, "negative": negative}
    if HOST == "macos":
        evidence["seatbelt_profile_applied"] = all(
            r["seatbelt_profile_applied"] for r in positive["renderers"])
    return evidence


def main():
    parser = RedactedArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=["auto", "linux", "windows", "macos"], default="auto")
    parser.add_argument("--mode", choices=["cef", "kernel-self-test"], default="cef")
    parser.add_argument("--cef-binary", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = verify(args)
    except (ProbeError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        result = {"platform": HOST, "sandbox_verified": False, "negative_control_detected": False,
                  "error": str(exc) if isinstance(exc, ProbeError) else "inspection failed"}
    payload = json.dumps(result, indent=2) + "\n"
    if args.output:
        try:
            args.output.write_text(payload, encoding="utf-8")
        except OSError:
            print("cannot write evidence file", file=sys.stderr)
            return 1
    print(payload, end="")
    return int("error" in result)


class RedactedArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print("error: invalid command line arguments", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    sys.exit(main())
