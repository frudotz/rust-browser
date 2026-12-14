#!/usr/bin/env python3
"""Orchestrate the synthetic N3 blocking A/B (filter off vs filter on).

SYNTHETIC. This is a mechanism check only. It cannot support real-world
savings claims.

Every (rep, tabs) pair runs both arms through the SAME local enforcement proxy:

* ``off`` -> the proxy is started with ``--disable-filter``;
* ``on``  -> the same proxy starts with the frozen N3 list active.

The arm that runs first alternates with the repetition, each arm gets a fresh
browser profile, and each pair uses a fresh fixture server log + proxy stats
file. Raw records are appended as one JSON object per line in the schema
documented by ``adapt_n3.py``.

Usage::

    python3 benchmarks/n3_blocking/run_ab.py --reps 5
    python3 benchmarks/n3_blocking/run_ab.py --reps 2 --tabs 1,20

Missing proxy example (``crates/rb-net-proxy/examples/n3_proxy.rs``) is a hard
failure: the runner exits non-zero, names the hook and writes NO record. It
never fabricates blocking numbers.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
TAB_LADDER = (1, 5, 10, 20, 50, 100)
ARMS = ("off", "on")
LIST_REL = "benchmarks/n3_blocking/lists/frozen.txt"
PROXY_HOOK = "cargo run -p rb-net-proxy --example n3_proxy"
EXAMPLE_REL = "target/release/examples/n3_proxy"
READY_RE = re.compile(r"^N3_PROXY_READY (\d+)\s*$")
DEFAULT_BROWSER = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
BROWSER_MARKER = "n3-ab-"


class PreflightError(RuntimeError):
    """A prerequisite failed; exit non-zero without writing raw data."""

    exit_code = 2


class FailClosed(PreflightError):
    """The enforcement proxy hook is missing; blocking cannot be measured."""

    exit_code = 3


def arm_order(rep):
    """Repetitions alternate which arm goes first."""
    if isinstance(rep, bool) or not isinstance(rep, int) or rep < 1:
        raise ValueError("rep must be a positive integer")
    return ("off", "on") if rep % 2 else ("on", "off")


def parse_tabs(text):
    """Parse a comma-separated subset of the documented tab ladder."""
    tabs = []
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            n = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError("not an integer: %r" % part)
        if n not in TAB_LADDER:
            raise argparse.ArgumentTypeError(
                "tab count %d is not one of %s" % (n, TAB_LADDER)
            )
        if n not in tabs:
            tabs.append(n)
    if not tabs:
        raise argparse.ArgumentTypeError("no tab counts given")
    return sorted(tabs)


def free_port():
    """Reserve an ephemeral loopback port, then release it for the child."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def proxy_argv(proxy_port, fixture_port, stats_path, arm):
    """Exact proxy contract; the arm only toggles ``--disable-filter``."""
    if arm not in ARMS:
        raise ValueError("unknown arm: %r" % (arm,))
    argv = [
        "cargo",
        "run",
        "--release",
        "-p",
        "rb-net-proxy",
        "--example",
        "n3_proxy",
        "--",
        "--listen",
        "127.0.0.1:%d" % proxy_port,
        "--list",
        LIST_REL,
    ]
    if arm == "off":
        argv.append("--disable-filter")
    argv += [
        "--allow-loopback-upstream",
        "127.0.0.1:%d" % fixture_port,
        "--stats-file",
        str(stats_path),
    ]
    return argv


def check_output_path(path):
    """Never overwrite a previous raw file (archive it first)."""
    path = Path(path)
    if path.exists():
        raise PreflightError(
            "refusing to overwrite %s; move it aside first" % path
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def require_example(binary):
    """Fail closed with the named hook when the proxy example is missing."""
    binary = Path(binary)
    if not binary.is_file() or not os.access(str(binary), os.X_OK):
        raise FailClosed(
            "missing enforcement-proxy hook: build/run `%s` "
            "(expected binary %s); blocking cannot be measured"
            % (PROXY_HOOK, binary)
        )
    return binary


def assemble_record(arm, rep, n, driver, stats, log):
    """Combine driver, proxy stats and fixture log into one raw record."""
    if arm not in ARMS:
        raise ValueError("unknown arm: %r" % (arm,))
    for field in ("requests_total", "requests_blocked"):
        value = stats.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("proxy stats %s is invalid: %r" % (field, value))
    if stats["requests_blocked"] > stats["requests_total"]:
        raise ValueError("proxy stats say blocked > total")
    if not isinstance(driver.get("frames"), list):
        raise ValueError("driver frames missing")
    if not isinstance(driver.get("first_party_ok"), bool):
        raise ValueError("driver first_party_ok missing")
    if log.get("requests") is not None and log["requests"] != log.get("lines"):
        raise ValueError("fixture log line count mismatch")
    return {
        "arm": arm,
        "rep": rep,
        "n": n,
        "prefs": driver.get("prefs") or {},
        "a": driver.get("a") or {},
        "b": driver.get("b") or {},
        "frames": driver["frames"],
        "first_party_ok": driver["first_party_ok"],
        "requests_total": stats["requests_total"],
        "requests_blocked": stats["requests_blocked"],
        "bytes_transferred": log["bytes_transferred"],
        "load_ms": driver.get("load_ms", 0),
        "pressure": driver.get("pressure", 0),
    }


def read_stats(path):
    """Read the proxy stats snapshot (keys fixed by n3_proxy's snapshot())."""
    with open(path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    blocked = payload.get("requests_blocked", payload.get("blocked_adblock"))
    return {
        "requests_total": payload.get("requests_total"),
        "requests_blocked": blocked,
        "filter_enabled": payload.get("filter_enabled"),
        "list_sha256": payload.get("list_sha256"),
    }


def read_fixture_log(path):
    """Sum served bytes and count lines in the fixture request log."""
    total = 0
    lines = 0
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            total += int(entry.get("bytes", 0))
            lines += 1
    return {"bytes_transferred": total, "lines": lines, "requests": lines}


def _tail(path, limit=2000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()[-limit:]
    except OSError:
        return ""


def build_proxy():
    """Build the example once up front; fail closed if it is not there."""
    print("[run_ab] building %s" % PROXY_HOOK, flush=True)
    proc = subprocess.run(
        ["cargo", "build", "--release", "-p", "rb-net-proxy", "--example", "n3_proxy"],
        cwd=str(REPO),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    binary = REPO / EXAMPLE_REL
    if proc.returncode != 0 or not binary.is_file():
        detail = (proc.stdout or "").strip().splitlines()[-5:]
        raise FailClosed(
            "missing enforcement-proxy hook: `%s` did not produce %s\n%s"
            % (PROXY_HOOK, binary, "\n".join(detail))
        )
    return binary


def verify_manifest():
    proc = subprocess.run(
        [sys.executable, str(HERE / "verify_manifest.py")],
        cwd=str(REPO),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise PreflightError(
            "manifest verification failed:\n%s" % proc.stdout.strip()
        )


def kill_leftover_browsers(marker=BROWSER_MARKER):
    """Remove browsers left behind by an earlier crashed run."""
    if not marker:
        return
    subprocess.run(
        ["pkill", "-f", "--", marker],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def start_fixture(log_path):
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "server.py"), "--log", str(log_path), "--port", "0"],
        cwd=str(REPO),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            raise PreflightError(
                "fixture server exited early:\n%s" % (proc.stderr.read() or "")
            )
        line = proc.stdout.readline()
        if line:
            info = json.loads(line)
            return proc, int(info["url"].rsplit(":", 1)[1].split("/")[0])
    proc.kill()
    raise PreflightError("fixture server did not report its port")


def start_proxy(argv, timeout=120):
    proc = subprocess.Popen(
        argv,
        cwd=str(REPO),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise FailClosed(
                "enforcement proxy exited before ready:\n%s" % (proc.stderr.read() or "")
            )
        line = proc.stdout.readline()
        if not line:
            time.sleep(0.05)
            continue
        match = READY_RE.match(line)
        if match:
            return proc, int(match.group(1))
    proc.terminate()
    raise FailClosed(
        "enforcement proxy did not print N3_PROXY_READY within %ss (%s)"
        % (timeout, PROXY_HOOK)
    )


def stop(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_arm(arm, rep, n, browser):
    """Run one arm: fixture -> proxy -> driver -> stats/log -> record."""
    run_dir = Path(tempfile.mkdtemp(prefix=BROWSER_MARKER))
    log_path = run_dir / "requests.jsonl"
    stats_path = run_dir / "proxy-stats.json"
    fixture = proxy = None
    ok = False
    try:
        kill_leftover_browsers()
        fixture, fixture_port = start_fixture(log_path)
        proxy_port = free_port()
        proxy, _ = start_proxy(
            proxy_argv(proxy_port, fixture_port, stats_path, arm)
        )
        env = dict(os.environ)
        env.update(
            {
                "N3_BROWSER": browser,
                "N3_PROXY_SERVER": "127.0.0.1:%d" % proxy_port,
                "N3_FIXTURE_PORT": str(fixture_port),
                "N3_USER_DATA_DIR": str(run_dir / "profile"),
            }
        )
        (run_dir / "profile").mkdir()
        proc = subprocess.run(
            ["node", str(HERE / "driver_n3.mjs"), "--tabs", str(n)],
            cwd=str(REPO),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=900,
        )
        if proc.returncode != 0:
            raise PreflightError(
                "driver failed (arm=%s rep=%d tabs=%d):\n%s"
                % (arm, rep, n, proc.stderr[-2000:])
            )
        driver = json.loads(proc.stdout.strip().splitlines()[-1])
        if not driver.get("first_party_ok"):
            raise PreflightError("first-party DOM check failed; refusing record")
        if not (driver.get("pressure") or 0) >= 20:
            raise PreflightError(
                "memory pressure gate failed: %r" % driver.get("pressure")
            )
        record = assemble_record(
            arm, rep, n, driver, read_stats(stats_path), read_fixture_log(log_path)
        )
        ok = True
        return record
    except Exception:
        print("[run_ab] artifacts kept at %s" % run_dir, file=sys.stderr, flush=True)
        raise
    finally:
        stop(proxy)
        stop(fixture)
        kill_leftover_browsers(str(run_dir))
        if ok:
            shutil.rmtree(str(run_dir), ignore_errors=True)


def preflight(args):
    verify_manifest()
    if not Path(args.browser_bin).is_file():
        raise PreflightError(
            "browser binary not found: %s (set --browser-bin or TEST_BROWSER)"
            % args.browser_bin
        )
    if shutil.which("node") is None:
        raise PreflightError("node is required for driver_n3.mjs")
    if shutil.which("memory_pressure") is None:
        raise PreflightError("memory_pressure is required for the pressure gate")
    raw = check_output_path(args.raw)
    binary = build_proxy()
    return raw, binary


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Synthetic N3 blocking A/B (mechanism check only)."
    )
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--tabs", type=parse_tabs, default=list(TAB_LADDER))
    parser.add_argument(
        "--raw", default=str(HERE / "raw" / "n3-raw.jsonl"),
        help="raw JSONL destination; must not already exist",
    )
    parser.add_argument(
        "--browser-bin",
        default=os.environ.get("TEST_BROWSER", DEFAULT_BROWSER),
    )
    args = parser.parse_args(argv)
    if args.reps < 1:
        parser.error("--reps must be >= 1")

    try:
        raw, binary = preflight(args)
        require_example(binary)
    except PreflightError as exc:
        print("[run_ab] %s" % exc, file=sys.stderr, flush=True)
        return exc.exit_code

    written = 0
    try:
        with open(raw, "w", encoding="utf-8") as out:
            for rep in range(1, args.reps + 1):
                for n in args.tabs:
                    for arm in arm_order(rep):
                        print(
                            "[run_ab] rep %d/%d tabs %d arm %s"
                            % (rep, args.reps, n, arm),
                            flush=True,
                        )
                        record = run_arm(arm, rep, n, args.browser_bin)
                        out.write(json.dumps(record, sort_keys=True) + "\n")
                        out.flush()
                        written += 1
    except PreflightError as exc:
        print("[run_ab] %s" % exc, file=sys.stderr, flush=True)
        return exc.exit_code
    print("[run_ab] wrote %d records to %s" % (written, raw), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
