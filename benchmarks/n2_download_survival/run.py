"""Run one fresh native smoke process per download."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time

from server import serve

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "poc/stage-d-chrome-style"))
from run_stage_d_proof import package_bundle

MODES = ("active", "start", "sibling")


def digest(path):
    if path.is_file() and not path.is_symlink():
        return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect_files(log, row):
    staging = Path(re.search(r"^RB_STAGING (.+)$", log, re.M)[1])
    dest = Path(re.search(r"^RB_DEST (.+)$", log, re.M)[1])
    owner, item = re.search(r"^RB_ITEM (\d+) (\d+)$", log, re.M).groups()
    target, received = re.search(r"^RB_CLOSE (\d+) (\d+)$", log, re.M).groups()
    closed, remaining = re.search(r"^RB_CLOSED (\d+) (\d+)$", log, re.M).groups()
    saved = dest / "fixture.txt"
    row.update(owner=owner, target=target, received=int(received),
               close_valid=(closed == target and remaining == "1"
                            and (target == owner) == (row["variant"] != "sibling")
                            and (int(received) > 0) == (row["variant"] != "start")),
               staged_sha256=digest(staging / item), saved_sha256=digest(saved),
               leftovers=sorted("stage/" + p.name for p in staging.iterdir())
               + sorted("dest/" + p.name for p in dest.glob("*") if p != saved))
    if row["saved_sha256"]:
        row["quarantine"] = subprocess.check_output(
            ["/usr/bin/xattr", "-p", "com.apple.quarantine", saved], text=True
        ).rstrip("\n")


def trial(binary, mode, args):
    row = dict(variant=mode, size=args.size, rate=args.rate, survived=False)
    with serve(args.size, args.rate) as server, tempfile.TemporaryDirectory() as tmp:
        server.sent = 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        ack = Path(tmp) / "checked"
        log = Path(tmp) / "output"
        env = dict(os.environ, RB_SURVIVAL=mode, RB_INSPECTED=str(ack),
                   RB_FIXTURE_PORT=str(server.server_port))
        row["expected"] = server.digest
        with log.open("w") as out, subprocess.Popen(
            [binary, "--native-smoke"], env=env, stdout=out, stderr=subprocess.STDOUT
        ) as proc:
            try:
                deadline = time.monotonic() + 20
                while "RB_CLOSED " not in log.read_text(errors="replace"):
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("missing RB_CLOSED")
                    time.sleep(.05)
                row["sent_at_close_observed"] = server.sent
                time.sleep(args.size / args.rate + 2)
                row["sent"] = server.sent
                if hasattr(server, "error"):
                    row["server_error"] = server.error
                inspect_files(log.read_text(errors="replace"), row)
            except Exception as error:
                row["error"] = repr(error)
            finally:
                ack.touch()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired as error:
                    row["shutdown_error"] = str(error)
                    proc.kill()
                server.shutdown()
        output = log.read_text(errors="replace")
        row.update(exit=proc.returncode, clean="RB_CLEAN_SHUTDOWN" in output,
                   notice="RB_NOTICES 1\n" in output)
        row["survived"] = bool(
            row.get("close_valid") and row["sent_at_close_observed"] < args.size
            and row["sent"] == args.size and row["saved_sha256"] == server.digest
            and not row["leftovers"] and row["clean"] and row["notice"]
            and proc.returncode == 0
            and re.fullmatch(r"0083;[0-9a-f]{8,};RustBrowser;", row.get("quarantine", "")))
        if not row["survived"]:
            row["output"] = output
            print(output, file=sys.stderr)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", "--runs", type=int, default=10)
    parser.add_argument("--size", type=int, default=5242880)
    parser.add_argument("--rate", type=int, default=524288)
    args = parser.parse_args()
    if min(args.runs, args.rate, args.size) <= 0 or args.size > 64 * 1024**2:
        parser.error("positive arguments required, 64 MiB maximum")
    os.chdir(ROOT)
    sdk = Path(os.environ.get("CEF_ROOT", ROOT / ".cache/cef-158.0.7")).resolve()
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    subprocess.run(["cargo", "build", "--locked", "-p", "rb-desktop-app",
                    "--features", "download-survival"], check=True,
                   env=dict(os.environ, CARGO_BUILD_JOBS="4", CEF_ROOT=str(sdk)))
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        app = Path(tmp) / "RustBrowser.app"
        package_bundle(target / "debug/rb-desktop-app", app, sdk,
                       "RustBrowser", "org.rustbrowser.desktop")
        with (HERE / "results.jsonl").open("w") as results:
            for i in range(args.runs):
                for mode in MODES:
                    row = trial(app / "Contents/MacOS/RustBrowser", mode, args)
                    row["run"] = i + 1
                    rows.append(row)
                    print(json.dumps(row), file=results, flush=True)
                    print("RB_RESULT", json.dumps(row), flush=True)
    lines = ["variant  survived  rate"]
    for mode in MODES:
        count = sum(r["survived"] for r in rows if r["variant"] == mode)
        lines.append(f"{mode:8} {count}/{args.runs}     {count/args.runs:.1%}")
    summary = "\n".join(lines) + "\n"
    (HERE / "summary.txt").write_text(summary)
    print(summary)
    return int(any(not r["survived"] for r in rows))


if __name__ == "__main__":
    sys.exit(main())
