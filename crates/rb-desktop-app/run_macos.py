"""Build a development bundle with CEF 158 Seatbelt helpers and run the GPUI shell."""
import http.server
import threading
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
os.chdir(root)
sys.path.insert(0, str(root / "poc/stage-d-chrome-style"))
from run_stage_d_proof import package_bundle

sdk = Path(os.environ.get("CEF_ROOT", root / ".cache/cef-158.0.7")).resolve()
target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
subprocess.run(["cargo", "build", "--locked", "-p", "rb-desktop-app", "--features", "gpui-window"],
               env=dict(os.environ, CEF_ROOT=str(sdk), CARGO_TARGET_DIR=str(target)), check=True)
# Paired loopback probe. HTTP 200 deliberately rejects the WS upgrade.
probe = os.environ.get("RB_FILTER_SMOKE")
hits = set()


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hits.add(self.path)
        self.send_response(200)
        if probe and self.path == "/":
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""<script src="/rb-ad.js"></script>
                <script>
                const socket = new WebSocket("ws://" + location.host + "/rb-ws");
                socket.onclose = async () => {
                    await fetch("/rb-control");
                    document.title = "L1 fixture";
                };
                </script>""")
            return
        if probe and self.path.startswith("/rb-"):
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            return
        download = self.path == "/download"
        if download:
            self.send_header("Content-Disposition", "attachment; filename=fixture.txt")
        self.send_header("Content-Type", "text/plain" if download else "text/html")
        self.end_headers()
        self.wfile.write(b"fixture" if download else b"<title>L1 fixture</title>")


with tempfile.TemporaryDirectory(prefix="rb-bundle-") as tmp:
    app = Path(tmp) / "RustBrowser.app"
    package_bundle(target / "debug/rb-desktop-app", app, sdk, "RustBrowser", "org.rustbrowser.desktop")
    command = [app / "Contents/MacOS/RustBrowser", *sys.argv[1:]]
    if "--native-smoke" in sys.argv:
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            env = dict(os.environ, RB_FIXTURE_PORT=str(server.server_port))
            if probe:
                env.pop("RB_CEF_FILTER_LIST", None)
                if probe == "on":
                    rules = Path(tmp) / "fixture.txt"
                    rules.write_text("/rb-ad.js$script\n/rb-ws$websocket\n")
                    env["RB_CEF_FILTER_LIST"] = str(rules)
            result = subprocess.run(
                command, env=env, timeout=45, capture_output=True, text=True
            )
            sys.stdout.write(result.stdout)
            sys.stderr.write(result.stderr)
            if result.returncode:
                sys.exit(result.returncode)
            if "RB_CLEAN_SHUTDOWN" not in result.stdout:
                print("Native smoke exited without RB_CLEAN_SHUTDOWN", file=sys.stderr)
                sys.exit(1)
            if probe:
                print("RB_FILTER_SMOKE", probe, sorted(hits))
                if "/rb-control" not in hits or ("/rb-ad.js" in hits) != (probe != "on"):
                    sys.exit("Unexpected script or control coverage")
                if probe == "off" and "/rb-ws" not in hits:
                    sys.exit("Missing baseline WebSocket handshake")
            sys.exit(0)
    sys.exit(subprocess.call(command))
