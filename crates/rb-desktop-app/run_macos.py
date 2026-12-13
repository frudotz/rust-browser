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
class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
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
            sys.exit(0)
    sys.exit(subprocess.call(command))
