"""Deterministic loopback attachment, paced against a monotonic clock."""
import hashlib
import http.server
import time


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/download":
            self.send_error(404)
            return
        body = self.server.body
        self.send_response(200)
        self.send_header("Content-Disposition", "attachment; filename=fixture.txt")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-SHA256", self.server.digest)
        self.end_headers()
        start = time.monotonic()
        for i in range(0, len(body), 16384):
            time.sleep(max(0, start + i / self.server.rate - time.monotonic()))
            try:
                self.wfile.write(body[i:i + 16384])
            except OSError as error:
                self.server.error = repr(error)
                return
            self.server.sent = min(i + 16384, len(body))


def serve(size, rate):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.body = (b"0123456789abcdef" * ((size + 15) // 16))[:size]
    server.digest = hashlib.sha256(server.body).hexdigest()
    server.rate = rate
    return server
