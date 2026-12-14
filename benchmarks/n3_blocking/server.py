#!/usr/bin/env python3
"""Deterministic loopback-only fixture server for N3 bundling tests.

Serves one synthetic first-party page (``publisher.test``) that references
ad/tracker-like subresources on three fake hosts. Browsers are expected to map
those hosts to 127.0.0.1 with ``--host-resolver-rules``; this server routes on
the ``Host`` header, so no DNS or external network is involved.

Every request is appended as one JSON line to the log file:

    {"ts": <epoch seconds>, "host": ..., "path": ..., "status": ..., "bytes": ...}

Resource sizes come from ``manifest.json`` and bytes are derived deterministically
from the manifest seed plus host/path, so two runs serve identical bodies.

This is a SYNTHETIC mechanism fixture. It cannot support real-world savings
claims.

Usage:
    python3 benchmarks/n3_blocking/server.py --log /tmp/n3.jsonl
"""
import argparse
import hashlib
import http.server
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST_PATH = os.path.join(HERE, "manifest.json")

CONTENT_TYPES = {
    "script": "application/javascript; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "image": "image/png",
    "iframe": "text/html; charset=utf-8",
    "xhr": "application/json; charset=utf-8",
}

PREFIXES = {
    "script": "/* n3 synthetic fixture ",
    "css": "/* n3 synthetic fixture ",
    "image": "\x89PNG\r\n\x1a\n",
    "iframe": "<!doctype html><meta charset=utf-8><title>n3 fixture frame</title>",
    "xhr": '{"fixture":"n3-synthetic","payload":"',
}


def load_manifest(path=MANIFEST_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def deterministic_bytes(seed, host, path, size, kind="xhr"):
    """Return exactly ``size`` bytes, stable across processes and runs."""
    prefix = PREFIXES.get(kind, "").encode("utf-8")
    chunks = []
    have = 0
    counter = 0
    while have < size:
        digest = hashlib.sha256(
            ("%s|%s|%s|%d" % (seed, host, path, counter)).encode("utf-8")
        ).hexdigest().encode("ascii")
        chunks.append(digest)
        have += len(digest)
        counter += 1
    body = prefix + b"".join(chunks)
    return body[:size]


def normalize_host(header):
    host = (header or "").strip().lower()
    if host.startswith("["):
        host = host.split("]")[0] + "]"
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    return host


def resource_index(manifest):
    return {(r["host"].lower(), r["path"]): r for r in manifest["resources"]}


def render_publisher_page(manifest, tab):
    """First-party page: 200 <li> rows, DOM marker, and all fake resources."""
    page = manifest["page"]
    hosts = manifest["hosts"]
    items = "\n".join(
        '<li data-i="%d">Kay&#305;t %d</li>' % (i, i) for i in range(page["list_items"])
    )
    head = [
        '<!doctype html><meta charset=utf-8>',
        "<title>N3 synthetic publisher tab %d</title>" % tab,
        '<link rel="stylesheet" href="http://%s/style.css">' % hosts["first_party"],
    ]
    body = [
        '<p id="%s">%d</p>' % (page["marker_id"], tab),
        "<ul>",
        items,
        "</ul>",
        '<script src="http://%s/app.js"></script>' % hosts["first_party"],
        '<img src="http://%s/logo.png" alt="first-party logo">' % hosts["first_party"],
    ]
    fetches = []
    for res in manifest["resources"]:
        host = res["host"]
        url = "http://%s%s" % (host, res["path"])
        if res["party"] == "first":
            continue
        if res["kind"] == "script":
            body.append('<script src="%s"></script>' % url)
        elif res["kind"] == "image":
            body.append('<img src="%s" alt="third-party">' % url)
        elif res["kind"] == "iframe":
            body.append('<iframe src="%s" width="8" height="8"></iframe>' % url)
        elif res["kind"] == "xhr":
            fetches.append(
                'fetch("%s?tab=%d&t=%d",{cache:"no-store"});' % (url, tab, len(fetches))
            )
    if fetches:
        body.append("<script>")
        body.extend(fetches)
        body.append("</script>")
    return ("\n".join(head + body) + "\n").encode("utf-8")


class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "n3-synthetic-fixture/1"

    def log_message(self, fmt, *args):  # keep stderr quiet; JSONL is the log
        pass

    def _log(self, host, path, status, size):
        record = {
            "ts": round(time.time(), 6),
            "host": host,
            "path": path,
            "status": status,
            "bytes": size,
        }
        with open(self.server.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def _respond(self, send_body):
        manifest = self.server.manifest
        host = normalize_host(self.headers.get("Host"))
        raw_path = self.path
        split = raw_path.split("?", 1)
        path, query = split[0], (split[1] if len(split) > 1 else "")
        tab = 0
        if query:
            for part in query.split("&"):
                if part.startswith("tab="):
                    try:
                        tab = int(part[4:])
                    except ValueError:
                        tab = 0
        status, body, ctype = 404, b"not found\n", "text/plain; charset=utf-8"

        first = manifest["hosts"]["first_party"].lower()
        if host == first and path == manifest["page"]["path"]:
            status, ctype = 200, "text/html; charset=utf-8"
            body = render_publisher_page(manifest, tab)
        else:
            res = self.server.index.get((host, path))
            if res is not None:
                status = 200
                ctype = CONTENT_TYPES.get(res["kind"], "application/octet-stream")
                body = deterministic_bytes(
                    self.server.seed, host, path, int(res["size"]), res["kind"]
                )

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-N3-Synthetic", "1")
        self.end_headers()
        if send_body and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
        self._log(host, path, status, len(body))

    def do_GET(self):
        self._respond(True)

    def do_HEAD(self):
        self._respond(False)


def serve(log_path, port=0, manifest_path=MANIFEST_PATH):
    """Create (but do not start) a loopback-only server bound to 127.0.0.1."""
    log_dir = os.path.dirname(os.path.abspath(log_path))
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    open(log_path, "a", encoding="utf-8").close()
    manifest = load_manifest(manifest_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Fixture)
    server.daemon_threads = True
    server.manifest = manifest
    server.index = resource_index(manifest)
    server.seed = manifest["seed"]
    server.log_path = os.path.abspath(log_path)
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", default=os.path.join(HERE, "requests.jsonl"))
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    server = serve(args.log, args.port)
    info = {
        "url": "http://%s:%d/" % server.server_address[:2],
        "log": server.log_path,
        "first_party": server.manifest["hosts"]["first_party"],
    }
    print(json.dumps(info), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
