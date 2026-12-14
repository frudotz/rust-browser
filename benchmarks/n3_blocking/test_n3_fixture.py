#!/usr/bin/env python3
"""Unit tests for the N3 synthetic blocking fixture.

Run with: python3 benchmarks/n3_blocking/test_n3_fixture.py
"""
import hashlib
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import server  # noqa: E402
import verify_manifest  # noqa: E402

ADS = "ads.example-ads.test"
TRACK = "track.example-metrics.test"
CDN = "cdn.example-adnet.test"
FIRST = "publisher.test"


class FixtureServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="n3-fixture-")
        cls.log = os.path.join(cls.tmp, "requests.jsonl")
        cls.manifest = server.load_manifest()
        cls.server = server.serve(cls.log)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(5)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def request(self, host, path, method="GET"):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        try:
            conn.request(method, path, headers={"Host": host})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def log_records(self):
        with open(self.log, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # -- determinism ---------------------------------------------------
    def test_deterministic_bytes_same_twice(self):
        for res in self.manifest["resources"]:
            first = server.deterministic_bytes(
                self.manifest["seed"], res["host"], res["path"], res["size"], res["kind"]
            )
            second = server.deterministic_bytes(
                self.manifest["seed"], res["host"], res["path"], res["size"], res["kind"]
            )
            self.assertEqual(first, second, res["path"])
            self.assertEqual(len(first), res["size"], res["path"])

    def test_deterministic_bytes_differ_by_resource(self):
        a = server.deterministic_bytes("seed", ADS, "/a", 64, "xhr")
        b = server.deterministic_bytes("seed", ADS, "/b", 64, "xhr")
        self.assertNotEqual(a, b)

    def test_served_bodies_are_byte_identical_across_requests(self):
        for res in self.manifest["resources"]:
            host, path = res["host"], res["path"]
            status1, body1 = self.request(host, path)
            status2, body2 = self.request(host, path)
            self.assertEqual((status1, status2), (200, 200), path)
            self.assertEqual(hashlib.sha256(body1).hexdigest(),
                             hashlib.sha256(body2).hexdigest(), path)

    # -- host routing --------------------------------------------------
    def test_host_routing_first_party_page(self):
        status, body = self.request(FIRST, "/publisher.html?tab=7")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn('<p id="doc">7</p>', text)
        self.assertEqual(text.count("<li "), 200)

    def test_host_routing_fake_hosts(self):
        status, body = self.request(ADS, "/ads/sky.png")
        self.assertEqual(status, 200)
        self.assertEqual(len(body), 65536)
        status, body = self.request(TRACK, "/collect")
        self.assertEqual(status, 200)
        self.assertEqual(len(body), 512)
        status, _ = self.request(CDN, "/frame.html")
        self.assertEqual(status, 200)

    def test_host_header_with_port_is_normalized(self):
        status, _ = self.request(ADS + ":%d" % self.server.server_address[1], "/ads/banner.js")
        self.assertEqual(status, 200)

    def test_unknown_host_and_path_are_404(self):
        status, _ = self.request("unknown.example.test", "/publisher.html")
        self.assertEqual(status, 404)
        status, _ = self.request(FIRST, "/missing.js")
        self.assertEqual(status, 404)

    # -- list contents -------------------------------------------------
    def test_first_party_never_in_frozen_list(self):
        with open(os.path.join(HERE, "lists", "frozen.txt"), encoding="utf-8") as fh:
            rules = [line.strip() for line in fh
                     if line.strip() and not line.strip().startswith("!")]
        self.assertTrue(rules)
        self.assertFalse(any(FIRST in rule for rule in rules), rules)
        self.assertNotIn(FIRST, "\n".join(rules))
        for host in (ADS, TRACK, CDN):
            self.assertIn("||%s^" % host, rules)
        self.assertEqual(len(rules), 3, rules)

    # -- log format ----------------------------------------------------
    def test_log_format(self):
        status, body = self.request(CDN, "/cdn/widget.js")
        self.assertEqual(status, 200)
        records = self.log_records()
        self.assertGreaterEqual(len(records), 1)
        last = records[-1]
        self.assertEqual(set(last), {"ts", "host", "path", "status", "bytes"})
        self.assertIsInstance(last["ts"], (int, float))
        self.assertEqual(last["host"], CDN)
        self.assertEqual(last["path"], "/cdn/widget.js")
        self.assertEqual(last["status"], 200)
        self.assertEqual(last["bytes"], len(body))

    # -- binding -------------------------------------------------------
    def test_binds_only_loopback(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertNotEqual(self.server.server_address[0], "0.0.0.0")
        self.assertNotEqual(self.server.server_address[1], 0)

    # -- pins ----------------------------------------------------------
    def test_manifest_pin_verifies(self):
        self.assertEqual(verify_manifest.verify(HERE), 0)

    def test_pin_fails_when_file_altered(self):
        root = tempfile.mkdtemp(prefix="n3-pin-")
        try:
            shutil.copy(os.path.join(HERE, "manifest.json"), root)
            os.makedirs(os.path.join(root, "lists"))
            shutil.copy(os.path.join(HERE, "lists", "frozen.txt"),
                        os.path.join(root, "lists", "frozen.txt"))
            shutil.copy(os.path.join(HERE, "MANIFEST.sha256"), root)
            self.assertEqual(verify_manifest.verify(root), 0)
            with open(os.path.join(root, "manifest.json"), "a", encoding="utf-8") as fh:
                fh.write("\n")
            self.assertNotEqual(verify_manifest.verify(root), 0)
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "verify_manifest.py"), "--root", root],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("hash mismatch", result.stderr)
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
