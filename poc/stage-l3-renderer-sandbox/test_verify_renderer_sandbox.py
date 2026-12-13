"""Fault injection for the harness exit contract. These tests produce no evidence."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import verify_renderer_sandbox as probe


class NegativeControlTests(unittest.TestCase):
    def test_unsandboxed_renderer_must_be_rejected_by_the_kernel_probe(self):
        browser = SimpleNamespace(pid=1)
        binary = Path("cefclient")
        tree = {1: ["cefclient", "--no-sandbox"], 2: ["--type=renderer", "--no-sandbox"]}
        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "process_tree", return_value=tree), \
             patch.object(probe, "cef_library", return_value=Path("libcef.so")), \
             patch.object(probe, "verify_version"), \
             patch.object(probe, "cli", return_value={
                 "observation": {"pid": 2}, "sandbox_verified": True,
             }):
            with self.assertRaisesRegex(probe.ProbeError, "unsandboxed renderer passed"):
                probe.inspect_tree(browser, binary, True)

    def test_inspection_error_is_not_a_negative_control(self):
        failure = subprocess.CompletedProcess([], 2, json.dumps({
            "platform": probe.HOST, "sandbox_verified": False, "error": "inspection failed"
        }))
        with patch.object(Path, "is_file", return_value=True), \
             patch.object(subprocess, "run", return_value=failure):
            with self.assertRaises(probe.ProbeError):
                probe.cli("--pid", "123")

    def test_failed_second_launch_exits_nonzero_without_paths(self):
        stream = io.StringIO()
        with patch.object(sys, "argv", ["verify", "--cef-binary", sys.executable]), \
             patch.object(probe, "run_cef", side_effect=[{}, OSError(str(Path.home()))]), \
             contextlib.redirect_stdout(stream):
            self.assertNotEqual(probe.main(), 0)
        self.assertNotIn(str(Path.home()), stream.getvalue())
        self.assertFalse(json.loads(stream.getvalue())["negative_control_detected"])


if __name__ == "__main__":
    unittest.main()
