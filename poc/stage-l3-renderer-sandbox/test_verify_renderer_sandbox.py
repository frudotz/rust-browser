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

        def fake_cli(*args):
            if "--identity-only" in args:
                pid = int(args[args.index("--pid") + 1])
                return {"pid": pid, "start_time": pid * 10}
            return {
                "observation": {"pid": 2, "start_time": 20},
                "sandbox_verified": True,
            }

        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "process_tree", return_value=(tree, {1: 10, 2: 20})), \
             patch.object(probe, "cef_library", return_value=Path("libcef.so")), \
             patch.object(probe, "verify_version"), \
             patch.object(probe, "cli", side_effect=fake_cli):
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

    def test_identity_change_after_discovery_fails_closed(self):
        tree = {1: ["cefclient"], 2: ["--type=renderer"]}
        discovered = (tree, {1: 10, 2: 20})
        changed = (tree, {1: 10, 2: 21})
        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "process_tree", side_effect=[discovered, changed]):
            with self.assertRaisesRegex(probe.ProbeError, "process tree changed during discovery"):
                probe.inspect_tree(SimpleNamespace(pid=1), Path("/opt/cef/cefclient"), False)

    def test_invalid_cli_arguments_do_not_echo_paths(self):
        secret_path = "/private/user-data/cef-build"
        stream = io.StringIO()
        with patch.object(sys, "argv", [
            "verify", "--cef-binary", secret_path, "--unknown", secret_path
        ]), contextlib.redirect_stderr(stream):
            with self.assertRaises(SystemExit):
                probe.main()
        self.assertEqual(stream.getvalue(), "error: invalid command line arguments\n")
        self.assertNotIn(secret_path, stream.getvalue())

    def test_fixture_server_suppresses_disconnect_tracebacks(self):
        server, _, _ = probe.fixture()
        stream = io.StringIO()
        try:
            with contextlib.redirect_stderr(stream):
                server.handle_error(None, None)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(stream.getvalue(), "")
        self.assertNotIn(str(Path.home()), stream.getvalue())


if __name__ == "__main__":
    unittest.main()
