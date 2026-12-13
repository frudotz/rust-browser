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
             patch.object(probe, "process_tree",
                          return_value=(tree, {1: 10, 2: 20}, {1: 0, 2: 1})), \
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
        discovered = (tree, {1: 10, 2: 20}, {1: 0, 2: 1})
        changed = (tree, {1: 10, 2: 21}, {1: 0, 2: 1})
        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "process_tree", side_effect=[discovered, changed]):
            with self.assertRaisesRegex(probe.ProbeError, "process tree changed during discovery"):
                probe.inspect_tree(SimpleNamespace(pid=1), Path("/opt/cef/cefclient"), False)

    def test_renderer_replacement_during_module_or_kernel_inspection(self):
        tree = {1: ["cefclient"], 2: ["--type=renderer"]}
        for starts, reason in [
            ([20, 21], "during module inspection"),
            ([20, 20, 21], "during kernel inspection"),
        ]:
            renderer_starts = iter(starts)

            def identity(pid):
                return 10 if pid == 1 else next(renderer_starts)

            with self.subTest(reason=reason), patch.object(probe, "HOST", "linux"), \
                 patch.object(probe, "process_tree",
                              return_value=(tree, {1: 10, 2: 20}, {1: 0, 2: 1})), \
                 patch.object(probe, "process_identity", side_effect=identity), \
                 patch.object(probe, "cef_library", return_value=Path("libcef.so")), \
                 patch.object(probe, "verify_version"), \
                 patch.object(probe, "cli", return_value={
                     "observation": {"pid": 2, "start_time": 20},
                 }) as cli:
                with self.assertRaisesRegex(probe.ProbeError, reason):
                    probe.inspect_tree(SimpleNamespace(pid=1), Path("cefclient"), False)
                if cli.called:
                    self.assertEqual(cli.call_args.args[-2:], ("--start-time", "20"))

    def test_recycled_parent_pid_newer_than_renderer_is_rejected(self):
        with self.assertRaisesRegex(probe.ProbeError, "newer than child"):
            probe.validate_parent_chain(
                2, 1, {1: 0, 2: 1}, {1: 21, 2: 20},
            )

    def test_kernel_inspection_must_match_discovery_identity(self):
        tree = {1: ["cefclient"], 2: ["--type=renderer"]}
        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "process_tree",
                          return_value=(tree, {1: 10, 2: 20}, {1: 0, 2: 1})), \
             patch.object(probe, "process_identity", side_effect=lambda pid: pid * 10), \
             patch.object(probe, "cef_library", return_value=Path("libcef.so")), \
             patch.object(probe, "verify_version"), \
             patch.object(probe, "cli", return_value={
                 "observation": {"pid": 2, "start_time": 21},
                 "sandbox_verified": True,
             }):
            with self.assertRaisesRegex(probe.ProbeError, "process identity mismatch"):
                probe.inspect_tree(SimpleNamespace(pid=1), Path("cefclient"), False)

    def test_windows_creation_date_is_normalized_to_filetime(self):
        expected = probe._windows_filetime("2026-01-02T00:04:05+00:00")
        self.assertEqual(probe._windows_filetime("20260102030405.000000+180"), expected)
        self.assertEqual(probe._windows_filetime(str(expected + 7)), expected + 7)

    def test_windows_discovery_preserves_native_filetime_and_rejects_ambiguous_parent_order(self):
        base = 134117858450000000
        snapshot = {
            1: (0, base, ["cefclient.exe"]),
            2: (1, base, ["cefclient.exe", "--type=renderer"]),
        }
        with patch.object(probe, "HOST", "windows"), \
             patch.object(probe, "_process_snapshot", side_effect=[snapshot, snapshot]), \
             patch.object(probe, "process_identity", side_effect=lambda pid: base + (3 if pid == 1 else 7)):
            _, identities, parents = probe.process_tree(1)
            self.assertEqual(identities[1], base + 3)
            self.assertEqual(identities[2], base + 7)
            probe.validate_parent_chain(2, 1, parents, identities)
            with self.assertRaisesRegex(probe.ProbeError, "newer than child"):
                probe.validate_parent_chain(2, 1, parents, {1: base + 7, 2: base + 7})

    def test_unrelated_linux_zombie_does_not_abort_discovery(self):
        zombie_stat = b"999 (zombie) Z 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345 0"
        live_stat = b"10 (cefclient) S 1 10 10 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 54321 0"
        self.assertEqual(probe._linux_stat_identity(zombie_stat), (1, 12345, False))
        self.assertEqual(probe._linux_stat_identity(live_stat), (1, 54321, True))
        # Unrelated zombie (outside root subtree) is tolerated.
        unrelated_snapshot = {
            1: (0, 10, ["cefclient"]),
            2: (1, 20, ["cefclient", "--type=renderer"]),
            999: (500, 12345, None),
        }
        with patch.object(probe, "HOST", "linux"), \
             patch.object(probe, "_process_snapshot", return_value=unrelated_snapshot):
            tree, _, _ = probe.process_tree(1)
            self.assertEqual(set(tree.keys()), {1, 2})
        # Zombie root, zombie renderer child, and zombie intermediate ancestor all fail closed.
        for label, bad_snapshot in [
            ("zombie root", {1: (0, 10, None), 2: (1, 20, ["cefclient", "--type=renderer"])}),
            ("zombie renderer", {
                1: (0, 10, ["cefclient"]),
                2: (1, 20, ["cefclient", "--type=renderer"]),
                3: (1, 25, None),
            }),
            ("zombie ancestor", {
                1: (0, 10, ["cefclient"]),
                2: (1, 15, None),
                3: (2, 20, ["cefclient", "--type=renderer"]),
            }),
        ]:
            with self.subTest(label=label), patch.object(probe, "HOST", "linux"), \
                 patch.object(probe, "_process_snapshot", return_value=bad_snapshot):
                with self.assertRaisesRegex(probe.ProbeError, "incomplete process tree"):
                    probe.process_tree(1)

    def test_linux_kernel_control_requires_an_observed_denial(self):
        data = {"scope": "KernelHarnessOnly", "sandbox_verified": True,
                "negative_control_detected": True, "positive": {"socket_denied": False},
                "negative": {"socket_denied": False}}
        args = SimpleNamespace(mode="kernel-self-test", platform="auto")
        with patch.object(probe, "HOST", "linux"), patch.object(probe, "cli", return_value=data):
            with self.assertRaisesRegex(probe.ProbeError, "socket control"):
                probe.verify(args)
            data["positive"]["socket_denied"] = True
            self.assertEqual(probe.verify(args), data)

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
