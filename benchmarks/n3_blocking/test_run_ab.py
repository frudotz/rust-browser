#!/usr/bin/env python3
"""Unit tests for benchmarks/n3_blocking/run_ab.py.

These exercise the orchestration logic only. No browser is launched, no proxy is
built and no benchmark number is produced.

Run directly:

    python3 benchmarks/n3_blocking/test_run_ab.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapt_n3  # noqa: E402
import run_ab  # noqa: E402


ADAPTER_REQUIRED = (
    "arm",
    "rep",
    "n",
    "prefs",
    "a",
    "b",
    "frames",
    "first_party_ok",
    "requests_total",
    "requests_blocked",
    "bytes_transferred",
    "load_ms",
    "pressure",
)


def fake_driver():
    return {
        "prefs": {"blocking.enabled": True},
        "a": {"100": {"footprint": 1000, "role": "renderer"}},
        "b": {"100": {"footprint": 900, "role": "renderer"}},
        "frames": [[100, "visible"]],
        "first_party_ok": True,
        "load_ms": 123.5,
        "pressure": 30,
    }


def fake_stats():
    return {"requests_total": 42, "requests_blocked": 7}


def fake_log():
    return {"bytes_transferred": 9000, "lines": 3, "requests": 3}


class ArmOrderTest(unittest.TestCase):
    def test_alternates_which_arm_runs_first(self):
        self.assertEqual(run_ab.arm_order(1), ("off", "on"))
        self.assertEqual(run_ab.arm_order(2), ("on", "off"))
        self.assertEqual(run_ab.arm_order(3), ("off", "on"))
        self.assertEqual(run_ab.arm_order(4), ("on", "off"))

    def test_rejects_invalid_rep(self):
        for bad in (0, -1, True, 1.5, "1"):
            with self.assertRaises(ValueError):
                run_ab.arm_order(bad)


class ParseTabsTest(unittest.TestCase):
    def test_subsets_the_ladder_and_sorts(self):
        self.assertEqual(run_ab.parse_tabs("20,1,5"), [1, 5, 20])
        self.assertEqual(run_ab.parse_tabs("1,1,10"), [1, 10])

    def test_rejects_values_outside_the_ladder(self):
        for bad in ("2", "0", "101", "abc", ""):
            with self.assertRaises(Exception):
                run_ab.parse_tabs(bad)


class ProxyArgvTest(unittest.TestCase):
    def test_off_arm_only_adds_disable_filter(self):
        off = run_ab.proxy_argv(5001, 5002, Path("/tmp/stats.json"), "off")
        on = run_ab.proxy_argv(5001, 5002, Path("/tmp/stats.json"), "on")
        self.assertEqual(
            off,
            [
                "cargo",
                "run",
                "--release",
                "-p",
                "rb-net-proxy",
                "--example",
                "n3_proxy",
                "--",
                "--listen",
                "127.0.0.1:5001",
                "--list",
                "benchmarks/n3_blocking/lists/frozen.txt",
                "--disable-filter",
                "--allow-loopback-upstream",
                "127.0.0.1:5002",
                "--stats-file",
                "/tmp/stats.json",
            ],
        )
        self.assertNotIn("--disable-filter", on)
        self.assertEqual(on, [arg for arg in off if arg != "--disable-filter"])

    def test_rejects_unknown_arm(self):
        with self.assertRaises(ValueError):
            run_ab.proxy_argv(1, 2, Path("x"), "sideways")


class FailClosedTest(unittest.TestCase):
    def test_missing_example_names_the_hook(self):
        with self.assertRaises(run_ab.FailClosed) as ctx:
            run_ab.require_example("/nonexistent/n3_proxy")
        self.assertIn("--example n3_proxy", str(ctx.exception))
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_build_failure_is_fail_closed(self):
        completed = mock.Mock(returncode=1, stdout="error: no example target `n3_proxy`")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(run_ab, "REPO", Path(tmp)), mock.patch.object(
                run_ab.subprocess, "run", return_value=completed
            ):
                with self.assertRaises(run_ab.FailClosed) as ctx:
                    run_ab.build_proxy()
        self.assertIn("missing enforcement-proxy hook", str(ctx.exception))
        self.assertIn(run_ab.PROXY_HOOK, str(ctx.exception))

    def test_build_success_requires_the_binary(self):
        completed = mock.Mock(returncode=0, stdout="")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(run_ab, "REPO", Path(tmp)), mock.patch.object(
                run_ab.subprocess, "run", return_value=completed
            ):
                with self.assertRaises(run_ab.FailClosed):
                    run_ab.build_proxy()


class RecordTest(unittest.TestCase):
    def test_record_has_exactly_the_adapter_schema(self):
        record = run_ab.assemble_record(
            "on", 3, 5, fake_driver(), fake_stats(), fake_log()
        )
        self.assertEqual(set(record), set(ADAPTER_REQUIRED))
        self.assertEqual(record["requests_blocked"], 7)
        self.assertEqual(record["bytes_transferred"], 9000)
        # The adapter must accept the assembled record unchanged.
        sample = adapt_n3.adapt_record(record)
        self.assertEqual(sample["pair_id"], "rep-3-tabs5")
        self.assertTrue(sample["adblock"])
        self.assertEqual(sample["value_bytes"], 900)

    def test_rejects_blocked_greater_than_total(self):
        with self.assertRaises(ValueError):
            run_ab.assemble_record(
                "on",
                1,
                1,
                fake_driver(),
                {"requests_total": 2, "requests_blocked": 3},
                fake_log(),
            )

    def test_read_stats_maps_blocked_adblock(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats.json"
            path.write_text(
                json.dumps(
                    {
                        "requests_total": 10,
                        "blocked_adblock": 4,
                        "filter_enabled": True,
                        "list_sha256": "abc",
                    }
                ),
                encoding="utf-8",
            )
            stats = run_ab.read_stats(path)
        self.assertEqual(stats["requests_total"], 10)
        self.assertEqual(stats["requests_blocked"], 4)


class PreflightTest(unittest.TestCase):
    def test_refuses_to_overwrite_existing_raw_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.jsonl"
            raw.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(run_ab.PreflightError):
                run_ab.check_output_path(raw)

    def test_manifest_failure_aborts(self):
        failed = mock.Mock(returncode=1, stdout="hash mismatch")
        with mock.patch.object(run_ab.subprocess, "run", return_value=failed):
            with self.assertRaises(run_ab.PreflightError):
                run_ab.verify_manifest()

    def test_main_fails_without_writing_when_example_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.jsonl"
            with mock.patch.object(run_ab, "verify_manifest"), mock.patch.object(
                run_ab, "build_proxy", return_value=Path(tmp) / "missing-n3-proxy"
            ):
                code = run_ab.main(
                    [
                        "--reps",
                        "1",
                        "--tabs",
                        "1",
                        "--raw",
                        str(raw),
                        "--browser-bin",
                        sys.executable,
                    ]
                )
            self.assertEqual(code, 3)
            self.assertFalse(raw.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
