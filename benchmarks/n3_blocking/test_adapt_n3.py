#!/usr/bin/env python3
"""Unit tests for benchmarks/n3_blocking/adapt_n3.py.

Run directly (no browser, no network):

    python3 benchmarks/n3_blocking/test_adapt_n3.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAGE_N1 = HERE.parent / "stage_n1"
for path in (HERE, STAGE_N1):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import adapt_n3  # noqa: E402
import compare  # noqa: E402


def make_record(arm="off", rep=1, n=5, first_party_ok=True, extra=None):
    a = {str(100 + i): {"footprint": 1000 + i, "role": "renderer"} for i in range(n)}
    b = {str(100 + i): {"footprint": 900 + i, "role": "renderer"} for i in range(n)}
    b["999"] = {"footprint": 50, "role": "browser"}
    record = {
        "arm": arm,
        "rep": rep,
        "n": n,
        "prefs": {"blocking.enabled": arm == "on"},
        "a": a,
        "b": b,
        "frames": [[100 + i, True] for i in range(n)],
        "first_party_ok": first_party_ok,
        "requests_total": 42,
        "requests_blocked": 7 if arm == "on" else 0,
        "bytes_transferred": 12345,
        "load_ms": 321.5,
        "pressure": 25,
    }
    if extra:
        record.update(extra)
    return record


def as_samples(*records):
    return [compare.parse_sample(adapt_n3.adapt_record(r), i) for i, r in enumerate(records)]


class MappingTest(unittest.TestCase):
    def test_maps_record_to_normalized_sample(self):
        record = make_record(arm="on", rep=3, n=10)
        sample = adapt_n3.adapt_record(record)
        self.assertEqual(sample["sample_id"], "on-3-tabs10")
        self.assertEqual(sample["role"], "candidate")
        self.assertEqual(sample["pair_id"], "rep-3-tabs10")
        self.assertEqual(sample["scenario"], "n3-synthetic-blocking")
        self.assertEqual(sample["websites"], ["publisher.test"])
        self.assertEqual(sample["tabs"], 10)
        self.assertTrue(sample["adblock"])
        self.assertEqual(sample["treatment"], "adblock")
        self.assertEqual(sample["extensions"], [])
        self.assertEqual(sample["measurement_basis"], "b-total-footprint")
        self.assertTrue(sample["functional_equivalence"])
        expected = sum(p["footprint"] for p in record["b"].values())
        self.assertEqual(sample["value_bytes"], expected)
        self.assertEqual(sample["state_loss"], 0)

    def test_off_arm_is_baseline_without_adblock(self):
        sample = adapt_n3.adapt_record(make_record(arm="off", rep=2, n=5))
        self.assertEqual(sample["role"], "baseline")
        self.assertFalse(sample["adblock"])
        self.assertEqual(sample["treatment"], "adblock")


class ControlDifferenceTest(unittest.TestCase):
    def test_adblock_is_only_control_difference(self):
        off = adapt_n3.adapt_record(make_record(arm="off"))
        on = adapt_n3.adapt_record(make_record(arm="on"))
        # Identity, role and adblock aside, every control must match.
        for key in (
            "scenario",
            "websites",
            "tabs",
            "extensions",
            "security",
            "measurement_basis",
            "measurement_time",
            "functional_equivalence",
            "product",
            "version",
            "platform",
            "value_bytes",
            "state_loss",
            "pair_id",
        ):
            self.assertEqual(off[key], on[key], key)
        self.assertNotEqual(off["adblock"], on["adblock"])

    def test_arms_differ_only_in_adblock_and_role(self):
        off = adapt_n3.adapt_record(make_record(arm="off"))
        on = adapt_n3.adapt_record(make_record(arm="on"))
        differing = {
            key
            for key in off
            if key not in ("sample_id", "role", "value_bytes", "state_loss")
            and off[key] != on[key]
        }
        self.assertEqual(differing, {"adblock"})

    def test_declared_treatment_makes_off_on_pair_eligible(self):
        # Both arms declare treatment "adblock", so compare.py accepts the
        # off/on pair without holding adblock constant.
        samples = as_samples(make_record(arm="off"), make_record(arm="on"))
        report = compare.evaluate(samples)
        self.assertEqual(report["totals"]["eligible_pairs"], 1)
        self.assertEqual(report["totals"]["ineligible_pairs"], 0)
        self.assertIsNotNone(report["median_paired_saving_pct"])


class StateLossTest(unittest.TestCase):
    def test_missing_renderer_in_b_counts_one_tab(self):
        record = make_record(n=5)
        del record["b"]["103"]
        self.assertEqual(adapt_n3.adapt_record(record)["state_loss"], 1)

    def test_unmapped_tab_counts_as_lost(self):
        record = make_record(n=5)
        record["frames"] = record["frames"][:4]
        self.assertEqual(adapt_n3.adapt_record(record)["state_loss"], 1)

    def test_missing_renderer_in_a_counts_one_tab(self):
        record = make_record(n=5)
        del record["a"]["101"]
        self.assertEqual(adapt_n3.adapt_record(record)["state_loss"], 1)

    def test_null_frame_pid_counts_as_lost(self):
        record = make_record(n=5)
        record["frames"][2] = [None, True]
        self.assertEqual(adapt_n3.adapt_record(record)["state_loss"], 1)


class FunctionalEquivalenceTest(unittest.TestCase):
    def test_first_party_ok_false_makes_pair_ineligible(self):
        samples = as_samples(
            make_record(arm="off"),
            make_record(arm="on", first_party_ok=False),
        )
        # The declared adblock treatment does not relax functional equivalence.
        report = compare.evaluate(samples)
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["totals"]["ineligible_pairs"], 1)
        reasons = " ".join(report["ineligible"][0]["reasons"])
        self.assertIn("functional equivalence", reasons)


class ValidationTest(unittest.TestCase):
    def test_missing_field_rejected(self):
        record = make_record()
        del record["frames"]
        with self.assertRaises(ValueError):
            adapt_n3.adapt_record(record)

    def test_unknown_arm_rejected(self):
        with self.assertRaises(ValueError):
            adapt_n3.adapt_record(make_record(arm="maybe"))

    def test_unsupported_tab_count_rejected(self):
        with self.assertRaises(ValueError):
            adapt_n3.adapt_record(make_record(n=7))


class ExtraMetricsTest(unittest.TestCase):
    def test_extra_metrics_are_not_in_samples(self):
        record = make_record()
        sample = adapt_n3.adapt_record(record)
        for field in adapt_n3.SUMMARY_METRICS:
            self.assertNotIn(field, sample)
        summary = adapt_n3.summary_entry(record, sample)
        for field in adapt_n3.SUMMARY_METRICS:
            self.assertIn(field, summary)

    def test_cli_keeps_metrics_out_of_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.jsonl"
            out = Path(tmp) / "summary.json"
            raw.write_text(
                "\n".join(
                    json.dumps(make_record(arm=arm, rep=1, n=5))
                    for arm in ("off", "on")
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(HERE / "adapt_n3.py"),
                    str(raw),
                    "--summary",
                    str(out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(lines), 2)
            for sample in lines:
                for field in adapt_n3.SUMMARY_METRICS:
                    self.assertNotIn(field, sample)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["records"]), 2)
            self.assertIn("requests_blocked", payload["records"][0])


if __name__ == "__main__":
    unittest.main()
