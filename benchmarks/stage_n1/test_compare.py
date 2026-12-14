#!/usr/bin/env python3
"""Unit tests for the Stage N1.1 comparison tool.

All fixtures below are explicitly synthetic. They exercise invalid and valid
paths and do not read or modify benchmark evidence.
"""

from __future__ import annotations

import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import adapt_challenge  # noqa: E402
import compare  # noqa: E402


def sample(role, pair_id="pair-1", **overrides):
    base = {
        "sample_id": "{}-{}".format(pair_id, role),
        "role": role,
        "pair_id": pair_id,
        "scenario": "synthetic-scenario",
        "websites": ["synthetic.example"],
        "tabs": 20,
        "adblock": False,
        "extensions": [],
        "security": "synthetic-security",
        "measurement_basis": "synthetic-basis",
        "measurement_time": "2026-01-01",
        "functional_equivalence": True,
        "product": "SyntheticBrowser",
        "version": "1.0",
        "platform": "synthetic-platform",
        "value_bytes": 1000.0,
        "state_loss": 0,
    }
    base.update(overrides)
    return base


def parsed(*raw_samples):
    return [compare.parse_sample(raw, index) for index, raw in enumerate(raw_samples, 1)]


def write_jsonl(rows):
    handle = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
    with handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    return Path(handle.name)


class ValidPathTests(unittest.TestCase):
    def test_median_paired_saving(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", value_bytes=1000.0),
                sample("candidate", value_bytes=700.0),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 1)
        self.assertEqual(report["median_paired_saving_pct"], 30.0)
        self.assertEqual(report["thresholds"]["40"]["reached"], 0)
        self.assertEqual(report["thresholds"]["40"]["pct"], 0.0)

    def test_threshold_boundary(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", value_bytes=1000.0),
                sample("candidate", value_bytes=600.0),
            )
        )
        self.assertEqual(report["median_paired_saving_pct"], 40.0)
        self.assertEqual(report["thresholds"]["40"]["reached"], 1)
        self.assertEqual(report["thresholds"]["50"]["reached"], 0)

    def test_thresholds_ignore_ineligible_samples(self):
        samples = parsed(
            sample("baseline", pair_id="eligible", value_bytes=1000.0),
            sample("candidate", pair_id="eligible", value_bytes=200.0),
            sample("baseline", pair_id="invalid", value_bytes=1000.0),
            sample(
                "candidate",
                pair_id="invalid",
                value_bytes=100.0,
                security="unknown",
            ),
        )
        report = compare.evaluate(samples)
        self.assertEqual(report["totals"]["eligible_pairs"], 1)
        self.assertEqual(report["totals"]["ineligible_pairs"], 1)
        self.assertEqual(report["median_paired_saving_pct"], 80.0)
        self.assertEqual(report["thresholds"]["70"]["reached"], 1)
        self.assertEqual(report["thresholds"]["70"]["eligible"], 1)

    def test_state_loss_makes_pair_ineligible(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", value_bytes=1000.0, state_loss=3),
                sample("candidate", value_bytes=500.0, state_loss=1),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["totals"]["ineligible_pairs"], 1)
        self.assertIsNone(report["median_paired_saving_pct"])
        self.assertIn("state loss", " ".join(report["ineligible"][0]["reasons"]))
        self.assertEqual(report["state_loss"]["baseline_state_loss_total"], 3)
        self.assertEqual(report["state_loss"]["candidate_state_loss_total"], 1)
        self.assertEqual(report["state_loss"]["pairs_excluded_for_loss"], 1)
        self.assertEqual(report["state_loss"]["eligible_pairs_with_loss"], 0)

    def test_candidate_only_state_loss_excludes_saving(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", value_bytes=1000.0),
                sample("candidate", value_bytes=100.0, state_loss=1),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["thresholds"]["70"]["reached"], 0)


class IneligibleTests(unittest.TestCase):
    def assert_ineligible(self, baseline, candidate):
        report = compare.evaluate(parsed(baseline, candidate))
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["totals"]["ineligible_pairs"], 1)
        self.assertIsNone(report["median_paired_saving_pct"])
        return report["ineligible"][0]["reasons"]

    def test_unknown_control_marks_pair_ineligible(self):
        reasons = self.assert_ineligible(
            sample("baseline"), sample("candidate", security="unknown")
        )
        self.assertIn("security missing or unknown", reasons)

    def test_missing_control_marks_pair_ineligible(self):
        candidate = sample("candidate")
        del candidate["measurement_basis"]
        reasons = self.assert_ineligible(sample("baseline"), candidate)
        self.assertIn("measurement_basis missing or unknown", reasons)

    def test_tab_count_mismatch(self):
        reasons = self.assert_ineligible(
            sample("baseline", tabs=20), sample("candidate", tabs=50)
        )
        self.assertIn("tab count mismatch", reasons)

    def test_unsupported_tab_count(self):
        reasons = self.assert_ineligible(
            sample("baseline", tabs=7), sample("candidate", tabs=7)
        )
        self.assertTrue(any("tabs must be one of" in reason for reason in reasons))

    def test_functional_equivalence_required(self):
        reasons = self.assert_ineligible(
            sample("baseline"), sample("candidate", functional_equivalence=False)
        )
        self.assertIn("functional equivalence not confirmed on both sides", reasons)

    def test_different_browser_needs_explicit_identity(self):
        reasons = self.assert_ineligible(
            sample("baseline", product="BrowserA", version="1"),
            sample("candidate", product="BrowserB", version="2"),
        )
        self.assertIn("browser/platform identity is not matched or explicitly declared", reasons)

    def test_explicit_identity_enables_cross_browser_pair(self):
        report = compare.evaluate(
            parsed(
                sample(
                    "baseline",
                    product="BrowserA",
                    version="1",
                    comparison_id="a-vs-b",
                ),
                sample(
                    "candidate",
                    product="BrowserB",
                    version="2",
                    comparison_id="a-vs-b",
                ),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 1)
        self.assertEqual(report["identity"], {"explicit": 1})

    def test_measurement_window_mismatch(self):
        reasons = self.assert_ineligible(
            sample("baseline", measurement_window="w1"),
            sample("candidate", measurement_window="w2"),
        )
        self.assertIn("measurement window mismatch or unknown", reasons)


class TreatmentTests(unittest.TestCase):
    def test_declared_adblock_treatment_pair_is_eligible(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", treatment="adblock", adblock=False, value_bytes=1000.0),
                sample("candidate", treatment="adblock", adblock=True, value_bytes=500.0),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 1)
        self.assertEqual(report["totals"]["ineligible_pairs"], 0)
        self.assertEqual(report["median_paired_saving_pct"], 50.0)

    def test_equal_adblock_stays_eligible_without_treatment(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", adblock=True, value_bytes=1000.0),
                sample("candidate", adblock=True, value_bytes=500.0),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 1)

    def test_equal_adblock_stays_eligible_with_treatment(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", treatment="adblock", adblock=False, value_bytes=1000.0),
                sample("candidate", treatment="adblock", adblock=False, value_bytes=500.0),
            )
        )
        self.assertEqual(report["totals"]["eligible_pairs"], 1)

    def assert_pair_ineligible(self, baseline, candidate):
        report = compare.evaluate(parsed(baseline, candidate))
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["totals"]["ineligible_pairs"], 1)
        return report["ineligible"][0]["reasons"]

    def assert_adblock_ineligible(self, baseline, candidate):
        reasons = self.assert_pair_ineligible(baseline, candidate)
        self.assertIn("adblock mismatch", reasons)
        return reasons

    def test_missing_treatment_on_both_sides_stays_ineligible(self):
        self.assert_adblock_ineligible(
            sample("baseline", adblock=False), sample("candidate", adblock=True)
        )

    def test_treatment_on_baseline_only_stays_ineligible(self):
        self.assert_adblock_ineligible(
            sample("baseline", treatment="adblock", adblock=False),
            sample("candidate", adblock=True),
        )

    def test_treatment_on_candidate_only_stays_ineligible(self):
        self.assert_adblock_ineligible(
            sample("baseline", adblock=False),
            sample("candidate", treatment="adblock", adblock=True),
        )

    def test_unknown_treatment_on_either_side_is_rejected(self):
        with self.assertRaises(compare.InputError):
            parsed(
                sample("baseline", treatment="adblock", adblock=False),
                sample("candidate", treatment="other-treatment", adblock=True),
            )

    def test_reversed_adblock_roles_stay_ineligible(self):
        self.assert_adblock_ineligible(
            sample("baseline", treatment="adblock", adblock=True),
            sample("candidate", treatment="adblock", adblock=False),
        )

    def test_declared_treatment_still_requires_matching_extensions(self):
        reasons = self.assert_pair_ineligible(
            sample("baseline", treatment="adblock", adblock=False, extensions=[]),
            sample("candidate", treatment="adblock", adblock=True, extensions=["ublock"]),
        )
        self.assertIn("extensions mismatch", reasons)
        self.assertNotIn("adblock mismatch", reasons)

    def test_declared_treatment_still_requires_matching_security(self):
        reasons = self.assert_pair_ineligible(
            sample("baseline", treatment="adblock", adblock=False, security="secure-a"),
            sample("candidate", treatment="adblock", adblock=True, security="secure-b"),
        )
        self.assertIn("security mismatch", reasons)
        self.assertNotIn("adblock mismatch", reasons)

    def test_declared_treatment_does_not_relax_other_controls(self):
        reasons = self.assert_pair_ineligible(
            sample("baseline", treatment="adblock", adblock=False),
            sample(
                "candidate",
                treatment="adblock",
                adblock=True,
                functional_equivalence=False,
            ),
        )
        self.assertIn("functional equivalence not confirmed on both sides", reasons)
        self.assertNotIn("adblock mismatch", reasons)

    def test_unknown_treatment_value_is_rejected(self):
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", treatment="modules"), 1)

    def test_non_string_treatment_is_rejected(self):
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", treatment=True), 1)
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", treatment="unknown"), 1)

    def test_absent_treatment_is_normalized_to_none(self):
        self.assertIsNone(compare.parse_sample(sample("baseline"), 1)["treatment"])


class StructuralTests(unittest.TestCase):
    def test_invalid_number_is_rejected(self):
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", value_bytes="1000"), 1)
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", value_bytes=math.nan), 1)
        with self.assertRaises(compare.InputError):
            compare.parse_sample(sample("baseline", value_bytes=0), 1)

    def test_duplicate_sample_and_role_are_rejected(self):
        rows = [sample("baseline"), sample("baseline", sample_id="other")]
        path = write_jsonl(rows)
        try:
            with self.assertRaises(compare.InputError):
                compare.read_samples(path)
        finally:
            path.unlink()

        rows = [sample("baseline"), sample("candidate")]
        rows[1]["sample_id"] = rows[0]["sample_id"]
        path = write_jsonl(rows)
        try:
            with self.assertRaises(compare.InputError):
                compare.read_samples(path)
        finally:
            path.unlink()

    def test_unpaired_sample_is_reported_not_scored(self):
        report = compare.evaluate(parsed(sample("baseline")))
        self.assertEqual(report["totals"]["unpaired_pairs"], 1)
        self.assertEqual(report["totals"]["eligible_pairs"], 0)
        self.assertEqual(report["unpaired"][0]["missing"], ["candidate"])

    def test_by_tabs_drops_loss_pair_but_keeps_clean_pair(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", pair_id="clean", tabs=5, value_bytes=1000.0),
                sample("candidate", pair_id="clean", tabs=5, value_bytes=600.0),
                sample("baseline", pair_id="lossy", tabs=5, value_bytes=1000.0, state_loss=1),
                sample("candidate", pair_id="lossy", tabs=5, value_bytes=100.0),
            )
        )
        self.assertEqual(report["by_tabs"]["5"]["eligible_pairs"], 1)
        self.assertEqual(report["by_tabs"]["5"]["median_saving_pct"], 40.0)
        self.assertEqual(report["state_loss"]["pairs_excluded_for_loss"], 1)

    def test_unpaired_loss_counts_in_totals_not_excluded_pairs(self):
        report = compare.evaluate(parsed(sample("baseline", state_loss=2)))
        self.assertEqual(report["totals"]["unpaired_pairs"], 1)
        self.assertEqual(report["state_loss"]["baseline_state_loss_total"], 2)
        self.assertEqual(report["state_loss"]["pairs_excluded_for_loss"], 0)

    def test_by_tabs_groups_only_eligible(self):
        report = compare.evaluate(
            parsed(
                sample("baseline", pair_id="p1", tabs=1, value_bytes=1000.0),
                sample("candidate", pair_id="p1", tabs=1, value_bytes=500.0),
                sample("baseline", pair_id="p2", tabs=100, value_bytes=1000.0),
                sample("candidate", pair_id="p2", tabs=100, value_bytes=800.0),
            )
        )
        self.assertEqual(report["by_tabs"]["1"]["median_saving_pct"], 50.0)
        self.assertEqual(report["by_tabs"]["100"]["median_saving_pct"], 20.0)
        self.assertEqual(report["by_tabs"]["5"]["eligible_pairs"], 0)


class AdapterTests(unittest.TestCase):
    def record(self, **overrides):
        record = {
            "version": adapt_challenge.EXPECTED_VERSION,
            "arm": "stock",
            "rep": "2",
            "n": 1,
            "prefs": {
                "safebrowsing.enabled": [True, True],
                "safebrowsing.enhanced": [False, False],
            },
            "pressure": 20,
            "a": {"1": {}, "2": {}},
            "b": {"1": {"footprint": 1048576}, "3": {"footprint": 524288}},
            "frames": [[1, "visible"]],
        }
        record.update(overrides)
        return record

    def test_adapter_maps_existing_record_shape(self):
        mapped = adapt_challenge.adapt_record(self.record(), "stock", "2")
        self.assertEqual(mapped["role"], "baseline")
        self.assertEqual(mapped["value_bytes"], 1572864)
        self.assertEqual(mapped["state_loss"], 0)
        self.assertEqual(mapped["process_churn"], 1)
        self.assertEqual(mapped["pair_id"], "rep-2-tabs1")
        self.assertEqual(mapped["tabs"], 1)

    def test_adapter_counts_tab_renderer_loss(self):
        record = self.record(n=5, frames=[[1, "visible"], [2, "hidden"], [None, "hidden"]])
        # pid 2 is gone in b, pid None is unmapped, and two tabs have no frame.
        self.assertEqual(adapt_challenge.state_loss(record), 4)

    def test_adapter_rejects_extra_frames_and_missing_snapshots(self):
        with self.assertRaises(ValueError):
            adapt_challenge.state_loss(self.record(frames=[[1, "v"], [1, "v"]]))
        record = self.record()
        del record["b"]
        with self.assertRaises(ValueError):
            adapt_challenge.state_loss(record)

    def test_adapter_rejects_record_without_frames(self):
        record = self.record()
        del record["frames"]
        with self.assertRaises(ValueError):
            adapt_challenge.adapt_record(record, "stock", "2")

    def test_adapter_rejects_wrong_version(self):
        with self.assertRaises(ValueError):
            adapt_challenge.adapt_record(
                self.record(version="Chrome/158.0.0.0"), "stock", "2"
            )

    def test_adapter_cli_allows_one_candidate_arm_only(self):
        for arms in ("stock,max,brave", "max", "stock", "stock,stock"):
            with self.assertRaises(SystemExit):
                adapt_challenge.main(["unused-raw-dir", "--arms", arms])


if __name__ == "__main__":
    unittest.main()
