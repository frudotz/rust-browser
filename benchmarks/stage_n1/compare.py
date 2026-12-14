#!/usr/bin/env python3
"""Stage N1.1 paired-sample comparison using only the Python standard library.

The tool consumes normalized JSONL samples (one JSON object per line), checks
that a baseline and a candidate sample are genuinely comparable, and reports
median paired savings plus 40/50/56/70 percent threshold counts for eligible
pairs only.

Conservative rules:

* missing or unknown controls make the pair ineligible;
* invalid numbers, unsupported tab counts and duplicates are input errors;
* unpaired samples never contribute to savings;
* state loss (lost tab state, counted by the producer) on either side makes the pair ineligible for
  equivalent-functionality savings; it is also reported separately and never
  used to adjust a saving;
* ``adblock`` is a control and must match, except for the one explicit
  treatment pairing described below.

No benchmark is executed. No network, profile or system setting is touched.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

TAB_LADDER = (1, 5, 10, 20, 50, 100)
THRESHOLDS = (40, 50, 56, 70)
ROLES = ("baseline", "candidate")
TREATMENTS = ("adblock",)
UNKNOWN_TEXT = {"", "unknown", "n/a", "na", "none", "null", "?"}


class InputError(ValueError):
    """Input is structurally invalid or contains unusable numbers."""


def known(value):
    """True when a control value is present and not marked unknown."""
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() not in UNKNOWN_TEXT
    return True


def _text(value, field, sid):
    if not isinstance(value, str) or not known(value):
        raise InputError("{}: {} must be a known string".format(sid, field))
    return value.strip()


def _positive_number(value, field, sid):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError("{}: {} must be a number".format(sid, field))
    if not math.isfinite(value) or value <= 0:
        raise InputError("{}: {} must be finite and > 0".format(sid, field))
    return float(value)


def _non_negative_int(value, field, sid):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InputError("{}: {} must be a non-negative integer".format(sid, field))
    return value


def _text_list(value, field, sid):
    if not isinstance(value, list):
        raise InputError("{}: {} must be a list".format(sid, field))
    for item in value:
        if not isinstance(item, str) or not known(item):
            raise InputError("{}: {} entries must be known strings".format(sid, field))
    return [item.strip() for item in value]


def parse_sample(raw, index):
    """Validate structure and normalize one sample.

    Structural problems and bad numbers raise InputError. Unknown or missing
    controls are recorded on the sample and make its pair ineligible later.
    """
    if not isinstance(raw, dict):
        raise InputError("line {}: sample must be a JSON object".format(index))
    sid = raw.get("sample_id")
    if not isinstance(sid, str) or not sid.strip():
        raise InputError("line {}: sample_id is required".format(index))
    sid = sid.strip()

    role = raw.get("role")
    if role not in ROLES:
        raise InputError("{}: role must be one of {}".format(sid, ROLES))
    pair_id = raw.get("pair_id")
    if not isinstance(pair_id, str) or not pair_id.strip():
        raise InputError("{}: pair_id is required".format(sid))

    issues = []

    scenario = raw.get("scenario")
    if not known(scenario):
        issues.append("scenario missing or unknown")

    websites = []
    if not isinstance(raw.get("websites"), list) or not raw["websites"]:
        issues.append("websites missing or empty")
    else:
        websites = _text_list(raw["websites"], "websites", sid)

    tabs = raw.get("tabs")
    if isinstance(tabs, bool) or not isinstance(tabs, int) or tabs not in TAB_LADDER:
        issues.append("tabs must be one of {}".format(TAB_LADDER))

    adblock = raw.get("adblock")
    if not isinstance(adblock, bool):
        issues.append("adblock missing or not boolean")

    treatment = raw.get("treatment")
    if treatment is not None:
        if not isinstance(treatment, str) or not known(treatment):
            raise InputError("{}: treatment must be a known string when present".format(sid))
        treatment = treatment.strip()
        if treatment not in TREATMENTS:
            raise InputError(
                "{}: treatment must be one of {} or absent".format(sid, TREATMENTS)
            )

    extensions = []
    if not isinstance(raw.get("extensions"), list):
        issues.append("extensions missing or not a list")
    else:
        extensions = _text_list(raw["extensions"], "extensions", sid)

    security = raw.get("security")
    if not known(security):
        issues.append("security missing or unknown")

    measurement_basis = raw.get("measurement_basis")
    if not known(measurement_basis):
        issues.append("measurement_basis missing or unknown")

    measurement_time = raw.get("measurement_time")
    if not known(measurement_time):
        issues.append("measurement_time missing or unknown")

    functional = raw.get("functional_equivalence")
    if not isinstance(functional, bool):
        issues.append("functional_equivalence missing or not boolean")

    product = raw.get("product")
    version = raw.get("version")
    platform = raw.get("platform")
    if product is not None and not isinstance(product, str):
        raise InputError("{}: product must be a string".format(sid))
    if version is not None and not isinstance(version, str):
        raise InputError("{}: version must be a string".format(sid))
    if platform is not None and not isinstance(platform, str):
        raise InputError("{}: platform must be a string".format(sid))

    value_bytes = _positive_number(raw.get("value_bytes"), "value_bytes", sid)
    state_loss = _non_negative_int(raw.get("state_loss", 0), "state_loss", sid)

    sample = {
        "sample_id": sid,
        "role": role,
        "pair_id": pair_id.strip(),
        "scenario": scenario if isinstance(scenario, str) else None,
        "websites": websites,
        "tabs": tabs if isinstance(tabs, int) and not isinstance(tabs, bool) else None,
        "adblock": adblock if isinstance(adblock, bool) else None,
        "treatment": treatment if isinstance(treatment, str) and known(treatment) else None,
        "extensions": extensions,
        "security": security if isinstance(security, str) else None,
        "measurement_basis": measurement_basis if isinstance(measurement_basis, str) else None,
        "measurement_time": measurement_time if isinstance(measurement_time, str) else None,
        "measurement_window": raw.get("measurement_window"),
        "functional_equivalence": functional if isinstance(functional, bool) else None,
        "product": product.strip() if isinstance(product, str) and known(product) else None,
        "version": version.strip() if isinstance(version, str) and known(version) else None,
        "platform": platform.strip() if isinstance(platform, str) and known(platform) else None,
        "comparison_id": raw.get("comparison_id")
        if isinstance(raw.get("comparison_id"), str) and known(raw.get("comparison_id"))
        else None,
        "value_bytes": value_bytes,
        "state_loss": state_loss,
        "issues": issues,
    }
    return sample


def read_samples(path):
    """Read and structurally validate normalized JSONL samples."""
    if path == "-":
        lines = sys.stdin.read().splitlines()
        origin = "<stdin>"
    else:
        origin = str(path)
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()

    samples = []
    seen_ids = set()
    seen_roles = set()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise InputError("{}:{}: invalid JSON: {}".format(origin, number, exc))
        sample = parse_sample(raw, number)
        if sample["sample_id"] in seen_ids:
            raise InputError("duplicate sample_id: {}".format(sample["sample_id"]))
        seen_ids.add(sample["sample_id"])
        key = (sample["pair_id"], sample["role"])
        if key in seen_roles:
            raise InputError(
                "duplicate {} sample in pair {}".format(sample["role"], sample["pair_id"])
            )
        seen_roles.add(key)
        samples.append(sample)
    return samples


def _same_identity(a, b):
    same_browser = (
        known(a["product"])
        and known(a["version"])
        and known(a["platform"])
        and a["product"] == b["product"]
        and a["version"] == b["version"]
        and a["platform"] == b["platform"]
    )
    if same_browser:
        return "same-browser"
    if known(a["comparison_id"]) and a["comparison_id"] == b["comparison_id"]:
        return "explicit"
    return None


def _adblock_is_declared_treatment(a, b):
    """True only for the explicit pairing where adblock IS the treatment.

    ``adblock`` is normally a control that must match. The single exception is a
    pair where both samples declare ``treatment == "adblock"``, the baseline has
    ``adblock`` false and the candidate has ``adblock`` true. Anything else
    (missing or one-sided declaration, differing values, reversed roles, equal
    adblock) keeps the mismatch check and the normal eligibility rules.
    """
    return (
        a["treatment"] == "adblock"
        and b["treatment"] == "adblock"
        and a["role"] == "baseline"
        and b["role"] == "candidate"
        and a["adblock"] is False
        and b["adblock"] is True
    )


def _pair_reasons(a, b):
    reasons = []
    reasons.extend(a["issues"])
    reasons.extend(b["issues"])

    adblock_mismatch = a["adblock"] != b["adblock"] and not _adblock_is_declared_treatment(a, b)

    checks = (
        ("scenario mismatch", a["scenario"] != b["scenario"]),
        ("websites mismatch", sorted(a["websites"]) != sorted(b["websites"])),
        ("tab count mismatch", a["tabs"] != b["tabs"]),
        ("adblock mismatch", adblock_mismatch),
        ("extensions mismatch", sorted(a["extensions"]) != sorted(b["extensions"])),
        ("security mismatch", a["security"] != b["security"]),
        ("measurement basis mismatch", a["measurement_basis"] != b["measurement_basis"]),
    )
    for reason, failed in checks:
        if failed:
            reasons.append(reason)

    window_a, window_b = a["measurement_window"], b["measurement_window"]
    if known(window_a) or known(window_b):
        if not known(window_a) or not known(window_b) or window_a != window_b:
            reasons.append("measurement window mismatch or unknown")

    if a["functional_equivalence"] is not True or b["functional_equivalence"] is not True:
        reasons.append("functional equivalence not confirmed on both sides")

    if a["state_loss"] or b["state_loss"]:
        reasons.append("state loss observed; pair is not functionally equivalent")

    identity = _same_identity(a, b)
    if identity is None:
        reasons.append("browser/platform identity is not matched or explicitly declared")

    return reasons, identity


def _threshold_block(savings):
    block = {}
    for threshold in THRESHOLDS:
        reached = sum(1 for saving in savings if saving >= threshold)
        block[str(threshold)] = {
            "reached": reached,
            "eligible": len(savings),
            "pct": round(100.0 * reached / len(savings), 3) if savings else None,
        }
    return block


def _median(values):
    return round(statistics.median(values), 4) if values else None


def evaluate(samples):
    """Return the comparison report for already-parsed samples."""
    by_pair = defaultdict(dict)
    for sample in samples:
        by_pair[sample["pair_id"]][sample["role"]] = sample

    eligible = []
    ineligible = []
    unpaired = []
    identity_counts = defaultdict(int)

    for pair_id in sorted(by_pair):
        pair = by_pair[pair_id]
        if "baseline" not in pair or "candidate" not in pair:
            missing = [role for role in ROLES if role not in pair]
            unpaired.append({"pair_id": pair_id, "missing": missing})
            continue
        baseline, candidate = pair["baseline"], pair["candidate"]
        reasons, identity = _pair_reasons(baseline, candidate)
        if reasons:
            ineligible.append({"pair_id": pair_id, "reasons": sorted(set(reasons))})
            continue
        baseline_bytes = baseline["value_bytes"]
        saving = 100.0 * (1.0 - candidate["value_bytes"] / baseline_bytes)
        identity_counts[identity] += 1
        eligible.append(
            {
                "pair_id": pair_id,
                "tabs": baseline["tabs"],
                "scenario": baseline["scenario"],
                "baseline_bytes": baseline_bytes,
                "candidate_bytes": candidate["value_bytes"],
                "saving_pct": saving,
                "baseline_state_loss": baseline["state_loss"],
                "candidate_state_loss": candidate["state_loss"],
                "identity": identity,
            }
        )

    savings = [item["saving_pct"] for item in eligible]

    by_tabs = {}
    for tabs in TAB_LADDER:
        group = [item for item in eligible if item["tabs"] == tabs]
        group_savings = [item["saving_pct"] for item in group]
        by_tabs[str(tabs)] = {
            "eligible_pairs": len(group),
            "median_saving_pct": _median(group_savings),
            "thresholds": _threshold_block(group_savings),
        }

    baseline_loss = sum(sample["state_loss"] for sample in samples if sample["role"] == "baseline")
    candidate_loss = sum(
        sample["state_loss"] for sample in samples if sample["role"] == "candidate"
    )

    report = {
        "totals": {
            "samples": len(samples),
            "pairs": len(by_pair),
            "eligible_pairs": len(eligible),
            "ineligible_pairs": len(ineligible),
            "unpaired_pairs": len(unpaired),
            "baseline_samples": sum(1 for s in samples if s["role"] == "baseline"),
            "candidate_samples": sum(1 for s in samples if s["role"] == "candidate"),
        },
        "identity": dict(identity_counts),
        "median_paired_saving_pct": _median(savings),
        "thresholds": _threshold_block(savings),
        "by_tabs": by_tabs,
        "state_loss": {
            "baseline_state_loss_total": baseline_loss,
            "candidate_state_loss_total": candidate_loss,
            "eligible_pairs_with_loss": sum(
                1 for item in eligible if item["baseline_state_loss"] or item["candidate_state_loss"]
            ),
            # Complete pairs with loss on either side. Each is ineligible; it may
            # also carry other reasons. Unpaired samples are not counted here.
            "pairs_excluded_for_loss": sum(
                1
                for pair in by_pair.values()
                if len(pair) == 2 and any(sample["state_loss"] for sample in pair.values())
            ),
            "note": "pairs with state loss on either side are ineligible; loss never adjusts savings",
        },
        "ineligible": ineligible,
        "unpaired": unpaired,
    }
    return report


def _pct(value):
    return "n/a" if value is None else "{}%".format(value)


def format_text(report):
    totals = report["totals"]
    lines = [
        "Stage N1.1 paired comparison",
        "samples={samples} pairs={pairs} eligible={eligible_pairs} "
        "ineligible={ineligible_pairs} unpaired={unpaired_pairs}".format(**totals),
        "median paired saving: {}".format(_pct(report["median_paired_saving_pct"])),
        "thresholds (eligible pairs only):",
    ]
    for threshold in THRESHOLDS:
        block = report["thresholds"][str(threshold)]
        lines.append(
            "  >= {}%: {}/{} ({})".format(
                threshold,
                block["reached"],
                block["eligible"],
                _pct(block["pct"]),
            )
        )
    lines.append("by tab count:")
    for tabs in TAB_LADDER:
        block = report["by_tabs"][str(tabs)]
        lines.append(
            "  tabs={t}: n={n} median={m}".format(
                t=tabs,
                n=block["eligible_pairs"],
                m=_pct(block["median_saving_pct"]),
            )
        )
    loss = report["state_loss"]
    lines.append(
        "state loss: baseline_state_loss={} candidate_state_loss={} "
        "pairs_excluded_for_loss={} eligible_pairs_with_loss={}".format(
            loss["baseline_state_loss_total"],
            loss["candidate_state_loss_total"],
            loss["pairs_excluded_for_loss"],
            loss["eligible_pairs_with_loss"],
        )
    )
    if report["ineligible"]:
        lines.append("ineligible pairs:")
        for item in report["ineligible"]:
            lines.append("  {}: {}".format(item["pair_id"], "; ".join(item["reasons"])))
    if report["unpaired"]:
        lines.append("unpaired pairs:")
        for item in report["unpaired"]:
            lines.append("  {}: missing {}".format(item["pair_id"], ", ".join(item["missing"])))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="normalized JSONL file, or - for stdin")
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    args = parser.parse_args(argv)

    try:
        samples = read_samples(args.input)
    except InputError as exc:
        print("input error: {}".format(exc), file=sys.stderr)
        return 2

    report = evaluate(samples)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
