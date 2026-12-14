#!/usr/bin/env python3
"""Adapt existing Stage N1 challenge raw evidence into normalized samples.

This does not run any browser. It reads the already-published JSONL records in
``benchmarks/challenge/raw`` and emits the schema consumed by ``compare.py``.

Derived fields are limited to what the challenge README and raw records
actually established:

* value is the sum of the ``footprint`` of every process in snapshot ``b``;
* state loss is tab-level: the number of tabs whose renderer PID (from the
  driver's ``frames`` tab-to-PID mapping) is unmapped, or is missing from
  snapshot ``a`` or ``b``. Tabs absent from ``frames`` also count as lost. The
  driver additionally aborts a sample unless every tab keeps its JS marker and
  DOM content, so a published record already implies verified tab state;
* process churn (PIDs in ``a`` but gone in ``b``) is emitted separately as
  ``process_churn``. It includes non-tab processes such as a spare renderer and
  is informational only: it is not state loss and is not read by compare.py;
* scenario, websites, adblock, extensions, security, measurement basis and time
  come from the documented challenge protocol.

Failed attempts (``*.jsonl.failed``) are deliberately not treated as samples.
They remain separate evidence in ``attempts.csv`` and the challenge README.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXPECTED_VERSION = "Chrome/159.0.8154.59"
TAB_LADDER = (1, 5, 10, 20, 50, 100)
ARMS = ("stock", "max", "brave")


def total_footprint(processes):
    return sum(int(process["footprint"]) for process in processes.values())


def state_loss(record):
    """Tabs whose renderer was not continuously present across a and b."""
    frames = record.get("frames")
    if not isinstance(frames, list):
        raise ValueError("record has no frames tab-to-PID mapping")
    if len(frames) > record["n"]:
        raise ValueError("frames has more entries than tabs")
    a, b = record.get("a"), record.get("b")
    if not isinstance(a, dict) or not isinstance(b, dict):
        raise ValueError("record is missing snapshot a or b")
    lost = max(record["n"] - len(frames), 0)
    for frame in frames:
        pid = frame[0] if isinstance(frame, list) and frame else None
        if pid is None or str(pid) not in a or str(pid) not in b:
            lost += 1
    return lost


def process_churn(record):
    return len(set(record["a"]) - set(record["b"]))


def sample_identity(arm):
    if arm == "brave":
        return {
            "product": "Brave",
            "version": "1.101.63",
            "platform": "macOS-arm64",
            "comparison_id": "chrome-159-vs-brave-159",
        }
    return {
        "product": "Chrome",
        "version": EXPECTED_VERSION,
        "platform": "macOS-arm64",
        # Stock is the baseline for both comparisons. Same-browser pairs use
        # product/version/platform, cross-browser pairs use this declaration.
        "comparison_id": "chrome-159-vs-brave-159",
    }


def adapt_record(record, arm, rep):
    n = record["n"]
    if record["version"] != EXPECTED_VERSION:
        raise ValueError("unexpected version: {}".format(record["version"]))
    if n not in TAB_LADDER:
        raise ValueError("unsupported tab count: {}".format(n))
    if record["pressure"] < 20:
        raise ValueError("pressure below protocol minimum: {}".format(record["pressure"]))
    if record["prefs"]["safebrowsing.enabled"] != [True, True]:
        raise ValueError("safebrowsing.enabled did not match the protocol")
    if record["prefs"]["safebrowsing.enhanced"] != [False, False]:
        raise ValueError("safebrowsing.enhanced did not match the protocol")

    identity = sample_identity(arm)
    return {
        "sample_id": "{}-{}-tabs{}".format(arm, rep, n),
        "role": "baseline" if arm == "stock" else "candidate",
        "pair_id": "rep-{}-tabs{}".format(rep, n),
        "scenario": "fixture-tabs",
        "websites": ["benchmarks/fixtures/load.html"],
        "tabs": n,
        "adblock": False,
        "extensions": [],
        "security": "safebrowsing-enabled;enhanced-off;site-isolation-default;sandbox-default",
        "measurement_basis": "b-total-footprint",
        "measurement_time": "2026-12-13",
        "functional_equivalence": True,
        "product": identity["product"],
        "version": identity["version"],
        "platform": identity["platform"],
        "comparison_id": identity["comparison_id"],
        "value_bytes": total_footprint(record["b"]),
        "state_loss": state_loss(record),
        "process_churn": process_churn(record),
        "source": "benchmarks/challenge/raw/{}-{}.jsonl".format(arm, rep),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "raw_dir",
        nargs="?",
        default="benchmarks/challenge/raw",
        help="challenge raw directory (default: benchmarks/challenge/raw)",
    )
    parser.add_argument(
        "--arms",
        default="stock,max",
        help="comma-separated arms to convert (default: stock,max)",
    )
    args = parser.parse_args(argv)

    arms = [arm.strip() for arm in args.arms.split(",") if arm.strip()]
    unknown = sorted(set(arms) - set(ARMS))
    if unknown:
        parser.error("unknown arms: {}".format(", ".join(unknown)))
    # Pair ids are per repetition and tab count, so one run may contain only
    # one candidate arm. Convert each candidate comparison separately.
    if len(arms) != len(set(arms)) or "stock" not in arms or len(arms) != 2:
        parser.error("--arms must be exactly stock plus one candidate arm")

    raw_dir = Path(args.raw_dir)
    emitted = 0
    for arm in arms:
        for rep in range(1, 6):
            path = raw_dir / "{}-{}.jsonl".format(arm, rep)
            if not path.exists():
                print("skipping missing {}".format(path), file=sys.stderr)
                continue
            with path.open(encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("arm") != arm or str(record.get("rep")) != str(rep):
                        raise ValueError("arm/rep mismatch in {}".format(path))
                    sample = adapt_record(record, arm, rep)
                    print(json.dumps(sample, sort_keys=True))
                    emitted += 1

    if emitted == 0:
        print("no samples were emitted", file=sys.stderr)
        return 1
    print(
        "adapted {} samples from {} arms".format(emitted, len(arms)),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
