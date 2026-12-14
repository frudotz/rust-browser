#!/usr/bin/env python3
"""Adapt raw N3 synthetic-blocking records into normalized compare.py samples.

This is a pure-stdlib, read-only adapter. It launches no browser and makes no
network request; it only rewrites records produced by a future N3 runner.

Raw record schema (one JSON object per line)
--------------------------------------------
Each line is::

    {
      "arm": "off" | "on",              # blocking control; the only difference
      "rep": <int >= 1>,                # repetition index
      "n": <int>,                       # open tabs; one of 1, 5, 10, 20, 50, 100
      "prefs": {...},                   # recorded browser prefs (opaque here)
      "a": {<pid>: {"footprint": <bytes>, "role": <str>}, ...},
      "b": {<pid>: {"footprint": <bytes>, "role": <str>}, ...},
      "frames": [[<pid>, <visibility>], ...],  # tab -> renderer pid mapping
      "first_party_ok": <bool>,         # DOM marker/content check for every tab
      "requests_total": <number>,
      "requests_blocked": <number>,
      "bytes_transferred": <number>,    # from the fixture server log
      "load_ms": <number>,
      "pressure": <number>
    }

Optional identity fields ``product``, ``version``, ``platform`` and
``measurement_time`` are taken from the record when present; otherwise the
documented constants below are used. The two arms of a pair must agree on
identity, which holds by construction when both fall back to the constants.

Emitted sample schema
---------------------
One normalized line per input record, matching ``benchmarks/stage_n1/compare.py``:

* ``role`` is ``baseline`` for arm ``off`` and ``candidate`` for arm ``on``;
* ``pair_id`` is ``rep-{rep}-tabs{n}``;
* ``adblock`` is the only control that differs between the arms (``False`` for
  ``off``, ``True`` for ``on``); scenario, websites, extensions, security and
  measurement basis are identical;
* ``treatment`` is ``"adblock"`` on both arms, which is exactly the declared
  pairing ``compare.py`` accepts in place of the default adblock-must-match
  control rule;
* ``value_bytes`` is the sum of the ``footprint`` of every process in snapshot
  ``b`` (``measurement_basis`` ``b-total-footprint``);
* ``state_loss`` is the per-tab count from
  ``benchmarks/stage_n1/adapt_challenge.py`` (reused by import): tabs whose
  renderer pid is unmapped, missing from ``a`` or missing from ``b``;
* ``functional_equivalence`` is ``first_party_ok``.

``requests_total``, ``requests_blocked``, ``bytes_transferred``, ``load_ms`` and
``pressure`` are NOT part of the compare input. They are written only to the
separate summary JSON selected with ``--summary``.

Usage
-----
::

    python3 -I adapt_n3.py raw.jsonl > samples.jsonl
    python3 -I adapt_n3.py raw.jsonl --summary out.json > samples.jsonl
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

# ``python3 -I`` does not put the script directory on sys.path, so add the
# sibling stage_n1 directory explicitly before reusing its state_loss helper.
_STAGE_N1 = Path(__file__).resolve().parent.parent / "stage_n1"
if str(_STAGE_N1) not in sys.path:
    sys.path.insert(0, str(_STAGE_N1))

from adapt_challenge import state_loss  # noqa: E402

TAB_LADDER = (1, 5, 10, 20, 50, 100)
ARMS = ("off", "on")
ROLES = {"off": "baseline", "on": "candidate"}

SCENARIO = "n3-synthetic-blocking"
WEBSITES = ["publisher.test"]
SECURITY = "loopback-fixture;site-isolation-default;sandbox-default"
MEASUREMENT_BASIS = "b-total-footprint"
DEFAULT_PRODUCT = "Chrome"
DEFAULT_VERSION = "n3-synthetic-fixture-v1"
DEFAULT_PLATFORM = "macOS-arm64"
DEFAULT_MEASUREMENT_TIME = "2026-12-14"

SUMMARY_METRICS = (
    "requests_total",
    "requests_blocked",
    "bytes_transferred",
    "load_ms",
    "pressure",
)


def _required(record, field):
    if field not in record:
        raise ValueError("record is missing required field: {}".format(field))
    return record[field]


def _number(value, field):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("{} must be a number".format(field))
    if not math.isfinite(value) or value < 0:
        raise ValueError("{} must be finite and non-negative".format(field))
    return value


def _identity_text(record, field, default):
    value = record.get(field, default)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string when present".format(field))
    return value.strip()


def _validate_snapshot(snapshot, name):
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot {} must be an object of pid -> process".format(name))
    for pid, process in snapshot.items():
        if not isinstance(process, dict):
            raise ValueError("snapshot {} pid {} must be an object".format(name, pid))
        if "footprint" not in process:
            raise ValueError("snapshot {} pid {} has no footprint".format(name, pid))
        _number(process["footprint"], "snapshot {} pid {} footprint".format(name, pid))


def _validate_frames(frames):
    if not isinstance(frames, list):
        raise ValueError("frames must be a list of [pid, visibility]")
    for frame in frames:
        if not isinstance(frame, (list, tuple)) or len(frame) != 2:
            raise ValueError("each frame must be a [pid, visibility] pair")


def total_footprint(processes):
    return sum(int(process["footprint"]) for process in processes.values())


def adapt_record(record):
    """Turn one raw N3 record into a normalized compare.py sample."""
    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")

    arm = _required(record, "arm")
    if arm not in ARMS:
        raise ValueError("unknown arm: {!r}".format(arm))

    rep = _required(record, "rep")
    if isinstance(rep, bool) or not isinstance(rep, int) or rep < 1:
        raise ValueError("rep must be a positive integer")

    n = _required(record, "n")
    if isinstance(n, bool) or not isinstance(n, int) or n not in TAB_LADDER:
        raise ValueError("n must be one of {}".format(TAB_LADDER))

    prefs = _required(record, "prefs")
    if not isinstance(prefs, dict):
        raise ValueError("prefs must be an object")

    a = _required(record, "a")
    b = _required(record, "b")
    _validate_snapshot(a, "a")
    _validate_snapshot(b, "b")

    frames = _required(record, "frames")
    _validate_frames(frames)

    first_party_ok = _required(record, "first_party_ok")
    if not isinstance(first_party_ok, bool):
        raise ValueError("first_party_ok must be a boolean")

    for field in SUMMARY_METRICS:
        _number(_required(record, field), field)

    value_bytes = total_footprint(b)
    if value_bytes <= 0:
        raise ValueError("snapshot b has no positive footprint to sum")
    # state_loss expects record["n"], record["frames"], record["a"], record["b"].
    loss = state_loss(record)

    return {
        "sample_id": "{}-{}-tabs{}".format(arm, rep, n),
        "role": ROLES[arm],
        "pair_id": "rep-{}-tabs{}".format(rep, n),
        "scenario": SCENARIO,
        "websites": list(WEBSITES),
        "tabs": n,
        "adblock": arm == "on",
        "treatment": "adblock",
        "extensions": [],
        "security": SECURITY,
        "measurement_basis": MEASUREMENT_BASIS,
        "measurement_time": _identity_text(
            record, "measurement_time", DEFAULT_MEASUREMENT_TIME
        ),
        "functional_equivalence": first_party_ok,
        "product": _identity_text(record, "product", DEFAULT_PRODUCT),
        "version": _identity_text(record, "version", DEFAULT_VERSION),
        "platform": _identity_text(record, "platform", DEFAULT_PLATFORM),
        "value_bytes": value_bytes,
        "state_loss": loss,
    }


def summary_entry(record, sample):
    """Extra runner metrics that must stay out of the compare input."""
    entry = {
        "sample_id": sample["sample_id"],
        "pair_id": sample["pair_id"],
        "role": sample["role"],
        "arm": record["arm"],
        "rep": record["rep"],
        "tabs": record["n"],
    }
    for field in SUMMARY_METRICS:
        entry[field] = record[field]
    return entry


def iter_records(handle):
    for number, line in enumerate(handle, 1):
        if not line.strip():
            continue
        try:
            yield number, json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError("line {}: invalid JSON: {}".format(number, exc))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "raw_jsonl",
        help="raw N3 JSONL records, or - for stdin",
    )
    parser.add_argument(
        "--summary",
        help="write the extra runner metrics to this JSON file",
    )
    args = parser.parse_args(argv)

    if args.raw_jsonl == "-":
        handle = sys.stdin
    else:
        handle = open(args.raw_jsonl, "r", encoding="utf-8")
    try:
        samples = []
        summary = []
        for number, record in iter_records(handle):
            try:
                sample = adapt_record(record)
            except ValueError as exc:
                raise ValueError("line {}: {}".format(number, exc))
            samples.append(sample)
            summary.append(summary_entry(record, sample))
    except ValueError as exc:
        print("input error: {}".format(exc), file=sys.stderr)
        return 2
    finally:
        if handle is not sys.stdin:
            handle.close()

    if not samples:
        print("no samples were emitted", file=sys.stderr)
        return 1

    for sample in samples:
        print(json.dumps(sample, sort_keys=True))

    if args.summary:
        payload = {"scenario": SCENARIO, "records": summary}
        with open(args.summary, "w", encoding="utf-8") as out:
            json.dump(payload, out, indent=2, sort_keys=True)
            out.write("\n")

    print(
        "adapted {} samples; {} metrics go to the summary only".format(
            len(samples), len(SUMMARY_METRICS)
        ),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
