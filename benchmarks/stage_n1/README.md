# Stage N1.1 — paired-sample comparison tool

A reusable, standard-library-only Python tool that compares already-collected
browser footprint samples. It does **not** run a browser, touch the network,
change profiles, or modify system settings. It consumes normalized JSONL and
answers one conservative question: *on matched samples only, what is the median
paired saving, and how many eligible pairs clear 40/50/56/70 percent?*

The second half of this directory is an adapter that turns the existing
`benchmarks/challenge/raw/*.jsonl` evidence into the normalized schema, so the
tool is demonstrated on real data without re-running anything.

## Files

| File | Purpose |
| --- | --- |
| `compare.py` | CLI: validate JSONL samples, pair them, compute medians/thresholds. |
| `adapt_challenge.py` | Read-only adapter for `benchmarks/challenge/raw/`. |
| `test_compare.py` | Synthetic unit tests for valid and invalid paths. |

## Normalized sample schema

One JSON object per line:

```json
{
  "sample_id": "max-1-tabs20",
  "role": "candidate",
  "pair_id": "rep-1-tabs20",
  "scenario": "fixture-tabs",
  "websites": ["benchmarks/fixtures/load.html"],
  "tabs": 20,
  "adblock": false,
  "treatment": "adblock",
  "extensions": [],
  "security": "safebrowsing-enabled;enhanced-off;...",
  "measurement_basis": "b-total-footprint",
  "measurement_time": "2026-12-13",
  "functional_equivalence": true,
  "product": "Brave",
  "version": "1.101.63",
  "platform": "macOS-arm64",
  "comparison_id": "chrome-159-vs-brave-159",
  "value_bytes": 800000000,
  "state_loss": 0
}
```

`role` is `baseline` or `candidate`; `tabs` must be one of `1, 5, 10, 20, 50,
100`. `value_bytes` must be a finite number greater than zero. `state_loss` is a
non-negative integer count of **tabs** whose state was lost or cannot be shown
to be intact (see the adapter section). Process churn is not state loss.

`measurement_window` is optional. If either side of a pair declares it, both
must declare the same value.

`treatment` is optional and names the one intentional difference between the
arms. The only known value is `adblock`. When **both** sides of a pair declare
`treatment: "adblock"`, `baseline.adblock` is `false` and `candidate.adblock`
is `true`, the adblock-mismatch control check is skipped (the N3 blocking
experiment treats adblock as its treatment). In every other case — field
absent, declared on one side only, an unknown value, equal adblock values or
reversed roles — adblock remains a mandatory control that must match. All other
controls stay mandatory regardless of `treatment`.

## Eligibility rules

A pair is scored only when **all** of the following hold:

- both `baseline` and `candidate` samples exist for the same `pair_id`;
- `scenario`, `websites`, `tabs`, `adblock`, `extensions`, `security` and
  `measurement_basis` match (see `treatment` above for the only adblock
  exception);
- `measurement_time` is known (and `measurement_window` matches, if declared);
- `functional_equivalence` is explicitly `true` on both sides;
- browser identity matches on `product` + `version` + `platform`, **or** both
  sides share an explicit `comparison_id` for a declared cross-browser pairing;
- no control is missing or marked `unknown` / `n/a` / `?`.

Any missing or unknown control makes the pair ineligible and it is listed with
reasons. It never contributes to a median or a threshold count.

These are **input errors**, not ineligible pairs:

- malformed JSON, missing `sample_id` / `pair_id` / `role`;
- duplicate `sample_id`, or two samples with the same `pair_id` + `role`;
- non-numeric, non-finite, zero or negative `value_bytes`;
- a negative or non-integer `state_loss`.

Unpaired samples are reported separately and are never scored. State loss (lost
tab state) on **either** side makes the pair ineligible ("state loss
observed; pair is not functionally equivalent"): a saving obtained while state
may have been lost belongs to the feature-loss category, not to the
equivalent-functionality result. Loss totals are still reported per arm and are
**never** folded into a saving.

Savings are computed per matched pair as:

```text
100 * (1 - candidate_value_bytes / baseline_value_bytes)
```

and the report gives the median across eligible pairs. Thresholds are counts of
eligible pairs at or above 40, 50, 56 and 70 percent.

## Usage

Run the tests:

```sh
cd benchmarks/stage_n1
python3 -m unittest -v test_compare
```

Demonstrate the valid path on existing challenge evidence (Chrome stock vs max):

```sh
cd benchmarks/stage_n1
python3 adapt_challenge.py ../../benchmarks/challenge/raw --arms stock,max \
  > /tmp/n1_stock_max.jsonl
python3 compare.py /tmp/n1_stock_max.jsonl
python3 compare.py /tmp/n1_stock_max.jsonl --json
```

Read from stdin with `-`:

```sh
python3 compare.py - < /tmp/n1_stock_max.jsonl
```

Explore the under-powered Brave arm separately (one candidate arm per run):

```sh
python3 adapt_challenge.py ../../benchmarks/challenge/raw --arms stock,brave \
  > /tmp/n1_stock_brave.jsonl
python3 compare.py /tmp/n1_stock_brave.jsonl
```

The adapter accepts exactly `stock` plus **one** candidate arm per invocation
because pair ids are keyed by repetition and tab count. The `*.jsonl.failed`
timeout files are ignored by construction and remain documented as attempts
evidence in `benchmarks/challenge/`.

## Demonstrated results from existing evidence

Command above, `--arms stock,max`, produced 60 samples / 30 pairs / 30 eligible
pairs (5 repetitions × 6 tab counts), 0 ineligible, 0 unpaired:

| tabs | eligible pairs | median paired saving |
| ---: | ---: | ---: |
| 1 | 5 | +0.502% |
| 5 | 5 | −0.204% |
| 10 | 5 | −0.660% |
| 20 | 5 | +0.051% |
| 50 | 5 | −0.133% |
| 100 | 5 | −0.066% |
| **all** | **30** | **−0.148%** |

Thresholds over all eligible pairs: `>=40% 0/30`, `>=50% 0/30`, `>=56% 0/30`,
`>=70% 0/30`. In other words, the existing Chrome stock-vs-max evidence does
**not** demonstrate the stage's savings thresholds at any tab count.

Cross-check: the per-tab medians and the median total footprint in MiB match
`benchmarks/challenge/summary.csv` (`p50_saving_pct` and `total`) to the
published precision (for example tab 1: 0.502%, 308.561 MiB; tab 100:
−0.066%, 2443.597 MiB baseline / 2447.082 MiB candidate).

### State loss vs process churn (N1.2)

An earlier version of the adapter counted every PID present in snapshot `a`
but gone in `b` as state loss. That excluded all 5-tab pairs, because in every
5-tab record (stock and max, all reps) exactly one renderer PID disappeared.
Checked against the driver's `frames` tab-to-PID mapping (verified facts, all
78 published records):

- every tab's renderer PID is present in both `a` and `b` in all 78 records.
  `frames` is captured by a trace taken *after* `b`, so continuity is inferred
  from that PID being present in both snapshots together with the driver's
  post-`b` marker check below;
- the 10 disappearing PIDs (5-tab, stock and max) are never mapped to a tab.
  Each is a 12–14 MiB renderer whose PID is just above the last tab's PID
  (+1 in 9 records, +3 in one), and `b` instead holds a new ~12 MiB renderer
  plus one ~19 MiB renderer. This is
  consistent with Chromium's spare renderer being consumed and recreated;
  the exact trigger is not established;
- the driver (`benchmarks/challenge/driver.mjs`) aborts a sample unless every
  tab keeps its JS marker, DOM item count and text after `b`, so every
  published record already carries verified tab state.

The adapter therefore counts state loss per tab (unmapped, or renderer missing
from `a` or `b`) and emits PID churn as a separate, informational
`process_churn` field that `compare.py` does not read. With this definition no
published pair has state loss.

Exploratory Brave comparison (`stock,brave`) has only 3 valid repetitions
(reps 3, 4 and 5; reps 1 and 2 timed out and are excluded). A 2026-12-14
re-attempt of rep 1 (attempts 6–7, unsandboxed orchestrator shell, verified
binary) failed twice at the same `Target.getTargets` stage and rep 2 was not
re-attempted, so the section below is unchanged; see
`benchmarks/challenge/attempts.csv` and the challenge README error log. Each
valid rep covers all six tab counts, giving 18 eligible pairs. This is **not**
a full result because the protocol requires 5 repetitions. The eligible pairs yield medians of
+17.937% (1 tab), +15.494% (5), +13.219% (10), +9.193% (20), +5.360% (50),
+4.183% (100), and 0/18 pairs at every threshold. The 12 missing
candidate pairs are reported as unpaired, not scored.

## Interpretation limits

- No fabricated, interpolated or extrapolated values. Only eligible, matched,
  already-recorded samples contribute.
- The adapter derives only `value_bytes` (sum of `footprint` in snapshot `b`)
  `state_loss` (tabs not continuously mapped to a live renderer, see above)
  and `process_churn` (PIDs in `a` but not `b`, informational); everything else comes from the
  published challenge protocol in `benchmarks/challenge/README.md`.
- Adblock, extension and security values reflect the documented challenge
  configuration. The tool verifies that both sides agree; it does not re-run
  the environment to prove it.
- This directory adds no live benchmark and makes no claim beyond the evidence
  it reads.
