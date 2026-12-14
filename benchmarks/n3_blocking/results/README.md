# N3 synthetic content-blocking A/B — results (2026-12-14)

**Synthetic mechanism check only. Not a real-world savings claim.** The fixture
(`benchmarks/n3_blocking/`) serves loopback pages whose blocked resources are
large by construction; the byte reduction below is therefore built in.

Browser: the installed Google Chrome, version 158.0.8127.108 as of this commit (not recorded inside the raw records; the build may have auto-updated between runs, unverified).

Run: `python3 benchmarks/n3_blocking/run_ab.py --reps 5` on macOS arm64, one
orchestrator shell, nothing else heavy running (the owner's daily Chrome was
open: an uncontrolled noise source). Arms `off`/`on` go through the same
`rb-net-proxy` example; the only difference is `--disable-filter`. Order was
alternated per repetition.

Files: `raw.jsonl` (60 records), `samples.jsonl` (normalized), `summary.json`
(requests/bytes), `compare.txt` (compare.py output).

## Measured

| tabs | requests blocked (median, on) | bytes off → on |
| ---: | ---: | ---: |
| 1 | 6 | 107,915 → 13,067 |
| 5 | 30 | 539,535 → 65,295 |
| 10 | 60 | 1,079,060 → 130,580 |
| 20 | 120 | 2,158,140 → 261,180 |
| 50 | 300 | 5,395,380 → 652,980 |
| 100 | 600 | 10,790,780 → 1,305,980 |

Process-tree footprint (snapshot `b`), paired by repetition, 30/30 pairs
eligible, 0 state loss, first-party content intact in every run:
median paired saving **+1.218%** overall; per tab count 1: +1.010%, 5: +0.419%,
10: +1.210%, 20: +0.533%, 50: +1.241%, 100: +1.402%. 0/30 pairs reach 40/50/56/70%.

## Interpretation (hypotheses, not measured)

- Network bytes fell ~88% because the synthetic blocked resources are most of
  the bytes. Memory fell about 1% because the dominant cost is per-tab renderer
  baseline, which blocking small subresources barely touches in this fixture.
- Real pages with heavy ad scripts, iframes and video may behave differently;
  this experiment cannot say how. Needs recorded real-page replay (N3 backlog).
- No confidence interval was computed; 5 repetitions per cell.
