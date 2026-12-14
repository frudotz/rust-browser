# N3 synthetic blocking fixture

**SYNTHETIC. This is a mechanism check only. It cannot support real-world
savings claims.** Every ad, tracker and first-party byte here is fabricated; no
real page, request or filter list is reproduced.

## What it is

A loopback-only, deterministic HTTP fixture for checking that a filter list
blocks the intended hosts and that request counts / transferred bytes can be
read off a request log.

- `server.py` — stdlib `http.server` bound to `127.0.0.1` only. It routes on the
  `Host` header so fake hosts (`ads.example-ads.test`,
  `track.example-metrics.test`, `cdn.example-adnet.test`) reach it after the
  browser maps them with `--host-resolver-rules`. It serves
  `/publisher.html?tab=N` (first-party page with `<p id="doc">N</p>` and 200
  `<li>` rows) plus script, image, iframe and XHR subresources. Bodies are
  derived deterministically from `manifest.json`'s seed, host and path.
- `manifest.json` — host roles, the 200-item page shape, and every resource's
  count/size. This is the single source of truth for sizes.
- `lists/frozen.txt` — ABP-syntax list that blocks exactly the three fake
  ad/tracker hosts. `publisher.test` is never matched.
- `MANIFEST.sha256` — pins `manifest.json` and `lists/frozen.txt`.
- `verify_manifest.py` — exits non-zero on any hash mismatch or missing file.

## Request log

Each request appends one JSON line:

```json
{"bytes": 65536, "host": "ads.example-ads.test", "path": "/ads/sky.png", "status": 200, "ts": 1765...}
```

Request counts and transferred bytes are computed from these lines. Blocked
requests are those the browser never issues; the log does not infer them.

## Usage

```sh
python3 benchmarks/n3_blocking/server.py --log /tmp/n3-requests.jsonl
# prints {"url": "http://127.0.0.1:<port>/", ...}; make requests with Host set

python3 benchmarks/n3_blocking/verify_manifest.py
python3 benchmarks/n3_blocking/test_n3_fixture.py
```

The browser runner is a separate task and is intentionally not included.

## A/B orchestration

`run_ab.py` drives the whole synthetic A/B through one local enforcement proxy.
For every repetition and every tab count it runs the `off` arm (proxy started
with `--disable-filter`) and the `on` arm (same proxy, frozen list active)
against the same fixture. The arm that runs first alternates with the
repetition, each arm gets a fresh browser profile, and each pair gets a fresh
request log and proxy stats file. Raw records are appended one JSON object per
line in the schema documented and validated by `adapt_n3.py`.

```sh
python3 benchmarks/n3_blocking/run_ab.py --reps 5
```

That is the full ladder (1/5/10/20/50/100 tabs) × 2 arms × 5 reps = 60 runs and
takes roughly 30–60 minutes on a laptop. `--reps N` sets the repetition count
and `--tabs 1,20` restricts the ladder; `--raw PATH` picks the output file
(it must not already exist).

Prerequisites:

- `node` on `PATH` and a local Chrome (or set `--browser-bin` / `TEST_BROWSER`).
- macOS `memory_pressure`; every run is gated on `memory_pressure >= 20`.
- The enforcement proxy example. `run_ab.py` builds it once with
  `cargo build --release -p rb-net-proxy --example n3_proxy` and then runs each
  arm with
  `--listen 127.0.0.1:<port> --list benchmarks/n3_blocking/lists/frozen.txt
  [--disable-filter] --allow-loopback-upstream 127.0.0.1:<fixture-port>
  --stats-file <stats.json>`.
- The fixture manifest must verify (`verify_manifest.py` runs first).

If the proxy example is missing, the runner **fails closed**: it exits
non-zero, names the `cargo run -p rb-net-proxy --example n3_proxy` hook as
missing, and writes no records. It never fabricates blocking numbers.

Recorded fields: `arm`, `rep`, `n`, `prefs`, `a`, `b`, `frames`,
`first_party_ok`, `requests_total`, `requests_blocked` (proxy stats),
`bytes_transferred` (fixture log), `load_ms`, `pressure`.

Unit tests for the orchestration logic (no browser and no proxy are launched):

```sh
python3 benchmarks/n3_blocking/test_run_ab.py
python3 benchmarks/n3_blocking/test_adapt_n3.py
```

## Limits

- Synthetic request mix and sizes: no assertion about real pages, bytes saved,
  or performance follows from any number measured here.
- No browser is launched, no network is used, and no real filter list is loaded.
- Savings claims require the recorded-page measurement design in
  [docs/research/n3-native-content-blocking.md](../../docs/research/n3-native-content-blocking.md),
  not this fixture.
