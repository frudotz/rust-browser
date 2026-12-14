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

## Limits

- Synthetic request mix and sizes: no assertion about real pages, bytes saved,
  or performance follows from any number measured here.
- No browser is launched, no network is used, and no real filter list is loaded.
- Savings claims require the recorded-page measurement design in
  [docs/research/n3-native-content-blocking.md](../../docs/research/n3-native-content-blocking.md),
  not this fixture.
