#!/usr/bin/env python3
"""Notices when Chrome or CEF has shipped something the repo has not picked up.

Chrome ships security fixes about weekly. CEF follows with a build, and the
cef crate with bindings for it. This compares what the repo pins (Cargo.lock's
cef crate, and scripts/build-cef-codecs.sh) with:

  - CEF's build index, the newest stable build for Apple Silicon
  - the cef crate on crates.io
  - Chrome's current stable release for Mac

When anything is newer it opens a GitHub issue labelled cef-update, or updates
the one already open, saying what is new. A source that cannot be reached is
mentioned and otherwise skipped: an outage is not a reason to fail.

    python3 scripts/cef_watch.py            # report, and open or update the issue
    python3 scripts/cef_watch.py --dry-run  # only print the report

.github/workflows/cef-watch.yml runs it daily. Standard library only; `gh` does
the GitHub part, with GH_TOKEN from the workflow.
"""

import argparse
import datetime
import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
INDEX_URL = "https://cef-builds.spotifycdn.com/index.json"
CRATE_URL = "https://crates.io/api/v1/crates/cef"
CHROME_URL = (
    "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Mac&num=1"
)
PLATFORM = "macosarm64"
LABEL = "cef-update"
TITLE = "CEF update available"
MARKER = "cef-watch"
# crates.io asks automated clients to say what they are.
USER_AGENT = "cef-watch (scheduled GitHub Actions job)"

# Anything from the network goes into an issue only if it looks like this.
VERSION_TEXT = re.compile(r"^[0-9]+(\.[0-9]+)*([+-][0-9A-Za-z.+-]+)?$")


def numbers(version):
    """The leading dotted numbers of a version: "156.0.15+gcf671c0" -> (156, 0, 15)."""
    match = re.match(r"^[0-9]+(\.[0-9]+)*", version or "")
    if not match:
        raise ValueError(f"not a version: {version!r}")
    return tuple(int(part) for part in match.group(0).split("."))


def safe(version):
    return isinstance(version, str) and bool(VERSION_TEXT.match(version))


# What the repo pins.


def cargo_lock_pin(text):
    """The cef crate's version in Cargo.lock, like "156.3.0+156.0.15"."""
    match = re.search(r'^name = "cef"\nversion = "([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else None


def codecs_script_pin(text):
    match = re.search(r"^CEF_VERSION=([0-9.]+)\s*$", text, re.MULTILINE)
    return match.group(1) if match else None


def crate_cef_version(crate_version):
    """The CEF a crate version binds, from its build metadata."""
    _, plus, cef = crate_version.partition("+")
    return cef if plus else None


def read_pin(root=None):
    root = root or ROOT
    lock = cargo_lock_pin((root / "Cargo.lock").read_text())
    if not lock or not crate_cef_version(lock):
        raise SystemExit("Cargo.lock has no cef package with a CEF version")
    script = root / "scripts/build-cef-codecs.sh"
    codecs = codecs_script_pin(script.read_text()) if script.exists() else None
    return {"crate": lock, "cef": crate_cef_version(lock), "codecs": codecs}


def oldest_pinned_cef(pin):
    """The older of the two pins, since that one decides what ships."""
    pins = [pin["cef"]] + ([pin["codecs"]] if pin.get("codecs") else [])
    return min(pins, key=numbers)


# What the sources say. Each takes parsed JSON and returns plain values.


def stable_builds(index, platform=PLATFORM):
    """Stable CEF builds for the platform, newest first, as (cef, chromium)."""
    builds = []
    for entry in index.get(platform, {}).get("versions", []):
        cef, chromium = entry.get("cef_version"), entry.get("chromium_version")
        if entry.get("channel") != "stable" or not (safe(cef) and safe(chromium)):
            continue
        builds.append((cef.split("+")[0], chromium))
    builds = sorted(set(builds), key=lambda build: numbers(build[0]), reverse=True)
    return builds


def chromium_of(builds, cef):
    for build_cef, chromium in builds:
        if numbers(build_cef) == numbers(cef):
            return chromium
    return None


def crate_versions(crate):
    """Released, unyanked cef crate versions, newest first."""
    found = []
    for version in crate.get("versions", []):
        num = version.get("num")
        if version.get("yanked") or not safe(num) or "-" in num.split("+")[0]:
            continue
        if crate_cef_version(num):
            found.append(num)
    return sorted(found, key=lambda num: numbers(crate_cef_version(num)), reverse=True)


def chrome_stable(releases):
    if isinstance(releases, list) and releases and isinstance(releases[0], dict):
        version = releases[0].get("version")
        if safe(version):
            return version
    return None


# The comparison.


def newest(items, major=None, key=lambda item: item):
    for item in items:
        if major is None or numbers(key(item))[0] == major:
            return item
    return None


def compare(pin, index=None, crate=None, chrome=None):
    """What is newer than the pin, from whichever sources answered.

    Returns {"news": [markdown lines], "state": {...}, "pinned_chromium": ...}.
    `state` names the newest thing per source, to tell later runs whether
    anything changed. A source that did not answer is None and leaves no key.
    """
    pinned = oldest_pinned_cef(pin)
    major = numbers(pinned)[0]
    builds = stable_builds(index) if index is not None else []
    pinned_chromium = chromium_of(builds, pinned)
    news, state = [], {}

    if crate is not None:
        versions = crate_versions(crate)
        newer = [v for v in versions if numbers(crate_cef_version(v)) > numbers(pinned)]
        same = newest(newer, major, key=crate_cef_version)
        if same:
            state["crate"] = same
            news.append(
                f"- **cef crate {same}** (CEF {crate_cef_version(same)}) is on crates.io. "
                "This is the one to take now: `cargo update -p cef -p cef-dll-sys`, then "
                "docs/release.md, *Bumping CEF*."
            )
        top = newest(newer)
        if top and top != same:
            state["crate_major"] = top
            news.append(
                f"- **cef crate {top}** binds a new major, CEF {crate_cef_version(top)}. "
                "A major bump changes `cef = ...` in Cargo.toml and may change handler "
                "signatures."
            )

    if index is not None:
        newer = [b for b in builds if numbers(b[0]) > numbers(pinned)]
        same = newest(newer, major, key=lambda build: build[0])
        if same:
            state["cef"] = same[0]
            news.append(
                f"- **CEF {same[0]}** (Chromium {same[1]}) is CEF's newest stable build "
                f"for {major}."
            )
        top = newest(newer, key=lambda build: build[0])
        if top and top != same:
            state["cef_major"] = top[0]
            news.append(
                f"- **CEF {top[0]}** (Chromium {top[1]}) is CEF's newest stable build, "
                "a new major."
            )

    if chrome is not None:
        stable = chrome_stable(chrome)
        if stable:
            reference = numbers(pinned_chromium) if pinned_chromium else (major,)
            ours = numbers(stable)[: len(reference)]
            if ours > reference:
                state["chrome"] = stable
                news.append(
                    f"- **Chrome {stable}** is Chrome's stable release for Mac. Its "
                    "security fixes reach this browser only through a CEF build that "
                    "carries them."
                )
    return {"news": news, "state": state, "pinned": pinned, "pinned_chromium": pinned_chromium}


def merge_state(new, old, unavailable):
    """Keeps the last known values of sources that did not answer this time,
    so an outage does not look like a change."""
    merged = dict(new)
    keys = {
        "index": ("cef", "cef_major"),
        "crate": ("crate", "crate_major"),
        "chrome": ("chrome",),
    }
    for source in unavailable:
        for key in keys[source]:
            if key in old:
                merged[key] = old[key]
    return merged


def issue_body(pin, result, unavailable, state, now):
    pinned = f"CEF {result['pinned']}"
    if result["pinned_chromium"]:
        pinned += f" (Chromium {result['pinned_chromium']})"
    lines = [
        "The CEF this repository builds with is behind. This issue is kept up to date "
        f"by `scripts/cef_watch.py`; last checked {now:%Y-%m-%d %H:%M} UTC.",
        "",
        f"**Pinned:** {pinned}. Cargo.lock has the cef crate {pin['crate']}"
        + (
            f", scripts/build-cef-codecs.sh pins CEF {pin['codecs']}."
            if pin.get("codecs")
            else "."
        ),
        "",
        "**New:**",
        "",
        *result["news"],
    ]
    if unavailable:
        lines += [
            "",
            "Could not reach: " + ", ".join(sorted(unavailable)) + ". Checked again tomorrow.",
        ]
    lines += [
        "",
        "Back up your profile before trying an engine upgrade (`scripts/backup-profile.sh`).",
        "",
        f"<!-- {MARKER} {json.dumps(state, sort_keys=True)} -->",
    ]
    return "\n".join(lines) + "\n"


def state_in(body):
    match = re.search(rf"<!-- {MARKER} (\{{.*?\}}) -->", body or "")
    if not match:
        return {}
    try:
        state = json.loads(match.group(1))
    except json.JSONDecodeError:
        return {}
    return state if isinstance(state, dict) else {}


# The outside world.


def fetch_json(url, timeout=60, attempts=2):
    """The parsed JSON at url, or None when it cannot be had."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for _ in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (OSError, ValueError) as error:
            # URLError, HTTPError and timeouts are OSErrors, bad JSON a ValueError.
            last = error
    print(f"warning: {url}: {last}", file=sys.stderr)
    return None


class GitHub:
    """The few `gh` calls this needs. GH_TOKEN comes from the environment."""

    def run(self, *args):
        return subprocess.run(
            ["gh", *args], check=True, capture_output=True, text=True
        ).stdout

    def open_issue(self):
        found = json.loads(
            self.run(
                "issue", "list", "--label", LABEL, "--state", "open",
                "--json", "number,body", "--limit", "1",
            )
            or "[]"
        )
        return found[0] if found else None

    def create(self, body):
        self.run(
            "label", "create", LABEL, "--force", "--color", "B60205",
            "--description", "A newer CEF or Chrome is out",
        )
        return self.run("issue", "create", "--title", TITLE, "--label", LABEL, "--body", body)

    def edit(self, number, body):
        self.run("issue", "edit", str(number), "--body", body)

    def comment(self, number, body):
        self.run("issue", "comment", str(number), "--body", body)


def report(github, pin, sources, now):
    """Opens, updates or leaves the issue. Returns what it did, for the log."""
    unavailable = {name for name, data in sources.items() if data is None}
    if len(unavailable) == len(sources):
        return "no source could be reached; nothing to compare"
    result = compare(pin, **sources)
    if not result["news"]:
        return f"up to date with CEF {result['pinned']}"
    existing = github.open_issue() if github else None
    old = state_in(existing["body"]) if existing else {}
    state = merge_state(result["state"], old, unavailable)
    body = issue_body(pin, result, unavailable, state, now)
    if github is None:
        return body
    if existing is None:
        return "opened " + github.create(body).strip()
    number = existing["number"]
    if state == old:
        return f"nothing new since issue #{number} was last updated"
    github.edit(number, body)
    # An edit notifies nobody, a comment does.
    github.comment(number, "Something newer is out:\n\n" + "\n".join(result["news"]))
    return f"updated issue #{number}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--dry-run", action="store_true", help="print the report, change no issue"
    )
    arguments = parser.parse_args(argv)
    pin = read_pin()
    sources = {
        "index": fetch_json(INDEX_URL),
        "crate": fetch_json(CRATE_URL),
        "chrome": fetch_json(CHROME_URL),
    }
    now = datetime.datetime.now(datetime.timezone.utc)
    github = None if arguments.dry_run else GitHub()
    print(report(github, pin, sources, now))
    return 0


if __name__ == "__main__":
    sys.exit(main())
