#!/usr/bin/env bash
# Puts function names on a macOS crash report of Orbit Browser.
#
# Usage: symbolize-crash.sh                          lists the browser's reports
#        symbolize-crash.sh <report.ips> [binary]    prints the browser's frames
#
# Without a binary it looks the crashed image's UUID up in the dSYMs that
# `xtask publish` keeps for every release, in ORBIT_RELEASES_DIR (by default
# ~/Library/Application Support/Orbit Browser Releases), so a report from any
# published release can be read on any Mac that has that folder. A report from
# a build that was never published falls back to target/debug/orbit-browser,
# or orbit-browser_helper for a helper's report, which has to be the same build.
# Frames in the Chromium Embedded Framework need the matching
# cef_binary_*_release_symbols download from cef-builds.
set -euo pipefail

REPORTS="$HOME/Library/Logs/DiagnosticReports"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RELEASES="${ORBIT_RELEASES_DIR:-$HOME/Library/Application Support/Orbit Browser Releases}"

report="${1:-}"
if [[ -z "$report" ]]; then
  find "$REPORTS" -maxdepth 2 -iname '*orbit*.ips' -print | sort
  exit 0
fi
if [[ ! -f "$report" ]]; then
  echo "No report at '$report'" >&2
  exit 1
fi

# An .ips file is a line of JSON and then JSON with the threads in it. Each frame
# names an image by index and gives an offset into it, which atos takes on top
# of the address the binary is linked at. The first line printed is the UUID of
# the image those frames are in.
frames="$(/usr/bin/python3 - "$report" <<'PYTHON'
import json, sys

text = open(sys.argv[1]).read()
body = json.loads(text[text.index("\n") + 1:])
images = body["usedImages"]
uuid = None
offsets = []
for thread in body["threads"]:
    if thread.get("triggered"):
        for frame in thread["frames"]:
            image = images[frame["imageIndex"]]
            if image.get("name", "").startswith("orbit-browser"):
                uuid = uuid or image.get("uuid", "")
                offsets.append(str(frame["imageOffset"]))
print(uuid or "none")
print("\n".join(offsets))
PYTHON
)"
uuid="$(head -n 1 <<<"$frames")"
offsets="$(tail -n +2 <<<"$frames")"

# uuids.txt lines are "UUID ARCH PATH", the path relative to the version folder.
find_kept_dsym() {
  local list line
  [[ -d "$RELEASES" && "$uuid" =~ ^[0-9A-Fa-f-]+$ ]] || return 1
  for list in "$RELEASES"/*/uuids.txt; do
    [[ -f "$list" ]] || continue
    line="$(grep -i -m 1 "^$uuid " "$list" || true)"
    if [[ -n "$line" ]]; then
      echo "$(dirname "$list")/$(cut -d' ' -f3- <<<"$line")"
      return 0
    fi
  done
  return 1
}

binary="${2:-}"
if [[ -z "$binary" ]]; then
  if binary="$(find_kept_dsym)"; then
    echo "Symbols from $binary" >&2
  else
    default="orbit-browser"
    if grep -q '"procName" *: *"orbit-browser Helper' "$report" 2>/dev/null; then
      default="orbit-browser_helper"
    fi
    binary="$ROOT/target/debug/$default"
    echo "No kept dSYM in $RELEASES has UUID $uuid; trying $binary" >&2
  fi
fi
if [[ ! -f "$binary" ]]; then
  echo "No binary at '$binary'" >&2
  exit 1
fi

arch="$(lipo -archs "$binary" | cut -d' ' -f1)"
base=$((0x100000000))
for offset in $offsets; do
  atos -arch "$arch" -o "$binary" -l "$(printf '0x%x' "$base")" "$(printf '0x%x' $((base + offset)))"
done
