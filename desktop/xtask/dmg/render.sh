#!/bin/bash
# Draws background.html with Chrome, at 660x400 and at twice that, and joins
# the two into background.tiff, which Finder picks from by the screen.
# From anywhere: sh xtask/dmg/render.sh [folder to leave the two PNGs in]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="${1:-$(mktemp -d)}"
port=4397
(cd "$root" && python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) &
server=$!
trap 'kill "$server" 2>/dev/null' EXIT
page="http://127.0.0.1:$port/xtask/dmg/background.html"
curl -s -o /dev/null --retry 20 --retry-delay 1 --retry-connrefused "$page"
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
for scale in 1 2; do
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor="$scale" \
    --window-size=660,400 --virtual-time-budget=4000 --screenshot="$work/background@${scale}x.png" "$page" >/dev/null 2>&1
done
# The larger one says it is 144 to the inch, which is how it is known as the same picture.
sips -s dpiWidth 144 -s dpiHeight 144 "$work/background@2x.png" >/dev/null
tiffutil -cathidpicheck "$work/background@1x.png" "$work/background@2x.png" -out "$here/background.tiff" >/dev/null 2>&1
echo "$here/background.tiff"
