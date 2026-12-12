#!/bin/bash
set -eu
for rep in 1 2 3 4 5; do
 for mode in active background agent js webgl media game; do
  out="benchmarks/raw/$mode-$rep.jsonl"
  if test -f "$out.ok"; then python3 benchmarks/validate.py "$out"; continue; fi
  if test -f "$out"; then echo "Archive prior run before rerunning $out"; exit 1; fi
  node benchmarks/chrome.mjs "$mode" 100 "$rep" > "$out" 2>"$out.log"
  python3 benchmarks/validate.py "$out"
  touch "$out.ok"
 done
done
