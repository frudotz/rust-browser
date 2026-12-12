#!/bin/bash
set -eu
for rep in 1 2 3 4 5; do
 for mode in active background agent js webgl media game; do
  out="benchmarks/raw/$mode-$rep.jsonl"
  if test -s "$out" && grep -q '"n":100,' "$out"; then continue; fi
  if ! node benchmarks/chrome.mjs "$mode" 100 "$rep" > "$out" 2>"$out.log"; then
   cat "$out.log"
   if grep -q 'resource or correctness' "$out.log"; then exit 1; fi
  fi
 done
done
