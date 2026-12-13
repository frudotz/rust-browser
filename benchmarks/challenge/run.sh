#!/bin/bash
set -eu
: "${BRAVE_BIN:?Supply verified Brave arm64 executable}"
base=benchmarks/challenge
mkdir -p "$base/raw"
for rep in 1 2 3 4 5; do
 case "$rep" in
 1|4) arms='stock max brave';;
 2|5) arms='max brave stock';;
 3) arms='brave stock max';;
 esac
 for arm in $arms; do
  bin="${CHROME_BIN:?Supply verified Chrome 159 executable}"
  if test "$arm" = brave; then bin="$BRAVE_BIN"; fi
  out="$base/raw/$arm-$rep.jsonl"
  if test -e "$out"; then continue; fi
  if test -e "$out.failed" || test -e "$out.partial"; then echo "Archive previous attempt before replay" >&2; exit 1; fi
  if ! TEST_BROWSER="$bin" node "$base/driver.mjs" "$arm" "$rep" > "$out.partial"; then
   mv "$out.partial" "$out.failed"
   if test "$arm" = brave; then continue; fi
   exit 1
  fi
  test "$(wc -l < "$out.partial")" -eq 6
  mv "$out.partial" "$out"
 done
done
