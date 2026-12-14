#!/usr/bin/env python3
"""Verify MANIFEST.sha256 pins this fixture's manifest and frozen list.

Exits 0 when every pinned file matches, 1 on any mismatch or missing file.
"""
import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PINFILE = "MANIFEST.sha256"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(root, pinfile=PINFILE):
    root = os.path.abspath(root)
    pin_path = os.path.join(root, pinfile)
    if not os.path.isfile(pin_path):
        print("MISSING %s" % pin_path, file=sys.stderr)
        return 1
    failures = []
    with open(pin_path, "r", encoding="utf-8") as fh:
        lines = [line.rstrip("\n") for line in fh if line.strip()]
    if not lines:
        print("EMPTY %s" % pin_path, file=sys.stderr)
        return 1
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            failures.append("malformed line: %r" % line)
            continue
        expected, rel = parts
        target = os.path.join(root, rel)
        if not os.path.isfile(target):
            failures.append("missing file: %s" % rel)
            continue
        actual = sha256_file(target)
        if actual != expected:
            failures.append("hash mismatch: %s" % rel)
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=HERE)
    parser.add_argument("--pinfile", default=PINFILE)
    args = parser.parse_args(argv)
    return verify(args.root, args.pinfile)


if __name__ == "__main__":
    sys.exit(main())
