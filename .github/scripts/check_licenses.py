#!/usr/bin/env python3
"""Audit Cargo.lock licenses using SPDX expression grammar and choice semantics."""

import json
import re
import subprocess
from pathlib import Path


IDENTIFIER = (
    r"(?:DocumentRef-[A-Za-z0-9.-]+:)?"
    r"(?:LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.+-]*)"
)
TOKEN = re.compile(rf"{IDENTIFIER}|[()]")
PERMITTED = {
    "0BSD", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "BSL-1.0", "CC0-1.0",
    "ISC", "MIT", "MIT-0", "MPL-2.0", "NCSA", "UNICODE-3.0", "UNLICENSE", "ZLIB",
}
KNOWN_SPDX_DISALLOWED = {
    "GPL-2.0-ONLY", "GPL-2.0-OR-LATER", "GPL-3.0-ONLY", "GPL-3.0-OR-LATER",
    "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER", "LGPL-2.1-ONLY", "LGPL-2.1-OR-LATER",
    "LGPL-3.0-ONLY", "LGPL-3.0-OR-LATER", "CDDL-1.0", "EPL-1.0", "EPL-2.0",
    "ARTISTIC-2.0", "CC-BY-4.0", "OPENSSL",
}
KNOWN_SPDX_EXCEPTIONS = {
    "CLASSPATH-EXCEPTION-2.0", "GCC-EXCEPTION-2.0",
    "GCC-EXCEPTION-3.1", "LLVM-EXCEPTION", "LINUX-SYSCALL-NOTE",
}
PERMITTED_EXCEPTIONS = {"APACHE-2.0": {"LLVM-EXCEPTION"}}


class ExpressionError(ValueError):
    pass


def parse_expression(expression):
    tokens = []
    position = 0
    while position < len(expression):
        if expression[position].isspace():
            position += 1
            continue
        match = TOKEN.match(expression, position)
        if not match:
            raise ExpressionError(f"invalid SPDX token at byte {position}")
        tokens.append(match.group())
        position = match.end()

    cursor = 0

    def parse_primary():
        nonlocal cursor
        if cursor >= len(tokens):
            raise ExpressionError("missing SPDX license identifier")
        if tokens[cursor] == "(":
            cursor += 1
            node = parse_or()
            if cursor >= len(tokens) or tokens[cursor] != ")":
                raise ExpressionError("unclosed SPDX parenthesis")
            cursor += 1
            return node
        identifier = tokens[cursor]
        if identifier in {")", "AND", "OR", "WITH"}:
            raise ExpressionError("expected SPDX license identifier")
        cursor += 1
        exception = None
        if cursor < len(tokens) and tokens[cursor] == "WITH":
            cursor += 1
            if cursor >= len(tokens) or tokens[cursor] in {"(", ")", "AND", "OR", "WITH"}:
                raise ExpressionError("WITH must be followed by an SPDX exception identifier")
            exception = tokens[cursor]
            cursor += 1
        return ("license", identifier, exception)

    def parse_and():
        nonlocal cursor
        terms = [parse_primary()]
        while cursor < len(tokens) and tokens[cursor] == "AND":
            cursor += 1
            terms.append(parse_primary())
        return terms[0] if len(terms) == 1 else ("and", terms)

    def parse_or():
        nonlocal cursor
        terms = [parse_and()]
        while cursor < len(tokens) and tokens[cursor] == "OR":
            cursor += 1
            terms.append(parse_and())
        return terms[0] if len(terms) == 1 else ("or", terms)

    if not tokens:
        raise ExpressionError("empty SPDX expression")
    ast = parse_or()
    if cursor != len(tokens):
        raise ExpressionError(f"unexpected SPDX token {tokens[cursor]!r}")
    return ast


def permitted_choice(expression):
    # Cargo metadata still exposes a few historical crate declarations using `/`
    # to mean a choice of licenses; normalize only that legacy separator.
    expression = re.sub(r"(?<=\w)\s*/\s*(?=[A-Za-z0-9])", " OR ", expression)
    try:
        ast = parse_expression(expression)
    except (ExpressionError, TypeError):
        return False

    def contains_unknown(node):
        if node[0] == "license":
            identifier = node[1].upper()
            return (
                identifier in {"UNKNOWN", "NONE", "NOASSERTION"}
                or "LICENSEREF-" in identifier
                or "DOCUMENTREF-" in identifier
                or identifier not in PERMITTED | KNOWN_SPDX_DISALLOWED
                or (
                    node[2] is not None
                    and node[2].upper() not in KNOWN_SPDX_EXCEPTIONS
                )
            )
        return any(contains_unknown(term) for term in node[1])

    if contains_unknown(ast):
        return False

    def evaluate(node):
        kind = node[0]
        if kind == "license":
            identifier = node[1].upper()
            if identifier not in PERMITTED:
                return False
            if node[2] is not None:
                return node[2].upper() in PERMITTED_EXCEPTIONS.get(identifier, set())
            return True
        if kind == "and":
            return all(evaluate(term) for term in node[1])
        return any(evaluate(term) for term in node[1])

    return evaluate(ast)


def self_test():
    cases = {
        "MIT OR Apache-2.0": True,
        "MIT/Apache-2.0": True,
        "Unlicense OR MIT": True,
        "Unlicense/MIT": True,
        "(MIT OR Apache-2.0) AND NCSA": True,
        "Apache-2.0 OR GPL-2.0-only": True,
        "MIT OR GPL-3.0-only": True,
        "MIT OR Apache-2.0 OR LGPL-2.1-or-later": True,
        "GPL-3.0-only OR AGPL-3.0-only": False,
        "FakeLicense-1.0": False,
        "FakeLicense-1.0 AND MIT": False,
        "FakeLicense-1.0 OR MIT": False,
        "MIT WITH Fake-Exception OR Apache-2.0": False,
        "MIT WITH Unknown-Exception": False,
        "Apache-2.0 WITH LLVM-exception": True,
        "(GPL-3.0-only OR AGPL-3.0-only)": False,
        "UNKNOWN": False,
        "UNKNOWN OR MIT": False,
        "MIT AND GPL-3.0-only": False,
        "MIT WITH Classpath-exception-2.0": False,
        "MIT OR Artistic-2.0": True,
        "MIT OR MIT WITH Apache-2.0": False,
        "MIT OR": False,
        "MIT:malformed": False,
    }
    for expression, expected in cases.items():
        actual = permitted_choice(expression)
        if actual != expected:
            raise AssertionError(f"SPDX evaluator mismatch for {expression!r}: {actual}")


def audit():
    self_test()
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--all-features", "--locked"],
            text=True,
        )
    )
    lock_text = Path("Cargo.lock").read_text(encoding="utf-8")
    locked = []
    for section in re.findall(
        r"(?ms)^\[\[package\]\]\s*(.*?)(?=^\[|\Z)", lock_text
    ):
        name = re.search(r'(?m)^name = ("(?:[^"\\]|\\.)*")$', section)
        version = re.search(r'(?m)^version = ("(?:[^"\\]|\\.)*")$', section)
        if name and version:
            locked.append(
                {"name": json.loads(name.group(1)), "version": json.loads(version.group(1))}
            )
    licenses = {
        (package["name"], package["version"]): package.get("license")
        for package in metadata["packages"]
    }
    violations = []
    for package in locked:
        key = (package["name"], package["version"])
        expression = licenses.get(key)
        if not isinstance(expression, str) or not expression.strip():
            violations.append((*key, "UNKNOWN (missing cargo metadata license)"))
        elif not permitted_choice(expression):
            violations.append((*key, expression))
    print(f"Audited {len(locked)} locked packages with SPDX expression semantics; violations: {violations}")
    if violations:
        raise SystemExit("Forbidden or unparseable Cargo license expression")


if __name__ == "__main__":
    audit()
