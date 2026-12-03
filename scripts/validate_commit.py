#!/usr/bin/env python
"""Validate repository hygiene before creating an atomic commit."""

from __future__ import annotations

import re
import subprocess
import sys


SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)(api_key|secret|password)\s*=\s*['\"][^'\"]{12,}['\"]"),
]


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT)


def fail(message: str) -> int:
    print(f"commit validation failed: {message}", file=sys.stderr)
    return 1


def main() -> int:
    staged = git("diff", "--cached", "--name-only").splitlines()
    if not staged:
        return fail("no staged files")

    diff = git("diff", "--cached")
    if not diff.strip():
        return fail("staged diff is empty")

    whitespace_ignored = git("diff", "--cached", "--ignore-all-space")
    if not whitespace_ignored.strip():
        return fail("staged diff only changes whitespace")

    for pattern in SECRET_PATTERNS:
        if pattern.search(diff):
            return fail(f"possible secret matched pattern {pattern.pattern}")

    print(f"commit validation passed for {len(staged)} staged file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
