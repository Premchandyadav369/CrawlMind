#!/usr/bin/env python
"""Report commit statistics for the CrawlMind repository."""

from __future__ import annotations

import collections
import re
import subprocess


TYPE_PATTERN = re.compile(r"^(feat|fix|test|refactor|perf|docs|style|build|ci|security|chore)\(")


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def main() -> None:
    try:
        subjects = git("log", "--format=%s").splitlines()
    except subprocess.CalledProcessError:
        subjects = []

    counts: collections.Counter[str] = collections.Counter()
    for subject in subjects:
        match = TYPE_PATTERN.match(subject)
        counts[match.group(1) if match else "other"] += 1

    total = len(subjects)
    files = git("ls-files").splitlines()
    shortstat = git("diff", "--shortstat", "HEAD") if total else ""

    print(f"Total commits: {total}")
    for commit_type in ["feat", "test", "fix", "docs", "security", "perf", "ci", "build", "refactor", "style", "chore", "other"]:
        print(f"{commit_type.title()} commits: {counts[commit_type]}")
    print(f"Files tracked: {len(files)}")
    print(f"Working tree diff: {shortstat or 'clean or no commits yet'}")


if __name__ == "__main__":
    main()
