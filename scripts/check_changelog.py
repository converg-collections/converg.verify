#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require a changelog fragment when a pull request changes shipped behavior.

A change under plugins/, roles/ or meta/ can change what users see, so it needs a new
fragment in changelogs/fragments/ that describes the change for them. Editing an
existing fragment does not count, because that fragment already describes an earlier
change. A change that
users cannot see, such as a comment or a test-only helper, can skip the rule with
the pull request label named in SKIP_LABEL.

Usage: check_changelog.py BASE HEAD [LABEL ...]

CI passes the two parents of the pull request's merge commit, as for check_dco.py,
and the labels the pull request has when the job runs.
"""
from __future__ import annotations

import subprocess
import sys

SHIPPED = ("plugins/", "roles/", "meta/")
FRAGMENTS = "changelogs/fragments/"
# antsibull-changelog reads fragments with either YAML suffix.
FRAGMENT_SUFFIXES = (".yml", ".yaml")
SKIP_LABEL = "skip-changelog"


def changed_files(base: str, head: str) -> list[tuple[str, str]]:
    """Return (status, path) for each file the head changes relative to the merge base."""
    output = subprocess.run(
        ["git", "diff", "--name-status", "--no-renames", f"{base}...{head}"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [tuple(line.split("\t", 1)) for line in output.splitlines() if line]


def problem(changes: list[tuple[str, str]], labels: list[str]) -> str | None:
    """Return why the change needs a fragment, or None when it passes."""
    if SKIP_LABEL in labels:
        return None
    shipped = sorted(path for _, path in changes if path.startswith(SHIPPED))
    if not shipped:
        return None
    fragments = [path for status, path in changes
                 if status == "A" and path.startswith(FRAGMENTS) and path.endswith(FRAGMENT_SUFFIXES)]
    if fragments:
        return None
    listed = ", ".join(shipped[:5]) + (f" and {len(shipped) - 5} more" if len(shipped) > 5 else "")
    return (f"this change touches shipped files ({listed}) but adds no changelog fragment in "
            f"{FRAGMENTS}. Add a new one that says what changed for users, or ask a maintainer for "
            f"the '{SKIP_LABEL}' label if users cannot see the change.")


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: check_changelog.py BASE HEAD [LABEL ...]", file=sys.stderr)
        return 2
    reason = problem(changed_files(argv[1], argv[2]), argv[3:])
    if reason:
        print(f"::error::{reason}")
        print("See 'What a change must include' in CONTRIBUTING.md.")
        return 1
    print("Changelog check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
