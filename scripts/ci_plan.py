#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Choose whether CI runs and which test matrix it runs.

The full matrix runs on pushes to main, on the weekly schedule, on manual
dispatch and on pull requests from forks. A push to any other branch runs the
two corner cells only: the oldest ansible-core on its oldest Python with the
lowest tested vendor collections, and the newest ansible-core on its newest
Python with the newest vendor collections. A pull request from a branch of this
repository runs nothing, because the push of that branch already ran CI.

The inputs come from the environment: EVENT, REF, REPOSITORY and HEAD_REPOSITORY
(the head repository of a pull request, empty otherwise). The script writes
`run` and `matrix` to the file named by GITHUB_OUTPUT, or prints them when that
is not set.
"""
from __future__ import annotations

import json
import os
import sys

MAIN = "refs/heads/main"

# The controller Pythons each supported ansible-core accepts. This is the support
# window. Keep it equal to requires_ansible in meta/runtime.yml, the
# tests/sanity/ignore-*.txt files and the compatibility table in the README.
CONTROLLER_PYTHONS = {
    "2.19": ("3.11", "3.12", "3.13"),
    "2.20": ("3.12", "3.13", "3.14"),
    "2.21": ("3.12", "3.13", "3.14"),
}


def _cell(core: str, python: str, collections: str) -> dict[str, str]:
    return {"ansible-core": core, "python": python, "collections": collections}


def full_matrix() -> list[dict[str, str]]:
    """Every core on every supported Python with the lowest tested collections,
    and the newest collections on each core's newest Python."""
    cells = []
    for core, pythons in CONTROLLER_PYTHONS.items():
        cells.extend(_cell(core, python, "floor") for python in pythons)
        cells.append(_cell(core, pythons[-1], "newest"))
    return cells


def corner_matrix() -> list[dict[str, str]]:
    oldest, newest = min(CONTROLLER_PYTHONS), max(CONTROLLER_PYTHONS)
    return [
        _cell(oldest, CONTROLLER_PYTHONS[oldest][0], "floor"),
        _cell(newest, CONTROLLER_PYTHONS[newest][-1], "newest"),
    ]


def plan(event: str, ref: str, repository: str, head_repository: str) -> tuple[bool, list]:
    """Return whether CI runs and the test cells it runs."""
    if event == "pull_request":
        if head_repository == repository:
            return False, []
        return True, full_matrix()
    if event in ("schedule", "workflow_dispatch"):
        return True, full_matrix()
    if event == "push":
        return True, full_matrix() if ref == MAIN else corner_matrix()
    raise ValueError(f"no CI plan for event {event!r}")


def main() -> int:
    environment = os.environ
    run, cells = plan(environment.get("EVENT", ""), environment.get("REF", ""),
                      environment.get("REPOSITORY", ""), environment.get("HEAD_REPOSITORY", ""))
    lines = [f"run={'true' if run else 'false'}",
             "matrix=" + json.dumps({"include": cells}, separators=(",", ":"))]
    output = environment.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
