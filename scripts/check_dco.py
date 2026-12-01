#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that every commit in a range is signed off by its author.

The Developer Certificate of Origin (DCO, see the DCO file) asks each
contributor to add a `Signed-off-by: Name <email>` line to every commit.
`git commit -s` adds that line from the committer's git settings. This script
lists the commits in BASE..HEAD and fails when a commit has no sign-off line
whose name and email match the commit author. Merge commits are left out, as
common DCO checks do, so a conflict fix made in a merge commit is not certified.

Usage: check_dco.py BASE HEAD

CI checks out the pull request's merge commit and passes its two parents,
HEAD^1 (the base branch tip the merge used) and HEAD^2 (the pull request head).
The range then holds only the pull request's own commits, even when the branch
merged main. The script needs only the Python standard library and git.
"""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass

# Bot accounts cannot certify the DCO. Their pull requests still need review.
EXEMPT_AUTHORS = frozenset({
    ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"),
})

SIGN_OFF = re.compile(r"^Signed-off-by:\s*(?P<name>.*?)\s*<(?P<email>[^<>]*)>\s*$", re.MULTILINE)

# Unit and record separators keep commit messages apart without escaping.
_FIELD, _RECORD = "\x1f", "\x1e"
_FORMAT = _FIELD.join(("%H", "%an", "%ae", "%s", "%B")) + _RECORD


@dataclass(frozen=True)
class Commit:
    sha: str
    author_name: str
    author_email: str
    subject: str
    message: str


def sign_offs(message: str) -> list[tuple[str, str]]:
    """Return the (name, email) pairs of every sign-off line in a message."""
    return [(match["name"], match["email"].strip()) for match in SIGN_OFF.finditer(message)]


def problem(commit: Commit) -> str | None:
    """Return why a commit fails the DCO rule, or None when it passes."""
    author = (commit.author_name, commit.author_email)
    if author in EXEMPT_AUTHORS:
        return None
    found = sign_offs(commit.message)
    for name, email in found:
        if name == commit.author_name and email.lower() == commit.author_email.lower():
            return None
    expected = f"Signed-off-by: {commit.author_name} <{commit.author_email}>"
    if not found:
        return f"no Signed-off-by line; expected '{expected}'"
    listed = "; ".join(f"'{name} <{email}>'" for name, email in found)
    return f"sign-off {listed} does not match the author; expected '{expected}'"


def commits(base: str, head: str) -> list[Commit]:
    """List the non-merge commits in base..head, oldest first."""
    output = subprocess.run(
        ["git", "log", "--no-merges", "--reverse", f"--format={_FORMAT}", f"{base}..{head}"],
        check=True, capture_output=True, text=True,
    ).stdout
    found = []
    for record in output.split(_RECORD):
        record = record.lstrip("\n")
        if not record:
            continue
        sha, name, email, subject, message = record.split(_FIELD, 4)
        found.append(Commit(sha, name, email, subject, message))
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: check_dco.py BASE HEAD", file=sys.stderr)
        return 2
    checked = commits(argv[1], argv[2])
    failures = [(commit, reason) for commit in checked if (reason := problem(commit))]
    for commit, reason in failures:
        print(f"::error::{commit.sha[:12]} \"{commit.subject}\": {reason}")
    if failures:
        print(
            f"\n{len(failures)} of {len(checked)} commits are not signed off by their author.\n"
            "Every commit needs a 'Signed-off-by: Name <email>' line that matches its author.\n"
            "`git commit -s` adds it. To sign off the commits already on your branch, update\n"
            "your main branch, run `git rebase --signoff main`, and force-push the branch.\n"
            "From a fork, run `git fetch upstream`, then `git rebase --signoff upstream/main`.\n"
            "See CONTRIBUTING.md and https://developercertificate.org/."
        )
        return 1
    print(f"All {len(checked)} commits are signed off by their author.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
