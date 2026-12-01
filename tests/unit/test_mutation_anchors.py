# SPDX-License-Identifier: GPL-3.0-or-later
"""Every mutation test in tests/guard_proofs still finds its source text exactly once.

A refactor that moves or rewrites guarded code leaves a stale anchor behind. The
mutation runner reports that, but it runs only on request. This check runs with the
ordinary suite, so CI names the stale anchor and the guard that lost it. It applies
the runner's rules in tests/guard_proofs/run.py: each entry is [name, file, old, new,
test], or lists of files, olds and news of equal length, and one entry edits each
file at most once.
"""
from __future__ import annotations

import json
from functools import cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SPECS = sorted((REPO / "tests/guard_proofs").glob("*.json"))


@cache
def _source(name):
    return (REPO / name).read_text()


def _edits(entry):
    _name, files, olds, news, _test = entry
    if isinstance(files, list):
        return list(zip(files, olds, news, strict=True))
    return [(files, olds, news)]


def _entries():
    for spec in SPECS:
        for entry in json.loads(spec.read_text()):
            yield spec.name, entry


def test_every_spec_file_has_the_runner_shape():
    problems = []
    for spec in SPECS:
        entries = json.loads(spec.read_text())
        if not isinstance(entries, list) or not entries:
            problems.append(f"{spec.name}: not a non-empty list of entries")
            continue
        for index, entry in enumerate(entries):
            if not (isinstance(entry, list) and len(entry) == 5
                    and all(isinstance(entry[i], str) for i in (0, 4))):
                problems.append(f"{spec.name} entry {index}: not [name, file, old, new, test]")
                continue
            try:
                edits = _edits(entry)
            except ValueError:
                problems.append(f"{spec.name} {entry[0]}: files, olds and news differ in length")
                continue
            if not all(isinstance(part, str) for edit in edits for part in edit):
                problems.append(f"{spec.name} {entry[0]}: a file, old or new is not a string")
    assert problems == []


def test_every_anchor_matches_exactly_once():
    problems = []
    for spec, entry in _entries():
        edits = _edits(entry)
        files = [name for name, _old, _new in edits]
        if len(set(files)) != len(files):
            problems.append(f"{spec} {entry[0]}: edits one file more than once, which the runner rejects")
        for name, old, _new in edits:
            if not (REPO / name).is_file():
                problems.append(f"{spec} {entry[0]}: {name} does not exist")
                continue
            count = _source(name).count(old)
            if count != 1:
                problems.append(f"{spec} {entry[0]}: anchor found {count} times in {name}")
    assert problems == []


def test_every_named_test_file_exists():
    missing = sorted({f"{spec} {entry[0]}: {entry[4]}" for spec, entry in _entries()
                      if not (REPO / entry[4].split("::")[0]).is_file()})
    assert missing == []
