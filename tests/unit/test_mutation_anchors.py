# SPDX-License-Identifier: GPL-3.0-or-later
"""Every mutation test in tests/guard_proofs still finds its source text exactly once.

A refactor that moves or rewrites guarded code leaves a stale anchor behind. The
mutation runner reports that, but it runs only on request. This check runs with the
ordinary suite, so CI names the stale anchor and the guard that lost it.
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


def _entries():
    for spec in SPECS:
        entries = json.loads(spec.read_text())
        if isinstance(entries, list) and all(isinstance(item, list) and len(item) == 5 for item in entries):
            yield from ((spec.name, entry) for entry in entries)


def test_every_anchor_matches_exactly_once():
    problems = []
    for spec, (guard, files, olds, _news, _test) in _entries():
        pairs = zip(files, olds, strict=True) if isinstance(files, list) else [(files, olds)]
        for name, old in pairs:
            if not (REPO / name).is_file():
                problems.append(f"{spec} {guard}: {name} does not exist")
                continue
            count = _source(name).count(old)
            if count != 1:
                problems.append(f"{spec} {guard}: anchor found {count} times in {name}")
    assert problems == []


def test_every_named_test_file_exists():
    missing = sorted({f"{spec} {guard}: {test}" for spec, (guard, _f, _o, _n, test) in _entries()
                      if not (REPO / test.split("::")[0]).is_file()})
    assert missing == []
