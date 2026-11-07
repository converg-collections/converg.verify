# SPDX-License-Identifier: GPL-3.0-or-later
"""Check which CI cells run for each event and ref."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "ci_plan.py"
_SPEC = importlib.util.spec_from_file_location("ci_plan", SCRIPT)
ci_plan = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ci_plan)

OWN = "coverg/converg"
FORK = "someone/converg"


def _cells(*rows):
    return [{"ansible-core": core, "python": python, "collections": collections}
            for core, python, collections in rows]


FULL = _cells(
    ("2.19", "3.11", "floor"), ("2.19", "3.12", "floor"), ("2.19", "3.13", "floor"),
    ("2.19", "3.13", "newest"),
    ("2.20", "3.12", "floor"), ("2.20", "3.13", "floor"), ("2.20", "3.14", "floor"),
    ("2.20", "3.14", "newest"),
    ("2.21", "3.12", "floor"), ("2.21", "3.13", "floor"), ("2.21", "3.14", "floor"),
    ("2.21", "3.14", "newest"),
)
CORNERS = _cells(("2.19", "3.11", "floor"), ("2.21", "3.14", "newest"))


@pytest.mark.parametrize(("event", "ref", "head", "run", "cells"), [
    ("push", "refs/heads/main", "", True, FULL),
    ("push", "refs/heads/feature/ospf", "", True, CORNERS),
    ("push", "refs/heads/mainline", "", True, CORNERS),
    ("schedule", "refs/heads/main", "", True, FULL),
    ("workflow_dispatch", "refs/heads/main", "", True, FULL),
    ("workflow_dispatch", "refs/heads/feature/ospf", "", True, FULL),
    ("pull_request", "refs/pull/7/merge", OWN, True, FULL),
    ("pull_request", "refs/pull/8/merge", FORK, True, FULL),
])
def test_plan_for_each_event_and_ref(event, ref, head, run, cells):
    assert ci_plan.plan(event, ref, OWN, head) == (run, cells)


def test_unknown_event_has_no_plan():
    with pytest.raises(ValueError):
        ci_plan.plan("release", "refs/tags/v1", OWN, "")


def test_script_writes_the_outputs_the_workflow_reads(tmp_path):
    output = tmp_path / "github_output"
    environment = {**os.environ, "EVENT": "push", "REF": "refs/heads/feature/ospf",
                   "REPOSITORY": OWN, "HEAD_REPOSITORY": "", "GITHUB_OUTPUT": str(output)}
    subprocess.run([sys.executable, str(SCRIPT)], env=environment, check=True,
                   capture_output=True, timeout=30)
    lines = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert lines["run"] == "true"
    assert json.loads(lines["matrix"]) == {"include": CORNERS}


def test_support_window_matches_the_sanity_ignore_files():
    versions = {path.stem.removeprefix("ignore-") for path in (REPO / "tests/sanity").glob("ignore-*.txt")}
    assert set(ci_plan.CONTROLLER_PYTHONS) == versions


def test_support_window_matches_requires_ansible():
    text = (REPO / "meta/runtime.yml").read_text()
    low, high = re.search(r'requires_ansible: ">=(\d+\.\d+)\.0,<(\d+\.\d+)\.0"', text).groups()
    cores = sorted(ci_plan.CONTROLLER_PYTHONS, key=lambda v: tuple(map(int, v.split("."))))
    assert cores[0] == low
    major, minor = map(int, cores[-1].split("."))
    assert f"{major}.{minor + 1}" == high
