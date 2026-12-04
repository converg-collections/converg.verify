"""The shared plan comes from the product's own, unpatched derivation.

conftest.py builds it once per process, after collection and before any test runs, and only
when a collected test can reach it.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import test_deciding
from ansible_collections.converg.verify.plugins.plugin_utils import categories
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

UNIT = Path(__file__).resolve().parent
REPO = UNIT.parents[1]


def _conftest():
    spec = importlib.util.spec_from_file_location("unit_conftest_under_test", UNIT / "conftest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_test_that_patches_a_category_still_gets_the_plan_built_before_it(monkeypatch):
    # Built now, the BGP neighbor plan would fail: its category is gone.
    monkeypatch.delitem(categories.REGISTRY, "bgp")
    plan = test_deciding.shared_plan()
    assert any(read["read_id"] == bgp.NEIGHBOR_DETAIL_READ for read in plan["reads"])
    assert {item["category"] for item in plan["obligations"]} == {"bgp"}


def test_the_shared_plan_matches_a_build_that_imports_no_other_test_module():
    # Every collected test module is imported before the build. A module that patched product
    # state at import time would make the two plans differ.
    code = ("import json, sys; sys.path[:0] = sys.argv[1:]; import test_deciding; "
            "test_deciding.build_shared_plan(); print(json.dumps(test_deciding.shared_plan()))")
    result = subprocess.run([sys.executable, "-c", code, str(UNIT), str(REPO / ".collections")],
                            cwd=REPO, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == test_deciding.shared_plan()


def test_only_a_process_whose_tests_reach_the_plan_builds_it(tmp_path, monkeypatch):
    conftest = _conftest()
    unrelated = tmp_path / "test_unrelated.py"
    unrelated.write_text("def test_one():\n    pass\n")
    lazy = tmp_path / "test_lazy.py"
    lazy.write_text("def test_one():\n    from test_deciding import shared_plan\n    shared_plan()\n")

    def session(*paths):
        return SimpleNamespace(items=[SimpleNamespace(path=path) for path in paths])

    monkeypatch.delitem(sys.modules, "test_deciding")
    assert not conftest._needs_shared_plan(session(unrelated))
    assert conftest._needs_shared_plan(session(unrelated, lazy))
    assert conftest._needs_shared_plan(session(tmp_path / "missing.py"))
    monkeypatch.setitem(sys.modules, "test_deciding", test_deciding)
    assert conftest._needs_shared_plan(session(unrelated))
