"""An opt-in check that no coverage row says `verified` with no obligation behind it.

Set CONVERG_CHECK_VERIFIED_ROWS=1 to turn it on, and CONVERG_CHECK_VERIFIED_ROWS_OUT to the
JSON lines file that collects what it finds. It wraps `planning.build_plan`, so every plan a
test builds is checked (see verified_rows.py for the rules). It never fails a test and never
changes a plan. Unset, it does nothing.
"""
from __future__ import annotations

import os
import sys

import pytest

ENABLE = "CONVERG_CHECK_VERIFIED_ROWS"
OUTPUT = "CONVERG_CHECK_VERIFIED_ROWS_OUT"
SHARED_PLAN_MODULE = "test_deciding"


def _needs_shared_plan(session):
    """Whether a collected test can reach the shared plan.

    A module that imports test_deciding at the top has loaded it by now. A test that imports it
    inside a function names it in its module's source.
    """
    if SHARED_PLAN_MODULE in sys.modules:
        return True
    for path in {item.path for item in session.items}:
        try:
            with open(path, encoding="utf-8") as source:
                if SHARED_PLAN_MODULE in source.read():
                    return True
        except OSError:
            return True
    return False


@pytest.hookimpl(tryfirst=True)
def pytest_collection_finish(session):
    """Build the shared plan after collection and before any test runs or patches a category.

    Every test then sees the plan seal stores for the product's own derivation. A process whose
    tests never reach the plan skips building it. A failure to build it is kept and fails each
    test that needs it, so pytest itself never stops here.
    """
    if not _needs_shared_plan(session):
        return
    try:
        import test_deciding
    except Exception:  # noqa: BLE001
        # A product module that fails at import raises again in each test module that imports
        # test_deciding, so those tests error. A test that imports neither still runs.
        return
    from ansible_collections.converg.verify.plugins.plugin_utils import planning
    from support.ledger import retain_inputs

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(planning, "build_plan", retain_inputs(planning.build_plan, test_deciding.SHARED_INPUTS))
        test_deciding.build_shared_plan()


def pytest_configure(config):
    if os.environ.get(ENABLE) == "1" and not os.environ.get(OUTPUT):
        raise pytest.UsageError(f"{ENABLE}=1 needs {OUTPUT} to name the JSON lines file")
    if os.environ.get(ENABLE) == "1":
        # Import it before any test runs, so it records the product's own derivation.
        import verified_rows  # noqa: F401


@pytest.fixture(autouse=True)
def _verified_rows_check(request, monkeypatch):
    if os.environ.get(ENABLE) == "1":
        import verified_rows
        from ansible_collections.converg.verify.plugins.plugin_utils import planning

        monkeypatch.setattr(planning, "build_plan",
                            verified_rows.checking(planning.build_plan, request.node.nodeid, os.environ[OUTPUT]))
    yield


@pytest.fixture(autouse=True)
def _retain_decision_inputs(monkeypatch):
    if SHARED_PLAN_MODULE in sys.modules:
        from ansible_collections.converg.verify.plugins.plugin_utils import planning
        from support.ledger import retain_inputs

        module = sys.modules[SHARED_PLAN_MODULE]
        captures = dict(module.SHARED_INPUTS)
        monkeypatch.setattr(module, "decision_inputs", captures)
        monkeypatch.setattr(planning, "build_plan", retain_inputs(planning.build_plan, captures))
