"""An opt-in check that no coverage row says `verified` with no obligation behind it.

Set CONVERG_CHECK_VERIFIED_ROWS=1 to turn it on, and CONVERG_CHECK_VERIFIED_ROWS_OUT to the
JSON lines file that collects what it finds. It wraps `planning.build_plan`, so every plan a
test builds is checked (see verified_rows.py for the rules). It never fails a test and never
changes a plan. Unset, it does nothing.
"""
from __future__ import annotations

import os

import pytest

ENABLE = "CONVERG_CHECK_VERIFIED_ROWS"
OUTPUT = "CONVERG_CHECK_VERIFIED_ROWS_OUT"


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
