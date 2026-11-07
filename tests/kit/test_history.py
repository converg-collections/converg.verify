# SPDX-License-Identifier: GPL-3.0-or-later
"""Historical source references require the same tree after metadata changes."""
import json

import pytest

from scripts import kit_snapshot as snapshot


def test_historical_reference_resolves_to_its_preserved_tree():
    history = json.loads((snapshot.ROOT / "tests/kit/history.json").read_text())
    assert snapshot.historical_commit(snapshot.BASE) == history["commits"][snapshot.BASE]["commit"]


def test_unmapped_reference_is_left_explicit():
    assert snapshot.historical_commit("explicit-review-branch") == "explicit-review-branch"


def test_changed_historical_tree_cannot_be_used(monkeypatch):
    monkeypatch.setattr(snapshot.subprocess, "check_output", lambda *args, **kwargs: "0" * 40)
    with pytest.raises(ValueError, match="historical source tree changed"):
        snapshot.historical_commit(snapshot.BASE)
