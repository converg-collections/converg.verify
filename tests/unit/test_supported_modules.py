# SPDX-License-Identifier: GPL-3.0-or-later
"""The supported modules page is generated from the catalogue and must be current."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("supported_modules", REPO / "scripts/supported_modules.py")
supported_modules = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = supported_modules
_SPEC.loader.exec_module(supported_modules)


def test_the_page_matches_the_catalogue():
    # The states a module offers come from the installed vendor collection, and the
    # page is generated from the floor pins. A newer release may add a state.
    if supported_modules.installed_versions() != supported_modules.floor_versions():
        pytest.skip("the page is generated from the collections in collections-floor.yml")
    assert supported_modules.PAGE.read_text() == supported_modules.render(), (
        "docs/user/supported-modules.md is out of date; run scripts/supported_modules.py")


def test_every_adapted_action_is_on_the_page():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    page = supported_modules.PAGE.read_text()
    assert [action for action in sorted(adapters.supported_actions()) if f"`{action}`" not in page] == []


def test_every_refused_state_has_a_reason_and_exists_in_the_module():
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories

    supported_modules._import_catalogue()
    page = supported_modules.PAGE.read_text()
    assert "no reason declared" not in page
    for name in categories.names():
        for binding in bindings.for_category(name):
            for action, adapter in binding.adapters.items():
                offered = supported_modules.offered_states(adapter)
                listed = {line.split("`")[3] for line in page.splitlines()
                          if line.startswith("- ") and f"`{action}` `" in line}
                assert listed <= (offered or set()), action
                assert listed == (offered or set()) - set(adapter.states), action
