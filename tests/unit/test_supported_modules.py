# SPDX-License-Identifier: GPL-3.0-or-later
"""The supported modules page is generated from the catalogue and must be current."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("supported_modules", REPO / "scripts/supported_modules.py")
supported_modules = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(supported_modules)


def test_the_page_matches_the_catalogue():
    assert supported_modules.PAGE.read_text() == supported_modules.render(), (
        "docs/user/supported-modules.md is out of date; run scripts/supported_modules.py")


def test_every_adapted_action_is_on_the_page():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    page = supported_modules.PAGE.read_text()
    assert [action for action in sorted(adapters.supported_actions()) if f"`{action}`" not in page] == []
