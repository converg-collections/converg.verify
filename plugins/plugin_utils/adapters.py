# SPDX-License-Identifier: GPL-3.0-or-later
"""Dispatch exact action names to adapters declared by registered categories."""

from __future__ import annotations

from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import categories
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    SUPPORTED_STATES,
    AdapterFieldError,
)

__all__ = ["SUPPORTED_STATES", "AdapterFieldError", "for_action", "supported_actions"]


def _build_dispatch() -> dict[str, Any]:
    table: dict[str, Any] = {}
    owners: dict[str, str] = {}
    for module in categories.modules():
        for action, adapter in module.ADAPTERS.items():
            if action in table:
                raise ValueError(
                    f"action {action!r} is claimed by categories "
                    f"{owners[action]!r} and {module.CATEGORY.name!r}"
                )
            table[action] = adapter
            owners[action] = module.CATEGORY.name
    return table


_ADAPTERS = _build_dispatch()


def for_action(action: str) -> Any | None:
    """Return the adapter for an exact action name, if one is supported."""
    return _ADAPTERS.get(action)


def supported_actions() -> frozenset[str]:
    """Return every action with an intent adapter."""
    return frozenset(_ADAPTERS)
