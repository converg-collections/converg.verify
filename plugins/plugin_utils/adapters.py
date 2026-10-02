# SPDX-License-Identifier: GPL-3.0-or-later
"""Dispatch exact action names to adapters declared by registered bindings."""

from __future__ import annotations

from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import AdapterFieldError

__all__ = ["AdapterFieldError", "for_action", "supported_actions", "supported_states"]


def _build_dispatch() -> dict[str, Any]:
    table: dict[str, Any] = {}
    owners: dict[str, tuple[str, str]] = {}
    for binding in bindings.declared():
        for action, adapter in binding.adapters.items():
            if action in table:
                raise ValueError(
                    f"action {action!r} is claimed by bindings "
                    f"{owners[action]!r} and {(binding.category, binding.platform)!r}"
                )
            table[action] = adapter
            owners[action] = (binding.category, binding.platform)
    return table


_ADAPTERS = _build_dispatch()


def for_action(action: str) -> Any | None:
    """Return the adapter for an exact action name, if one is supported."""
    return _ADAPTERS.get(action)


def supported_actions() -> frozenset[str]:
    """Return every action with an intent adapter."""
    return frozenset(_ADAPTERS)


def supported_states() -> frozenset[str]:
    """Return every resource state some adapter supports, for the catalogue.

    Classification never uses this union; each task is judged by its own adapter.
    """
    return frozenset(state for adapter in _ADAPTERS.values() for state in adapter.states)
