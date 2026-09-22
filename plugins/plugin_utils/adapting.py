# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared adapter errors, state admission, and value-free argument paths."""

from __future__ import annotations

import importlib
import re
from functools import cache
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.contract import STATE_SEMANTICS

SUPPORTED_STATES = frozenset(state for state, semantics in STATE_SEMANTICS.items() if semantics.admitted)


class AdapterFieldError(ValueError):
    """A captured field cannot be converted into verifiable intent."""

    def __init__(self, field: str) -> None:
        self.field = field
        super().__init__(f"field {field} is not verifiable")


def _collect_alias_paths(
    options: dict[str, Any],
    prefix: str = "",
) -> set[str]:
    paths: set[str] = set()
    for name, definition in options.items():
        if not isinstance(definition, dict):
            continue
        canonical = f"{prefix}.{name}" if prefix else name
        for alias in definition.get("aliases") or []:
            paths.add(f"{prefix}.{alias}" if prefix else str(alias))
        children = definition.get("options")
        if isinstance(children, dict):
            child_prefix = f"{canonical}[]" if definition.get("type") == "list" else canonical
            paths.update(_collect_alias_paths(children, child_prefix))
    return paths


@cache
def _load_argspec_alias_paths(module_name: str, class_name: str) -> frozenset[str]:
    module = importlib.import_module(module_name)
    argument_spec = getattr(module, class_name).argument_spec
    if not isinstance(argument_spec, dict):
        return frozenset()
    return frozenset(_collect_alias_paths(argument_spec))


def _argspec_alias_paths(module_name: str, class_name: str) -> frozenset[str]:
    """Build value-free alias paths from the vendor's installed argument spec."""
    try:
        return _load_argspec_alias_paths(module_name, class_name)
    except ModuleNotFoundError:
        return frozenset()


def _set_key_paths(
    value: Any,
    prefix: str = "",
    ignored_paths: frozenset[str] = frozenset(),
    *, indexed: bool = False,
) -> set[str]:
    """Return paths to non-null leaves without retaining their values."""
    if re.sub(r"\[\d+\]", "[]", prefix) in ignored_paths:
        return set()
    if isinstance(value, dict):
        paths: set[str] = set()
        for key, child in value.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                paths.add("")  # A task-level coverage record will name this gap.
                continue
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            paths.update(_set_key_paths(child, child_prefix, ignored_paths, indexed=indexed))
        return paths
    if isinstance(value, list):
        paths = set()
        for index, child in enumerate(value):
            suffix = f"[{index}]" if indexed else "[]"
            paths.update(_set_key_paths(child, prefix + suffix, ignored_paths, indexed=indexed))
        return paths
    if value is None or not prefix:
        return set()
    return {prefix}
