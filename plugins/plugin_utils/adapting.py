# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared adapter errors, state admission, and value-free argument paths."""

from __future__ import annotations

import importlib
import json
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


def _has_no_log(options: dict[str, Any]) -> bool:
    for definition in options.values():
        if not isinstance(definition, dict):
            continue
        if definition.get("no_log") is True:
            return True
        children = definition.get("options")
        if isinstance(children, dict) and _has_no_log(children):
            return True
    return False


def _claimed_path_is_secret_free(options: dict[str, Any], path: str) -> bool:
    """Return True only when every option on a claimed path resolves and is not no_log."""
    current: Any = options
    for part in path.split("."):
        definition = current.get(part.removesuffix("[]")) if isinstance(current, dict) else None
        if not isinstance(definition, dict) or definition.get("no_log") is True:
            return False
        current = definition.get("options")
    return True


def task_module_arguments(adapter: Any, raw_args: Any) -> dict[str, Any] | None:
    """Rebuild the module arguments an adapter action ran with, masked as the module masks them.

    ansible-core 2.21 no longer returns `invocation` by default, and network modules run
    in the worker never return it. The task's own arguments are templated per loop item
    but carry no masking, so they pass through the vendor's argument spec and the same
    `no_log` removal the module applies before it builds `invocation`. Anything that
    cannot be reproduced that way returns None, which records the arguments as withheld.
    """
    if not isinstance(raw_args, dict):
        return None
    try:
        from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
        from ansible.module_utils.common.parameters import remove_values

        module = importlib.import_module(adapter.argspec_module)
        argument_spec = getattr(module, adapter.argspec_class).argument_spec
        if not isinstance(argument_spec, dict):
            return None
        if not all(_claimed_path_is_secret_free(argument_spec, path)
                   for path in adapter.claimed_fields):
            return None
        # Drop the controller's internal keys and any data tags; a value JSON cannot
        # carry makes the arguments unreadable rather than guessed.
        params = json.loads(json.dumps(
            {key: value for key, value in raw_args.items()
             if not (isinstance(key, str) and key.startswith("_ansible_"))}
        ))
        result = ArgumentSpecValidator(argument_spec).validate(params)
        if result.error_messages:
            return None
        masked = remove_values(result.validated_parameters, result._no_log_values)
    except Exception:  # noqa: BLE001
        return None
    return masked if isinstance(masked, dict) else None


def may_hold_device_secrets(adapter: Any) -> bool:
    """Say whether the module can mask device secrets that the task arguments never held.

    Resource modules add the device's current values of `no_log` options to the masked
    set while they run. Rebuilt arguments cannot see those values, so a claimed value
    that is not well formed must not be stored in clear when this is True.
    """
    try:
        module = importlib.import_module(adapter.argspec_module)
        argument_spec = getattr(module, adapter.argspec_class).argument_spec
    except Exception:  # noqa: BLE001
        return True
    return not isinstance(argument_spec, dict) or _has_no_log(argument_spec)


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
