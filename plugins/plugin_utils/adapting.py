# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared adapter errors and value-free argument paths."""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class UnclaimedReasons:
    """Optional adapter diagnostics: a task reason and exact written leaf reasons.

    unclaimed_reasons(fields) must be pure and deterministic. Its output contains
    only closed availability reasons and paths, never captured argument values.
    The adapter must omit assertions that depend on any withheld leaf. The current
    assertion API has no source paths, so classification cannot check that promise.
    """

    task_reason: str | None
    leaf_reasons: Mapping[str, str]

    def __post_init__(self) -> None:
        object.__setattr__(self, "leaf_reasons", MappingProxyType(dict(self.leaf_reasons)))


def engine_state(adapter: Any, state: Any) -> Any:
    """The STATE_SEMANTICS key a module word stands for; a word with no mapping is its own key."""
    mapping = getattr(adapter, "engine_states", None) or {}
    return mapping.get(state, state) if isinstance(state, str) else state


class AdapterFieldError(ValueError):
    """A captured field cannot be converted into verifiable intent."""

    def __init__(self, field: str) -> None:
        self.field = field
        super().__init__(f"field {field} is not verifiable")


def _collect_alias_map(options: Mapping, prefix: str = "") -> dict[str, str]:
    paths: dict[str, str] = {}
    for name, definition in options.items():
        if not isinstance(definition, dict):
            continue
        canonical = f"{prefix}.{name}" if prefix else name
        for alias in definition.get("aliases") or []:
            paths[f"{prefix}.{alias}" if prefix else str(alias)] = canonical
        children = definition.get("options")
        if isinstance(children, dict):
            child_prefix = f"{canonical}[]" if definition.get("type") == "list" else canonical
            paths.update(_collect_alias_map(children, child_prefix))
    return paths


@cache
def _load_alias_map(module_name: str, class_name: str) -> dict[str, str]:
    module = importlib.import_module(module_name)
    argument_spec = getattr(module, class_name).argument_spec
    return _collect_alias_map(argument_spec) if isinstance(argument_spec, dict) else {}


def alias_map(argspec_module: str, argspec_class: str) -> dict[str, str]:
    """Map index-free alias paths to canonical paths from the installed vendor spec."""
    try:
        return dict(_load_alias_map(argspec_module, argspec_class))
    except ModuleNotFoundError:
        return {}


def _argspec_alias_paths(module_name: str, class_name: str) -> frozenset[str]:
    """Build value-free alias paths from the vendor's installed argument spec."""
    return frozenset(alias_map(module_name, class_name))


def _canonical_path(path: str, aliases: Mapping[str, str]) -> str:
    canonical = ""
    for part in path.split("."):
        name, bracket, index = part.partition("[")
        candidate = f"{canonical}.{name}" if canonical else name
        target = aliases.get(re.sub(r"\[\d+\]", "[]", candidate))
        if target is not None:
            name = target.rsplit(".", 1)[-1]
        canonical = f"{canonical}.{name}" if canonical else name
        if index:
            canonical += bracket + index
    return canonical


TEMPLATE_MARKERS = ("{{", "{%", "{#")


def unrendered_template(value: Any) -> bool:
    """Say whether a task argument still holds template text that was never rendered.

    ansible-core tags playbook and inventory literals `TrustedAsTemplate` and never tags
    a rendered result, so a marker string that keeps the tag was never rendered. A
    rendered value that contains braces is the value the module received. Without the
    tag helper every marker string counts as a template.
    """
    if not isinstance(value, str) or not any(marker in value for marker in TEMPLATE_MARKERS):
        return False
    try:
        from ansible._internal._datatag._tags import TrustedAsTemplate
        from ansible.module_utils._internal._datatag import AnsibleTagHelper
    except ImportError:
        return True
    return any(isinstance(tag, TrustedAsTemplate) for tag in AnsibleTagHelper.tags(value))


def _any_leaf(value: Any, test) -> bool:
    if isinstance(value, Mapping):
        return any(_any_leaf(child, test) for child in value.values())
    if isinstance(value, (list, tuple)):
        return any(_any_leaf(child, test) for child in value)
    return test(value)


def vaulted_values(raw_args: Any) -> frozenset[str] | None:
    """Return the plain text of every task argument ansible-core marks as an inline vault value.

    The set lives only in the caller's frame: it is never logged, stored, or put in an
    error message. Empty values hide nothing and are left out, as the module leaves out
    empty no_log values. None means the tag helper is unavailable, so vault values
    cannot be told from plain ones.
    """
    try:
        from ansible._internal._datatag._tags import VaultedValue
        from ansible.module_utils._internal._datatag import AnsibleTagHelper
    except ImportError:
        return None
    found: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, Mapping):
            for child in value.values():
                walk(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                walk(child)
        elif any(isinstance(tag, VaultedValue) for tag in AnsibleTagHelper.tags(value)):
            text = str(value)
            if text:
                found.add(text)

    walk(raw_args)
    return frozenset(found)


def mask_vaulted(args: dict[str, Any], raw_args: Any, adapter: Any):
    """Mask inline vault values in module arguments the way the module masks no_log values.

    Returns the masked arguments and the sorted canonical indexed paths of every leaf the
    mask changed, or None when the arguments must be withheld: the tag helper is missing
    or the mask could not be applied. Paths only; no value leaves this function.
    """
    values = vaulted_values(raw_args)
    if values is None:
        return None
    if not values:
        return args, ()
    try:
        from ansible.module_utils.common.parameters import remove_values

        masked = remove_values(args, values)
        aliases = (alias_map(adapter.argspec_module, adapter.argspec_class)
                   if adapter is not None else {})
        changed: set[str] = set()

        def diff(before: Any, after: Any, prefix: str) -> None:
            if isinstance(before, Mapping) and isinstance(after, Mapping):
                for key, child in before.items():
                    diff(child, after.get(key), f"{prefix}.{key}" if prefix else str(key))
            elif (isinstance(before, (list, tuple)) and isinstance(after, (list, tuple))
                  and len(before) == len(after)):
                for index, (left, right) in enumerate(zip(before, after, strict=True)):
                    diff(left, right, f"{prefix}[{index}]")
            elif before != after or type(before) is not type(after):
                changed.add(_canonical_path(prefix, aliases))

        diff(args, masked, "")
    except Exception:  # noqa: BLE001  (an error text could carry an argument value)
        return None
    return masked, tuple(sorted(changed))


def mask_vaulted_result(result: dict[str, Any], raw_args: Any) -> dict[str, Any] | None:
    """Mask inline vault values in a module result before an adapter that reads it sees it.

    A module can echo an argument back in its result. None means withhold.
    """
    values = vaulted_values(raw_args)
    if values is None:
        return None
    if not values:
        return result
    try:
        from ansible.module_utils.common.parameters import remove_values

        masked = remove_values(result, values)
    except Exception:  # noqa: BLE001  (an error text could carry a result value)
        return None
    return masked if isinstance(masked, dict) else None


def written_skip_reason(raw_args: Any) -> str | None:
    """Name why raw arguments cannot support written-leaf and alias checks."""
    if not isinstance(raw_args, Mapping):
        return "non_mapping"
    return "template" if _any_leaf(raw_args, unrendered_template) else None


def written_paths(adapter: Any, raw_args: Any) -> set[str] | None:
    """Return canonical, indexed paths to the leaves the task actually wrote."""
    if written_skip_reason(raw_args) is not None:
        return None
    aliases = alias_map(adapter.argspec_module, adapter.argspec_class)
    return {_canonical_path(path, aliases) for path in _set_key_paths(raw_args, indexed=True)}


def _comparison_json(value: Any) -> str:
    """Compare loaded values as plain containers and stringify non-JSON scalars."""
    def plain(child: Any) -> Any:
        if isinstance(child, Mapping):
            return {str(key): plain(item) for key, item in child.items()}
        if isinstance(child, (list, tuple)):
            return [plain(item) for item in child]
        return child

    return json.dumps(plain(value), sort_keys=True, default=str)


def alias_conflicts(adapter: Any, raw_args: Any) -> tuple[str, ...]:
    """Name conflicting alias and canonical paths, without retaining their values."""
    if written_skip_reason(raw_args) is not None:
        return ()
    aliases = alias_map(adapter.argspec_module, adapter.argspec_class)
    conflicts: set[str] = set()

    def walk(value: Any, prefix: str = "") -> None:
        if isinstance(value, Mapping):
            for key, child in value.items():
                if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                    continue
                path = f"{prefix}.{key}" if prefix else key
                target = aliases.get(re.sub(r"\[\d+\]", "[]", _canonical_path(prefix, aliases))
                                     + ("." if prefix else "") + key)
                if target is not None:
                    canonical_key = target.rsplit(".", 1)[-1]
                    if canonical_key in value:
                        # Compare loaded values before validation can discard either spelling.
                        left = _comparison_json(child)
                        right = _comparison_json(value[canonical_key])
                        if left != right:
                            conflicts.update((path, f"{prefix}.{canonical_key}" if prefix
                                              else canonical_key))
                walk(child, path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{prefix}[{index}]")

    walk(raw_args)
    return tuple(sorted(conflicts))


def coverage_paths(args: dict[str, Any], ignored: frozenset[str], written: set[str] | None):
    """Keep written indexed leaves and derive shape from those same leaves."""
    leaves = _set_key_paths(args, ignored_paths=ignored, indexed=True)
    if written is not None:
        leaves.intersection_update(written)
    return (tuple(sorted({re.sub(r"\[\d+\]", "[]", path) for path in leaves})),
            tuple(sorted(leaves)))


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
    Arguments that still hold an unrendered template belong to a task that failed before
    ansible-core rendered them; they are withheld as a whole and never validated.
    """
    if not isinstance(raw_args, dict):
        return None
    task_params = {key: value for key, value in raw_args.items()
                   if not (isinstance(key, str) and key.startswith("_ansible_"))}
    if _any_leaf(task_params, unrendered_template):
        return None  # Template text is never validated as if it were a value.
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
        params = json.loads(json.dumps(task_params))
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
    if isinstance(value, Mapping):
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
