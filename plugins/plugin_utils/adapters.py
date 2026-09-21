# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn supported resource module arguments into vendor neutral intent.

The callback receives validated module arguments. Adapters project only the
leaf values they understand. Every other set leaf is retained only as a key
path in ``shape`` and indexed ``leaf_paths``. Admission keeps supported claims
while coverage names unclaimed leaves without recording their values.
"""

from __future__ import annotations

import importlib
import re
from functools import cache
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CATEGORY, CELL
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    STATE_SEMANTICS,
    SubjectKey,
)

SUPPORTED_STATES = frozenset(state for state, semantics in STATE_SEMANTICS.items() if semantics.admitted)
MAX_AS_NUMBER = (1 << 32) - 1


class AdapterFieldError(ValueError):
    """A captured field cannot be converted into verifiable intent."""

    def __init__(self, field: str) -> None:
        self.field = field
        super().__init__(f"field {field} is not verifiable")


def _as_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise AdapterFieldError(field)
    text = str(value).strip()
    try:
        if "." in text:
            parts = text.split(".")
            if len(parts) != 2 or any(not part.isdigit() for part in parts):
                raise ValueError
            high, low = (int(part) for part in parts)
            if high > 65535 or low > 65535:
                raise ValueError
            parsed = high * 65536 + low
        else:
            parsed = int(text)
        if parsed < 0 or parsed > MAX_AS_NUMBER:
            raise ValueError
        return parsed
    except (TypeError, ValueError) as error:
        raise AdapterFieldError(field) from error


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


class BgpGlobalAdapter:
    """Adapter for one vendor's BGP global resource module."""

    def __init__(
        self,
        action: str,
        neighbor_key: str,
        shutdown_is_dict: bool,
        argspec_module: str,
        argspec_class: str,
    ) -> None:
        self.action = action
        self.platform = "cisco.ios.ios" if action.startswith("cisco.ios.") else "arista.eos.eos"
        self.category = CATEGORY
        self.neighbor_key = neighbor_key
        self.shutdown_is_dict = shutdown_is_dict
        self.argspec_module = argspec_module
        self.argspec_class = argspec_class

    @property
    def claimed_fields(self) -> tuple[str, ...]:
        prefix = f"config.{self.neighbor_key}[]"
        shutdown = f"{prefix}.shutdown.set" if self.shutdown_is_dict else f"{prefix}.shutdown"
        return (
            "config.as_number",
            f"{prefix}.neighbor_address",
            f"{prefix}.remote_as",
            shutdown,
            "state",
        )

    def extract(self, args: dict[str, Any]) -> dict[str, Any]:
        """Project claimed values and retain all set leaves as value-free paths."""
        config = args.get("config")
        if not isinstance(config, dict):
            config = {}
        raw_neighbors = config.get(self.neighbor_key)
        if not isinstance(raw_neighbors, list):
            raw_neighbors = []

        neighbors: list[dict[str, Any]] = []
        for raw_neighbor in raw_neighbors:
            if not isinstance(raw_neighbor, dict):
                neighbors.append({})
                continue
            neighbor: dict[str, Any] = {}
            for key in ("neighbor_address", "remote_as"):
                if raw_neighbor.get(key) is not None:
                    neighbor[key] = raw_neighbor[key]

            shutdown = raw_neighbor.get("shutdown")
            if self.shutdown_is_dict:
                if isinstance(shutdown, dict) and shutdown.get("set") is not None:
                    neighbor["shutdown"] = {"set": shutdown["set"]}
            elif shutdown is not None:
                neighbor["shutdown"] = shutdown
            neighbors.append(neighbor)

        ignored = _argspec_alias_paths(self.argspec_module, self.argspec_class)
        return {
            "as_number": config.get("as_number"),
            "state": args.get("state"),
            "neighbors": neighbors,
            "shape": tuple(sorted(_set_key_paths(args, ignored_paths=ignored))),
            "leaf_paths": tuple(sorted(_set_key_paths(args, ignored_paths=ignored, indexed=True))),
        }

    def supports(self, fields: dict[str, Any]) -> bool:
        shape = fields.get("shape")
        if not isinstance(shape, (list, tuple, set, frozenset)):
            return False
        return (
            fields.get("state") in SUPPORTED_STATES
            and not self.invalid_fields(fields)
        )

    def invalid_fields(self, fields: dict[str, Any]) -> tuple[str, ...]:
        """Name fields whose present values cannot become intent."""
        invalid: list[str] = []
        try:
            _as_int(fields.get("as_number"), "config.as_number")
        except AdapterFieldError as error:
            invalid.append(error.field)

        neighbors = fields.get("neighbors")
        if not isinstance(neighbors, (list, tuple)):
            return ("config.neighbors",)
        for index, neighbor in enumerate(neighbors):
            prefix = f"config.{self.neighbor_key}[{index}]"
            if not isinstance(neighbor, dict):
                invalid.append(prefix)
                continue
            if "shutdown" in neighbor:
                shutdown = neighbor["shutdown"]
                if self.shutdown_is_dict:
                    shutdown = shutdown.get("set") if isinstance(shutdown, dict) else None
                if type(shutdown) is not bool:
                    invalid.append(f"{prefix}.shutdown")
            peer = neighbor.get("neighbor_address")
            if not is_canonical_ipv4(peer):
                invalid.append(f"{prefix}.neighbor_address")
            try:
                _as_int(neighbor.get("remote_as"), f"{prefix}.remote_as")
            except AdapterFieldError as error:
                invalid.append(error.field)
        return tuple(invalid)

    def subject_keys(self, device, fields):
        """Name transcript subjects even when a different leaf makes the task unsupported."""
        return tuple(SubjectKey(device, CELL, neighbor["neighbor_address"])
                     for neighbor in fields.get("neighbors", ())
                     if isinstance(neighbor, dict)
                     and is_canonical_ipv4(neighbor.get("neighbor_address")))

    def to_assertions(self, device, fields):
        invalid = self.invalid_fields(fields)
        if invalid:
            raise AdapterFieldError(invalid[0])
        if not self.supports(fields):
            raise AdapterFieldError("shape or state")
        local_as = _as_int(fields.get("as_number"), "config.as_number")
        produced = []
        for index, neighbor in enumerate(fields["neighbors"]):
            values = {"present": True}
            if local_as is not None:
                values["local_as"] = local_as
            remote_as = _as_int(neighbor.get("remote_as"),
                                f"config.{self.neighbor_key}[{index}].remote_as")
            if remote_as is not None:
                values["remote_as"] = remote_as
            if "shutdown" in neighbor:
                shutdown = neighbor["shutdown"]
                values["enabled"] = not (shutdown["set"] if self.shutdown_is_dict else shutdown)
            produced.append(
                engine.assert_named(
                    self.category,
                    SubjectKey(device, CELL, neighbor["neighbor_address"]), self.platform,
                    values, fields["state"],
                )
            )
        return produced

    def to_intent(self, device, fields):
        return self.to_assertions(device, fields)


_SPELLINGS: dict[str, BgpGlobalAdapter] = {
    "cisco.ios.ios_bgp_global": BgpGlobalAdapter(
        action="cisco.ios.ios_bgp_global",
        neighbor_key="neighbors",
        shutdown_is_dict=True,
        argspec_module=(
            "ansible_collections.cisco.ios.plugins.module_utils.network.ios.argspec."
            "bgp_global.bgp_global"
        ),
        argspec_class="Bgp_globalArgs",
    ),
    "arista.eos.eos_bgp_global": BgpGlobalAdapter(
        action="arista.eos.eos_bgp_global",
        neighbor_key="neighbor",
        shutdown_is_dict=False,
        argspec_module=(
            "ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec."
            "bgp_global.bgp_global"
        ),
        argspec_class="Bgp_globalArgs",
    ),
}


def for_action(action: str) -> BgpGlobalAdapter | None:
    """Return the adapter for an exact action name, if one is supported."""
    return _SPELLINGS.get(action)


def supported_actions() -> frozenset[str]:
    """Return every action with an intent adapter."""
    return frozenset(_SPELLINGS)
