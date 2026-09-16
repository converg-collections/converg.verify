# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn supported resource module arguments into vendor neutral intent.

The callback receives validated module arguments. Adapters project only the
leaf values they understand. Every other set leaf is retained only as a key
path in ``shape`` so unsupported changes fail closed without recording values.
"""

from __future__ import annotations

from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.records import NeighborIntent

SUPPORTED_STATES = frozenset({"merged"})


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _set_key_paths(
    value: Any,
    prefix: str = "",
    ignored_paths: frozenset[str] = frozenset(),
) -> set[str]:
    """Return paths to non-null leaves without retaining their values."""
    if prefix in ignored_paths:
        return set()
    if isinstance(value, dict):
        paths: set[str] = set()
        for key, child in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            paths.update(_set_key_paths(child, child_prefix, ignored_paths))
        return paths
    if isinstance(value, list):
        paths = set()
        for child in value:
            paths.update(_set_key_paths(child, f"{prefix}[]", ignored_paths))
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
        neighbor_alias: str,
        shutdown_is_dict: bool,
    ) -> None:
        self.action = action
        self.neighbor_key = neighbor_key
        self.neighbor_alias = neighbor_alias
        self.shutdown_is_dict = shutdown_is_dict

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

        ignored = frozenset({f"config.{self.neighbor_alias}"})
        return {
            "as_number": config.get("as_number"),
            "state": args.get("state"),
            "neighbors": neighbors,
            "shape": tuple(sorted(_set_key_paths(args, ignored_paths=ignored))),
        }

    def supports(self, fields: dict[str, Any]) -> bool:
        shape = fields.get("shape")
        if not isinstance(shape, (list, tuple, set, frozenset)):
            return False
        return fields.get("state") in SUPPORTED_STATES and set(shape).issubset(self.claimed_fields)

    def to_intent(self, device: str, fields: dict[str, Any]) -> list[NeighborIntent]:
        local_as = _as_int(fields.get("as_number"))
        intents: list[NeighborIntent] = []
        for neighbor in fields.get("neighbors") or []:
            if not isinstance(neighbor, dict):
                continue
            peer = neighbor.get("neighbor_address")
            if not peer:
                continue
            enabled: bool | None = None
            if "shutdown" in neighbor:
                shutdown = neighbor["shutdown"]
                if self.shutdown_is_dict:
                    enabled = not shutdown["set"]
                else:
                    enabled = not shutdown
            intents.append(
                NeighborIntent(
                    device=device,
                    peer=str(peer),
                    local_as=local_as,
                    remote_as=_as_int(neighbor.get("remote_as")),
                    present=True,
                    enabled=enabled,
                    ipv4_unicast=True,
                )
            )
        return intents


_REGISTRY: dict[str, BgpGlobalAdapter] = {
    "cisco.ios.ios_bgp_global": BgpGlobalAdapter(
        action="cisco.ios.ios_bgp_global",
        neighbor_key="neighbors",
        neighbor_alias="neighbor",
        shutdown_is_dict=True,
    ),
    "arista.eos.eos_bgp_global": BgpGlobalAdapter(
        action="arista.eos.eos_bgp_global",
        neighbor_key="neighbor",
        neighbor_alias="neighbors",
        shutdown_is_dict=False,
    ),
}


def for_action(action: str) -> BgpGlobalAdapter | None:
    """Return the adapter for an exact action name, if one is supported."""
    return _REGISTRY.get(action)


def supported_actions() -> frozenset[str]:
    """Return every action with an intent adapter."""
    return frozenset(_REGISTRY)
