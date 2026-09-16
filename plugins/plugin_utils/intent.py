# SPDX-License-Identifier: GPL-3.0-or-later
"""Compose captured tasks into final vendor-neutral neighbor intent."""

from __future__ import annotations

from dataclasses import dataclass

from ansible_collections.converg.verify.plugins.plugin_utils import adapters
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    NeighborIntent,
)


class IntentConflict(Exception):
    """Two tasks expressed incompatible intent for the same neighbor."""


@dataclass(frozen=True)
class _ComposedIntent:
    intent: NeighborIntent
    fixed_field_sources: dict[str, int]


def compile_intent(tasks: list[CapturedTask]) -> list[NeighborIntent]:
    """Fold captured tasks in execution order into one intent per neighbor."""
    composed: dict[tuple[str, str], _ComposedIntent] = {}

    for task in sorted(tasks, key=lambda item: item.sequence):
        adapter = adapters.for_action(task.action)
        if adapter is None:
            continue

        fields = task.to_dict()["fields"]
        for produced in adapter.to_intent(task.host, fields):
            key = (produced.device, produced.peer)
            existing = composed.get(key)
            if existing is None:
                composed[key] = _initial(produced, task.sequence)
            else:
                composed[key] = _refine(existing, produced, task.sequence)

    return [composed[key].intent for key in sorted(composed)]


def _initial(produced: NeighborIntent, sequence: int) -> _ComposedIntent:
    intent = NeighborIntent(
        device=produced.device,
        peer=produced.peer,
        local_as=produced.local_as,
        remote_as=produced.remote_as,
        present=produced.present,
        enabled=produced.enabled,
        ipv4_unicast=produced.ipv4_unicast,
        sources=(sequence,),
    )
    fixed_field_sources = {
        field: sequence
        for field in ("local_as", "remote_as")
        if getattr(produced, field) is not None
    }
    return _ComposedIntent(intent, fixed_field_sources)


def _refine(
    existing: _ComposedIntent,
    later: NeighborIntent,
    sequence: int,
) -> _ComposedIntent:
    """Apply only values that the later task explicitly expressed."""
    earlier = existing.intent
    fixed_field_sources = dict(existing.fixed_field_sources)
    local_as = _reconcile_fixed(
        earlier,
        "local_as",
        earlier.local_as,
        later.local_as,
        fixed_field_sources,
        sequence,
    )
    remote_as = _reconcile_fixed(
        earlier,
        "remote_as",
        earlier.remote_as,
        later.remote_as,
        fixed_field_sources,
        sequence,
    )

    enabled = earlier.enabled if later.enabled is None else later.enabled
    present = earlier.present if later.present is None else later.present
    intent = NeighborIntent(
        device=earlier.device,
        peer=earlier.peer,
        local_as=local_as,
        remote_as=remote_as,
        present=present,
        enabled=enabled,
        ipv4_unicast=later.ipv4_unicast,
        sources=earlier.sources + (sequence,),
    )
    return _ComposedIntent(intent, fixed_field_sources)


def _reconcile_fixed(
    intent: NeighborIntent,
    field: str,
    earlier: int | None,
    later: int | None,
    field_sources: dict[str, int],
    sequence: int,
) -> int | None:
    if later is None:
        return earlier
    if earlier is None:
        field_sources[field] = sequence
        return later
    if earlier != later:
        earlier_sequence = field_sources[field]
        raise IntentConflict(
            f"conflicting {field} for {intent.device} neighbor {intent.peer} "
            f"in sequences {earlier_sequence} and {sequence}: "
            f"{earlier} and {later}"
        )
    return earlier


def affected_devices(intents: list[NeighborIntent]) -> list[str]:
    """Return devices that have compiled intent in stable order."""
    return sorted({item.device for item in intents})
