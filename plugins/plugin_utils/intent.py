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


class IntentCompilationError(Exception):
    """A task outside the classified supported subset reached compilation."""


@dataclass(frozen=True)
class _ComposedIntent:
    intent: NeighborIntent
    fixed_field_sources: dict[str, int]


def compile_intent(supported_tasks: list[CapturedTask]) -> list[NeighborIntent]:
    """Fold a classified supported subset into one intent per neighbor."""
    composed: dict[tuple[str, str], _ComposedIntent] = {}

    for task in sorted(supported_tasks, key=lambda item: item.sequence):
        adapter = adapters.for_action(task.action)
        if adapter is None:
            raise IntentCompilationError(
                f"task sequence {task.sequence} has no intent adapter"
            )

        if (
            not task.args_available
            or task.failed
            or task.skipped
            or task.unreachable
            or task.check_mode
        ):
            raise IntentCompilationError(
                f"task sequence {task.sequence} is not in the supported configuration subset"
            )

        fields = task.to_dict()["fields"]
        invalid_fields = adapter.invalid_fields(fields)
        if invalid_fields:
            raise IntentCompilationError(
                f"task sequence {task.sequence} cannot compile field {invalid_fields[0]}"
            )
        if not adapter.supports(fields):
            raise IntentCompilationError(
                f"task sequence {task.sequence} is not supported by its intent adapter"
            )
        try:
            produced_intents = adapter.to_intent(task.host, fields)
        except adapters.AdapterFieldError as error:
            raise IntentCompilationError(
                f"task sequence {task.sequence} cannot compile field {error.field}"
            ) from error
        if not produced_intents:
            raise IntentCompilationError(
                f"task sequence {task.sequence} produced no verifiable intent"
            )
        for produced in produced_intents:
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
