# SPDX-License-Identifier: GPL-3.0-or-later
"""Compose captured tasks into final vendor-neutral neighbor intent."""

from __future__ import annotations

from ansible_collections.converg.verify.plugins.plugin_utils import adapters, bindings
from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet


class IntentConflict(Exception):
    """Two tasks expressed incompatible intent for the same neighbor."""


class IntentCompilationError(Exception):
    """A task outside the classified supported subset reached compilation."""


def compile_intent(supported_tasks, *, retirement_audit=None, trace=None):
    """Compose module expressions by category and full subject key.

    An optional proof trace registers every expression of every action, with the entry
    path a migrated action's capture recorded, and records what composition did to it.
    """
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils import engine, proof
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

    expressions = {}
    for task in sorted(supported_tasks, key=lambda item: item.sequence):
        adapter = adapters.for_action(task.action)
        if adapter is None:
            raise IntentCompilationError(f"task sequence {task.sequence} has no intent adapter")
        if (not task.args_available or task.failed or task.skipped
                or task.unreachable or task.check_mode):
            raise IntentCompilationError(
                f"task sequence {task.sequence} is not in the supported configuration subset")
        fields = task.to_dict()["fields"]
        invalid = adapter.invalid_fields(fields)
        if invalid:
            raise IntentCompilationError(
                f"task sequence {task.sequence} cannot compile field {invalid[0]}")
        if not adapter.supports(fields):
            raise IntentCompilationError(
                f"task sequence {task.sequence} is not supported by its intent adapter")
        produced = adapter.to_assertions(
            task.host, fields, bindings.get(adapter.category.name, adapter.platform))
        if not produced:
            raise IntentCompilationError(f"task sequence {task.sequence} produced no verifiable intent")
        if trace is not None and proof.is_migrated(task.action):
            declared = (fields.get("proof") or {}).get("entries", ())
            if len(declared) != len(produced):
                trace.problems.append(f"task {task.sequence} produced {len(produced)} expressions "
                                      f"for {len(declared)} proof entries")
        for ordinal, item in enumerate(produced):
            item = replace(item, sources=(task.sequence,))
            if trace is not None:
                entry = (proof.entry_for(fields, task.sequence, ordinal, item, trace.problems)
                         if proof.is_migrated(task.action) else None)
                trace.expression(get(item.category), len(expressions.get(item.category, ())),
                                 sequence=task.sequence, action=task.action, ordinal=ordinal,
                                 entry=entry, item=item)
            expressions.setdefault(item.category, []).append(item)
    result = []
    for name, items in sorted(expressions.items()):
        category = get(name)
        by_platform = {b.platform: b for b in bindings.for_category(name)}
        try:
            composed = engine.compose(category, items, by_platform, retirement_audit=retirement_audit,
                                      trace=trace)
            if category.conflicts is not None:
                category.conflicts(composed)
            result.extend(engine.fill_defaults(category, by_platform[item.platform], item, trace=trace)
                          for item in composed)
        except engine.CompositionConflict as error:
            raise IntentConflict(str(error)) from error
    return result


def affected_devices(intents: list[AssertionSet]) -> list[str]:
    """Return devices that have compiled intent in stable order."""
    return sorted({item.device for item in intents})
