# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped observed preservation. All interval claims are conditional on Sigma."""
from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import product
from types import MappingProxyType, SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    classify,
    engine,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    get,
    names,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Cell,
    FactRecord,
    FamilyFacts,
    Kind,
    Polarity,
    Role,
    Row,
    RowOutcome,
    RowStatus,
    Scope,
    SetRow,
    SubjectKey,
    values_equal,
)
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import counted
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    HORIZON_EXPIRED,
    CapturedTask,
    Obligation,
    _plain,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
    finite_nonnegative,
    valid_read_timing,
)


class _PartialFact(SimpleNamespace):
    """Partial health facts reuse the record lookup with no retained cause mapping."""

    unreadable_reasons = MappingProxyType({})
    unreadable_text = MappingProxyType({})
    reason_for = FactRecord.reason_for
    text_for = FactRecord.text_for


POLICY = "preservation_unknown_nonblocking"
EXPIRED = frozenset({DEADLINE_EXPIRED, HORIZON_EXPIRED})
# Exclusions describe unavailable evidence, never an observed outcome.
AVAILABILITY_REASONS = frozenset({
    "no_certified_age_witness", "uncertified_clock_basis", "unread_cell",
    "missing_read_timing", "missing_change_start", "timing_uncertainty",
    "deleted_out_of_band", "unread_cells", "untouched_devices", "record_age_needs_baseline", "vacuous_needs_history",
    "counter_reset_in_window", "health_field_unreadable", "population_undetermined",
    "baseline_missing", "baseline_read_failed", "baseline_link_undecidable",
})
STATUSES = frozenset({"PRESERVED", "REESTABLISHED", "HEALTHY_AT_READ", "HEALTHY_AT_BOTH_ENDS", "KEPT", "UNKNOWN", "REFUTED"})
EVIDENCE_SCOPES = frozenset({"none", "point", "points", "interval", "endpoints"})
COUNTS = ("preserved", "reestablished", "healthy_at_read", "unknown", "refuted")
BASELINE_COUNTS = ("healthy_at_both_ends", "kept")
# Named subjects whose kept fields were compared because no obligation that names them sets one.
NAMED_COUNT = "named_compared"
KEPT_CLAIMS = frozenset({"equal_at_baseline_and_read", "configuration_kept"})
DEVICES_NAMED = 3
REASON_TEXT = {
    "deleted_out_of_band": "out-of-band deletions not covered; add the converg.verify.baseline play before the first change",
    "unread_cells": "cells not read",
    "untouched_devices": "untouched devices",
    "health_field_unreadable": "health field unreadable",
    "population_undetermined": "preservation population membership unreadable",
    "vacuous_needs_history": "never-established record needs pre-change history; add the converg.verify.baseline play and certified transition history",
    "record_age_needs_baseline": "record age needs a pre-change read; add the converg.verify.baseline play before the first change",
    "counter_reset_in_window": "a refuting counter was reset inside the window",
    "no_certified_age_witness": "no certified age witness",
    "uncertified_clock_basis": "uncertified clock basis",
    "unread_cell": "cell not read", "missing_read_timing": "read timing unavailable",
    "missing_change_start": "change start unavailable",
    "timing_uncertainty": "timing uncertainty",
    "baseline_missing": "no baseline; add the converg.verify.baseline play before the first change",
    "baseline_read_failed": "the baseline read failed; rerun the converg.verify.baseline play before the first change",
    "baseline_link_undecidable": "the baseline and final record cannot be linked to the same incarnation",

}


def transcript_context(tasks: list[CapturedTask], hosts: dict, enabled: bool) -> dict:
    """Use every potentially mutating task, even when changed is false."""
    if type(enabled) is not bool:
        raise ValueError("preservation must be a boolean")
    excluded: dict[str, set[str]] = {}
    subjects = set()
    starts = []
    complete = True
    for task in tasks:
        adapter = adapters.for_action(task.action)
        if adapter is not None:
            for subject in adapter.subject_keys(task.host, task.to_dict()["fields"]):
                subjects.add(subject)
                excluded.setdefault(subject.device, set()).add(subject.key)
        klass = classify.classify(task, hosts).klass
        if klass not in {classify.SUPPORTED_CONFIG, classify.UNSUPPORTED, classify.AUTOMATION_FAILED}:
            continue
        if task.check_mode or task.skipped:
            continue
        start, end = task.started_monotonic, task.ended_monotonic
        if (task.start_status != "paired" or not finite_nonnegative(start)
                or not finite_nonnegative(end) or start > end):
            complete = False
        else:
            starts.append(start)
    return {"enabled": enabled, "started_monotonic": min(starts) if starts and complete else None,
            "excluded": {device: sorted(peers) for device, peers in sorted(excluded.items())},
            "subjects": [subject.to_dict() for subject in sorted(subjects)]}


def _context_valid(context: object) -> bool:
    if isinstance(context, dict) and "subjects" in context:
        try:
            projection = {}
            for value in context["subjects"]:
                subject = SubjectKey.from_dict(value)
                projection.setdefault(subject.device, set()).add(subject.key)
            if {device: sorted(keys) for device, keys in projection.items()} != context["excluded"]:
                return False
        except (ValueError, TypeError, KeyError, AttributeError):
            return False
    return (isinstance(context, dict)
            and set(context) in ({"enabled", "started_monotonic", "excluded"},
                                 {"enabled", "started_monotonic", "excluded", "subjects"})
            and type(context["enabled"]) is bool
            and isinstance(context["excluded"], dict)
            and all(isinstance(device, str) and isinstance(peers, list)
                    and all(isinstance(peer, str) for peer in peers)
                    for device, peers in context["excluded"].items()))


def _literal_cells(binding):
    """The cells a binding reads with fixed commands for every category read it declares.

    A read one platform adds to a claim kind only joins the category's own reads, so a
    fixed command for it alone never makes its cell a read cell.
    """
    named = {read_id for kind in get(binding.category).kinds for read_id in kind.reads}
    needed = named & {read.read_id for read in binding.reads}
    by_cell = {}
    for read in binding.reads:
        if not read.parameters:
            by_cell.setdefault(read.cell, set()).add(read.read_id)
    return {cell for cell, available in by_cell.items() if needed <= available}


def _declared_domains():
    return [(get(name), cell) for name in names()
            for cell in sorted(set().union(*(_literal_cells(binding)
                                             for binding in bindings.for_category(name))))]


def presence_only_health(category):
    """Presence attributes and predicates covering the declared vocabulary add no health claim."""
    health = category.preservation.health
    presence = {attribute.name for attribute in category.attributes if attribute.kind is Kind.PRESENCE}
    if health.field in presence:
        return True
    names = health_fields(health)
    domains = []
    for name in names:
        field = next(field for field in category.fields if field.name == name)
        values = (True,) if name in presence else field.values or getattr(field.domain, "values", None)
        if not values:
            return False
        domains.append(values)
    return all(health.holds(_PartialFact(values=dict(zip(names, values)), unreadable=frozenset()))
               for values in product(*domains))


def _endpoint_notes(domains):
    categories = {category.name: category for category, _cell in domains}
    return [f"{name} makes no endpoint claim because its health rule is presence only"
            for name, category in sorted(categories.items()) if presence_only_health(category)]


def _scope(domains):
    return "; ".join([category.preservation.scope(cell) for category, cell in domains] + _endpoint_notes(domains))


def _scope_domains(report):
    """Resolve the printed scope back to declared cells without a category default."""
    remaining = report["scope"]
    selected = []
    candidates = list(_declared_domains())
    carried = [item.get("cell", {}) for item in report.get("context", {}).get("subjects", [])]
    carried += [{key: value for key, value in item.items()
                 if key in {name for category in (get(n) for n in names()) for name in category.cells}}
                for item in report.get("cells", []) + report.get("findings", [])]
    known = {(category.name, cell) for category, cell in candidates}
    for cell in {Cell.from_dict(dimensions) for dimensions in carried}:
        for name in names():
            if (name, cell) not in known and any(binding.covers(cell) for binding in bindings.for_category(name)):
                candidates.append((get(name), cell))
    for category, cell in sorted(candidates, key=lambda pair: (pair[0].name, pair[1])):
        phrase = category.preservation.scope(cell)
        if remaining == phrase:
            selected.append((category, cell))
            remaining = ""
            break
        if remaining.startswith(phrase + "; "):
            selected.append((category, cell))
            remaining = remaining[len(phrase) + 2:]
    if not selected or report["scope"] != _scope(selected):
        raise ValueError("invalid preservation scope description")
    return selected


def _finding_domain(finding, domains):
    declared = _declared_domains()
    dimension_names = {key for _category, cell in declared for key, _value in cell.dimensions}
    dimensions = {key: finding[key] for key in dimension_names if key in finding}
    category = get(finding["category"])
    cell = Cell.from_dict(dimensions)
    matches = [(category, cell)] if any(binding.covers(cell) for binding in bindings.for_category(category.name)) else []
    if len(matches) != 1 or matches[0] not in domains:
        raise ValueError("preservation cell is not declared by its category or scope")
    return matches[0]


def claim_kind(category, platform, cell) -> str:
    """The preservation claim a cell can make, from the sealed read's declared witness.

    `interval` needs a certified witness whose age resets when the subject leaves
    health; a record age proves only the record's life and stays `point` until a
    pre-change read of the same record exists. Derived from sealed data and the
    registry alone, so decide and enforce compute the same claim.
    """
    spec = category.preservation
    binding = bindings.get(category.name, platform)
    if spec.witness is None or binding is None:
        return "point"
    for read in binding.reads:
        if read.matches(cell) and read.certified and spec.witness in read.witnesses:
            source = next((item for item in binding.witnesses if item.name == spec.witness), None)
            if source is not None and source.certified and source.resets_on_leaving:
                return "interval"
    return "point"


def _counter_change(index: FactIndex, obligation: Obligation, subject: SubjectKey, base: Obligation | None = None):
    """Any observed increase refutes; a reset cannot hide a later refutation.

    The baseline entry comes from `base`, the family's baseline obligation, and the reads
    from `obligation`. A counter missing from either decode is not compared.
    """
    category = get(obligation.category)
    refuting = [field.name for field in category.fields
                if field.role is Role.COUNTER and field.refutes_stability]
    previous, reset = None, None
    baseline = index.baseline(base or obligation)
    entries = list(enumerate(index.history(obligation)))
    if baseline is not None and baseline.family is not None:
        entries.insert(0, ("baseline", baseline))
    for number, entry in entries:
        fact = entry.family.get(subject) if entry.family is not None else None
        if fact is None:
            previous = None
            continue
        current = {name: fact.values.get(name) for name in refuting
                   if type(fact.values.get(name)) is int
                   and name not in fact.unreadable and "*" not in fact.unreadable}
        if previous is not None:
            for name, value in current.items():
                before = previous[1].get(name)
                if before is not None and value != before:
                    moved = {"field": name, "values": [before, value], "reads": [previous[0], number],
                             "direction": "increase" if value > before else "decrease"}
                    if value > before:
                        return moved
                    if reset is None:
                        reset = moved
        previous = (number, current)
    return reset


def health_fields(health) -> tuple[str, ...]:
    """Every record field the health rule reads: its own field and each condition field."""
    names = [health.field]

    def conditions(expected):
        for condition, alternative in getattr(expected, "alternatives", ()):
            if condition is not None and condition.field not in names:
                names.append(condition.field)
            conditions(alternative)

    conditions(health.expected)
    return tuple(names)


def evidence_fields(category):
    """Retain population, health and witness inputs for replay."""
    names = set(health_fields(category.preservation.health))
    names.update(condition.field for condition in category.preservation.population)
    for binding in bindings.for_category(category.name):
        for source in binding.witnesses:
            if source.name == category.preservation.witness:
                names.update(entry.when.field for entry in source.certified if entry.when is not None)
    return sorted(names)


def _population_status(spec, fact):
    """Reuse scope placement per record so one unknown does not hide other survivors."""
    scope = Scope(fact.subject.device, fact.subject.cell, spec.population)
    members = engine.scope_members(scope, FamilyFacts((fact,)))
    if isinstance(members, RowOutcome):
        return RowStatus.UNKNOWN
    return RowStatus.PROVEN if members else RowStatus.REFUTED


def _declared_reason(index, obligation, reference, name):
    """True when any declared read of the obligation carries the availability reason."""
    for ref in (reference, *obligation.reads):
        try:
            if index.read_for(obligation, ref).availability_reason == name:
                return True
        except ValueError:
            continue
    return False


def _read_problem(index: FactIndex, device: str, reference: str, start: object) -> tuple[str, str] | None:
    obs = index.observations[reference]
    if not obs.rounds:
        return "unread_cell", "No complete read cell is available; preservation is unknown."
    if obs.error and obs.error not in EXPIRED:
        return "unread_cell", "The final read failed; preservation has no usable observation."
    timing = index.bracket(device, reference)
    if not valid_read_timing(timing):
        return "missing_read_timing", "The final read has no valid retained timing and value."
    if not finite_nonnegative(start):
        return "missing_change_start", "The first captured mutating task has no valid start before the read."
    if start > timing["read_started_monotonic"]:
        raise ValueError(f"{device} change start is after the final read start")
    return None


def _interval_gap(source, fact, bounds, uncertified_clock):
    if source is None:
        return "the EOS clock basis is uncertified" if uncertified_clock else "no age witness is available"
    if not source.resets_on_leaving:
        return "the record age needs a pre-change read of the same record; add the converg.verify.baseline play before the first change"
    age = fact.values.get(source.name)
    if isinstance(age, Mapping):
        if age.get("basis") != source.basis:
            return "the age uses an uncertified basis"
        seconds = age.get("seconds")
        if (finite_nonnegative(seconds) and source.certified
                and not any(entry.low <= seconds < entry.high for entry in source.certified)):
            return "the age is outside the certified range"
    if uncertified_clock and (not isinstance(age, Mapping) or age.get("seconds") is None):
        return "the EOS clock basis is uncertified"
    if bounds is not None:
        return "the certified age overlaps the change boundary"
    return "no certified age witness covers it"


def _finding(device: str, peer: str | None, reference: str | None,
             index: FactIndex, policy, start: object,
             problem: tuple[str, str] | None = None, *,
             obligation: Obligation | None = None, claim: str = "interval",
             base: Obligation | None = None) -> dict:
    item = _health_finding(device, peer, reference, index, policy, start, problem,
                           obligation=obligation, claim=claim, base=base)
    if obligation is None or problem or peer is None:
        return item
    spec = get(obligation.category).preservation
    # Equal configuration never hides a refuted health claim.
    if not spec.kept or item["status"] == "REFUTED":
        return item
    baseline = index.baseline(base or obligation)
    if baseline is None:
        if device in index.baseline_devices:
            item["detail"] += (" Kept configuration fields are not compared: the baseline holds "
                               "no read of this family's claims.")
        else:
            item["detail"] += (" Kept configuration fields are not compared: no baseline; "
                               "add the converg.verify.baseline play before the first change.")
        return item
    if "baseline" not in item["evidence"] or item["claim"] == "created_during_window":
        return item
    # Across two decodes an unreadable health field stays unknown; kept fields never override it.
    if base is not None and base is not obligation and item["exclusion_reason"] == "health_field_unreadable":
        return item
    subject = SubjectKey(device, obligation.cell, peer)
    prior = baseline.family.get(subject)
    fact = index.history(obligation)[-1].family.get(subject)
    if prior is None or fact is None:
        return item
    item["evidence"]["counter"] = None
    return _kept_finding(item, spec, prior, fact)


def _health_finding(device: str, peer: str | None, reference: str | None,
                    index: FactIndex, policy, start: object,
                    problem: tuple[str, str] | None = None, *,
                    obligation: Obligation | None = None, claim: str = "interval",
                    base: Obligation | None = None) -> dict:
    cell = (obligation.cell.to_dict()
            if obligation is not None and isinstance(obligation.cell, Cell) else {})
    item = {"claim_class": "preservation", "device": device, "peer": peer, **cell,
            "category": obligation.category if obligation is not None else None,
            "status": "UNKNOWN", "in_scope": False,
            "exclusion_reason": "timing_uncertainty", "detail": "", "healthy_at_start": "UNKNOWN",
            "claim": "healthy_before_implies_healthy_after", "evidence_scope": "none",
            "evidence": {"started_monotonic": start, "read_timing": {}, "age": None,
                         "state": None, "age_bounds_seconds": None,
                         "window_bounds_seconds": None, "clock_skew_bound_seconds": None,
                         "clock_drift_bound_ppm": None,
                         "counter": None, "fields": {}}}
    if reference is not None:
        item["evidence"]["read_timing"] = dict(index.bracket(device, reference))
        item["evidence"]["clock_skew_bound_seconds"] = policy.clock_skew_bound_seconds
        item["evidence"]["clock_drift_bound_ppm"] = policy.clock_drift_bound_ppm
    if problem:
        item["exclusion_reason"], item["detail"] = problem
        return item
    category = get(obligation.category)
    fact = index.history(obligation)[-1].family.get(SubjectKey(device, obligation.cell, peer))
    neighbor = fact.values if fact is not None else {}
    spec = category.preservation
    item["evidence"].update(state=neighbor.get(spec.health.field),
                            age=_plain(neighbor.get(spec.witness)) if spec.witness else None,
                            fields={name: _plain(neighbor.get(name)) for name in evidence_fields(category)
                                    if fact is not None and name in neighbor})
    anchored = item["evidence"]["age"]
    if isinstance(anchored, dict) and isinstance(anchored.get("anchor"), dict):
        item["evidence"]["anchor"] = anchored.pop("anchor")
    if fact is not None and fact.unreadable:
        item["evidence"]["unreadable"] = sorted(fact.unreadable)
    if fact is not None and _population_status(spec, fact) is RowStatus.UNKNOWN:
        item["exclusion_reason"] = "population_undetermined"
        item["detail"] = "Preservation population membership cannot be determined; preservation is unknown."
        return item
    if _baseline_finding(item, category, fact, obligation, index, policy, start, reference, base):
        return item
    unavailable = spec.health.unreadable_reasons(fact) if fact is not None else {}
    if unavailable:
        item["exclusion_reason"] = "health_field_unreadable"
        detail = ", ".join(f"{field} ({reason})" for field, reason in unavailable.items())
        item["detail"] = f"Health field unreadable: {detail}; preservation is unknown."
        return item
    timing = index.bracket(device, reference)
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    source = index.witness_source(obligation, spec.witness)
    moved = (_counter_change(index, obligation, SubjectKey(device, obligation.cell, peer), base)
             if fact is not None else None)
    if moved is not None:
        item["evidence"]["counter"] = moved
        item["evidence"]["window_bounds_seconds"] = [shortest, longest]
        if moved["direction"] == "increase":
            item["status"], item["evidence_scope"] = "REFUTED", "points"
            item["claim"] = "no_in_window_transition_to_unhealthy_and_no_in_window_rebirth"
            item["detail"] = (
                f"The {moved['field']} counter rose from {moved['values'][0]} at read {moved['reads'][0]} "
                f"to {moved['values'][1]} at read {moved['reads'][1]}, inside the change window. "
                "A transition happened on this subject during the change.")
            item["in_scope"], item["exclusion_reason"] = True, None
            return item
        item["exclusion_reason"] = "counter_reset_in_window"
        item["detail"] = (
            f"The {moved['field']} counter fell from {moved['values'][0]} at read {moved['reads'][0]} "
            f"to {moved['values'][1]} at read {moved['reads'][1]}. The counter was reset inside the "
            "window, so it cannot confirm the witness; preservation is unknown.")
        return item
    status, bounds = engine.preservation_outcome(
        spec, source, fact, policy.clock_skew_bound_seconds, shortest, longest, policy.clock_drift_bound_ppm
    ) if fact is not None else ("UNKNOWN", None)
    if claim == "point" and status == "PRESERVED":
        raise ValueError("a point cell cannot prove preservation over the window")
    uncertified_clock = _declared_reason(index, obligation, reference, "uncertified_clock_basis")
    if (status == "UNKNOWN" and fact is not None and spec.health.holds(fact)
            and not presence_only_health(category)
            and not (source is not None and engine.witness_vacuous(source, fact))):
        item["status"], item["claim"], item["evidence_scope"] = "HEALTHY_AT_READ", "healthy_at_read", "point"
        if "baseline" in item["evidence"] and item["healthy_at_start"] == "PROVEN":
            return _outcome(item, "HEALTHY_AT_BOTH_ENDS", "healthy_at_both_ends", "endpoints",
                            "healthy at the baseline and at the final read (continuity across the window not claimed)")
        # A point claim says nothing about the window start; the baseline state stays in its evidence.
        item["healthy_at_start"] = "UNKNOWN"
        item["evidence"]["window_bounds_seconds"] = [shortest, longest]
        item["evidence"]["age_bounds_seconds"] = list(bounds) if bounds is not None else None
        why = _interval_gap(source, fact, bounds, uncertified_clock)
        item["detail"] = (f"The subject meets the health rule ({spec.health.field} "
                          f"{neighbor.get(spec.health.field)!r}) at the final read. Health across the "
                          f"change window is not claimed: {why}.")
        item["in_scope"], item["exclusion_reason"] = True, None
        return item
    if bounds is None:
        item["exclusion_reason"] = "no_certified_age_witness"
        item["detail"] = "No certified age witness covers this session; preservation is unknown."
        if uncertified_clock:
            item["exclusion_reason"] = "uncertified_clock_basis"
            item["detail"] = "The EOS clock basis is uncertified; preservation is unknown."
        if source is not None and fact is not None and engine.witness_vacuous(source, fact):
            item["exclusion_reason"] = "vacuous_needs_history"
            item["detail"] = (
                "The session has not been Established since its record was created, and the record's "
                "age is not shown; whether it was Established before the change is unknown. "
                "Adding the converg.verify.baseline play before the first change and the device's transition history over "
                "the window would close this."
            )
        elif (source is not None and not source.resets_on_leaving and fact is not None
                and engine.witness_bounds(source, fact, policy.clock_skew_bound_seconds) is not None):
            item["exclusion_reason"] = "baseline_missing"
            item["detail"] = ("The record age predates the change but does not show continuous health; "
                              "add the converg.verify.baseline play before the first change.")
        return item
    item["evidence"].update(age_bounds_seconds=list(bounds),
                            window_bounds_seconds=[shortest, longest])
    if status in {"PRESERVED", "REESTABLISHED", "REFUTED"}:
        item["evidence_scope"] = "interval"
    if status == "PRESERVED":
        item["status"] = "PRESERVED"
        if spec.health.holds(fact):
            item["healthy_at_start"] = "PROVEN"
            item["detail"] = (
                "The session remained Established from the first captured mutating task "
                "through the read. No flap occurred in that window."
            )
        else:
            item["healthy_at_start"] = "REFUTED"
            item["detail"] = (
                "The session was not Established at any point in the window. "
                "Preservation holds vacuously."
            )
    elif status == "REESTABLISHED":
        item["status"] = "REESTABLISHED"
        item["claim"] = "established_during_window"
        item["detail"] = (
            "The session entered Established during the change window, so it was not "
            "Established at some point inside it. Whether it was healthy before the "
            "change is not established by this evidence."
        )
    elif spec.health.holds(fact):
        item["detail"] = (
            "The session is Established at the read, but its certified age does not cover "
            "the full window. An in-window flap cannot be excluded."
        )
    elif status == "REFUTED":
        item["status"] = "REFUTED"
        item["claim"] = "no_in_window_transition_to_unhealthy_and_no_in_window_rebirth"
        item["detail"] = (
            "The session is not Established at the read. The witness places a transition "
            "to unhealthy or a peer recreation or reboot inside the window. "
            "Whether it was healthy at the start is unknown."
        )
    else:
        item["detail"] = (
            "The session is not Established at the read. Timing uncertainty does not locate "
            "the last transition or reset inside the window. Preservation is unknown."
        )
    if item["status"] != "UNKNOWN":
        item["in_scope"] = True
        item["exclusion_reason"] = None
    return item


def _named(devices: list[str]) -> str:
    """Name a bounded number of devices so the text stays one safe evidence line."""
    shown = ", ".join(devices[:DEVICES_NAMED])
    hidden = len(devices) - DEVICES_NAMED
    return shown + (f" and {hidden} more" if hidden > 0 else "")


def _deletion_coverage(devices, baselined, compared, unchecked):
    missing = [device for device in devices if device not in baselined]
    if unchecked:
        device, category, cell = min(unchecked)
        domain = ", ".join(f"{key}={value}" for key, value in cell.dimensions)
        scope = f"{category} ({domain})" if domain else category
        others = f" and {len(unchecked) - 1} more populations" if len(unchecked) > 1 else ""
        parts = [(f"deletions unchecked for {scope} on {device}{others}: "
                 "the baseline and final reads must enumerate the same population")]
        if compared:
            noun = "population" if len(compared) == 1 else "populations"
            parts.append(f"deletions compared for {len(compared)} other {noun}")
        if missing:
            parts.append(f"{len(missing)} devices without a baseline")
        return "; ".join(parts)
    parts = []
    if compared:
        covered = sorted({device for device, _category, _cell in compared})
        parts.append(f"deletions covered on {_named(covered)} (baseline) for the evaluated populations")
    if missing:
        parts.append(f"deletions not covered on {_named(missing)}: no baseline; "
                     "add the converg.verify.baseline play before the first change")
    return "; ".join(parts) or "deletions not covered: no device was read"


def evaluate(context: dict, devices: list[str], index: FactIndex,
             obligations: list[Obligation], policy) -> dict:
    """Derive each population from its obligation's complete read cell."""
    if not _context_valid(context):
        raise ValueError("missing or invalid sealed preservation context")
    indexed = {item.obligation_id: item for item in obligations}
    if len(indexed) != len(obligations):
        raise ValueError("duplicate preservation obligation identity")
    domain_keys = sorted({(item.category, item.cell) for item in obligations
                          if isinstance(item.cell, Cell)})
    domains = [(get(name), cell) for name, cell in domain_keys] or _declared_domains()
    report = {"enabled": context["enabled"], "claim_class": "preservation", "policy": POLICY,
              "scope": _scope(domains), "cells": [], "open": [],
              "findings": [], "counts": dict.fromkeys(COUNTS, 0),
              "context": context}
    if index.baseline_devices:
        report["counts"].update(dict.fromkeys((*BASELINE_COUNTS, NAMED_COUNT), 0))
    if not context["enabled"]:
        return report
    if "subjects" not in context and len(domains) > 1 and context["excluded"]:
        raise ValueError("legacy preservation exclusions do not identify their cells")
    report["open"] = [
        {"reason": "deleted_out_of_band",
         "detail": "The domain is open. Sessions deleted during the run are invisible to the read.",
         "closing_evidence": "A baseline of the neighbour key set only, no values."},
        {"reason": "unread_cells",
         "detail": "Every cell outside default VRF, IPv4 unicast is open, including IPv6, "
                   "VPNv4, EVPN and other VRFs.",
         "closing_evidence": "Reads covering the other cells and their neighbour key sets."},
        {"reason": "untouched_devices",
         "detail": "Effects on untouched devices across the routing domain are open.",
         "closing_evidence": "Routing-domain evidence; no finite distance bounds the domain."},
    ]
    if any(cell not in set().union(*(_literal_cells(binding) for name in names()
                                     for binding in bindings.for_category(name)))
           for _category, cell in domains):
        descriptions = [f"{category.name}: {category.describe_domain(cell)}" for category, cell in domains]
        report["open"][1]["detail"] = "The plan reads " + "; ".join(descriptions) + ". Every other cell is open."
    unchecked = set()
    report["open"][0]["closing_evidence"] = "Add the converg.verify.baseline play before the first change."
    compared = set()
    for device in sorted(devices):
        groups = {(item.category, item.cell): item
                  for item in obligations if item.device == device and isinstance(item.cell, Cell)}
        if device in index.baseline_devices:
            unchecked.update((device, category, cell) for category, cell in groups)
        start = context["started_monotonic"]
        for reference, obs in index.observations.items():
            if obs.device != device:
                continue
            matching = [item for item in obligations if index.covers(item, obs.read)
                        and item.device == device and isinstance(item.cell, Cell)]
            if not matching:
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("unread_cell", ("The observation has no matching obligation cell; "
                                     "preservation is unknown."))
                ))
                continue
        if not groups and not any(item["device"] == device for item in report["findings"]):
            report["findings"].append(_finding(
                device, None, None, index, policy, start,
                ("unread_cell", "No obligation cell is available; preservation is unknown.")
            ))
        for key in sorted(groups):
            obligation = groups[key]
            reference = next((read for read in index.expanded(obligation)
                              if read in index.observations
                              and index.observations[read].device == device), None)
            if reference is None:
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("unread_cell", "No complete read cell is available; preservation is unknown."),
                    obligation=obligation,
                ))
                continue
            try:
                witness = get(obligation.category).preservation.witness
                reference = next((ref for ref in index.expanded(obligation) if ref in index.observations
                                  and witness in index.read_for(obligation, ref).witnesses), reference)
                index.read_for(obligation, reference)
            except ValueError:
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("unread_cell", "No declared read covers the obligation cell; preservation is unknown."),
                    obligation=obligation,
                ))
                continue
            problem = _read_problem(index, device, reference, start)
            named = {SubjectKey.from_dict(item) for item in context["subjects"]} if "subjects" in context else {
                SubjectKey(device, obligation.cell, peer) for peer in context["excluded"].get(device, [])}
            history = index.history(obligation)
            entry = history[-1] if history else None
            if entry is not None and entry.family is not None and not entry.family.enumerated:
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("unread_cell", index.unreadable_detail(SubjectKey(device, obligation.cell, ""))),
                    obligation=obligation,
                ))
                continue
            if entry is not None and isinstance(entry.error, TypeError):
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("unread_cell", "No complete read cell is available; preservation is unknown."),
                    obligation=obligation,
                ))
                continue
            if entry is not None and isinstance(entry.error, ValueError):
                peers = []
                problem = ("no_certified_age_witness", "No certified fact record covers this read.")
            elif entry is not None and entry.error is not None:
                raise ValueError(str(entry.error)) from entry.error
            else:
                if entry is not None:
                    for item in obligations:
                        if (item.device, item.category, item.cell) != (device, obligation.category, obligation.cell):
                            continue
                        for row in item.rows:
                            if isinstance(row, SetRow):
                                members = engine.scope_members(row.scope, entry.family, index)
                                if not isinstance(members, RowOutcome):
                                    named.update(fact.subject for fact in members)
                                before = index.baseline(item)
                                if before is not None and before.family is not None:
                                    members = engine.scope_members(row.scope, before.family, index)
                                    if not isinstance(members, RowOutcome):
                                        named.update(fact.subject for fact in members)
                    named.update(_referenced_subjects(obligations, device, obligation.category,
                                                      obligation.cell, index))
                peers = sorted(fact.subject.key for fact in
                               engine.preservation_population(
                                   (fact for fact in entry.family.records
                                    if _population_status(get(obligation.category).preservation, fact) is not RowStatus.REFUTED),
                                   named)) if entry else []
            if entry is not None and index.observations[reference].error in (None, *EXPIRED):
                report["cells"].append({"device": device, **obligation.cell.to_dict(),
                                        "population": "present_at_read"})
            category = get(obligation.category)
            claim = claim_kind(category, index.reads[reference].platform, obligation.cell)
            if problem and not peers:
                report["findings"].append(_finding(device, None, reference, index, policy, start, problem,
                                                   obligation=obligation, claim=claim))
            base = _baseline_obligation(obligations, obligation, index)
            before = index.baseline(base)
            final_reads = index.records_for(obligation) if before is not None else ()
            comparable = (problem is None and entry is not None and entry.error is None
                          and entry.family is not None and entry.family.enumerated
                          and before is not None and before.error is None and before.family is not None
                          and before.family.enumerated and _population_reads(obligation, index)
                          and final_reads
                          and all(obs.error is None or obs.error in EXPIRED for obs in final_reads))
            if comparable:
                if all(_population_status(category.preservation, fact) is not RowStatus.UNKNOWN
                       for family in (before.family, entry.family) for fact in family.records):
                    unchecked.discard((device, obligation.category, obligation.cell))
                    compared.add((device, obligation.category, obligation.cell))
                final_keys = {fact.subject for fact in entry.family.records}
                deleted = [fact for fact in before.family.records if fact.subject not in final_keys | named
                           and _population_status(category.preservation, fact) is not RowStatus.REFUTED]
                for fact in sorted(deleted, key=lambda fact: fact.subject):
                    report["findings"].append(_finding(device, fact.subject.key, reference, index, policy, start,
                                                       obligation=obligation, claim=claim, base=base))
            if (device, obligation.category, obligation.cell) in unchecked:
                report["findings"].append(_finding(
                    device, None, reference, index, policy, start,
                    ("population_undetermined", "Deletion coverage requires comparable baseline and final populations."),
                    obligation=obligation, claim=claim,
                ))
            for peer in peers:
                finding = _finding(device, peer, reference, index, policy, start, problem,
                                   obligation=obligation, claim=claim, base=base)
                if (presence_only_health(category) and finding["status"] == "UNKNOWN"
                        and finding["exclusion_reason"] == "no_certified_age_witness"
                        and category.preservation.witness is None and problem is None):
                    continue
                report["findings"].append(finding)
            if problem is None and entry is not None and entry.error is None and category.preservation.kept:
                for peer, direct in _unset_kept(context, obligations, obligation):
                    finding = _named_kept_finding(device, peer, direct, index, policy, start)
                    if finding is not None:
                        report["findings"].append(finding)
    report["open"][0]["detail"] = _deletion_coverage(sorted(devices), index.baseline_devices, compared, unchecked)
    for item in report["findings"]:
        report["counts"][item["status"].lower()] = report["counts"].get(item["status"].lower(), 0) + 1
    if NAMED_COUNT in report["counts"]:
        report["counts"][NAMED_COUNT] = _named_compared(report)
    return report


def _population_reads(obligation, index):
    """Identify the sealed reads that enumerate this population."""
    reads = (index.reads[ref] for ref in obligation.reads if ref in index.reads)
    return {read.read for read in reads if read.device == obligation.device
            and bindings.read_for(read.platform, read.read_id, read.cell).enumerates}


def _baseline_obligation(obligations, obligation, index):
    """A lookup may be absent from the baseline. Both ends still need the same population reads."""
    if not index.baseline_devices or index.baseline(obligation) is not None:
        return obligation
    population = _population_reads(obligation, index)
    family = (obligation.device, obligation.category, obligation.cell)
    for item in obligations:
        if ((item.device, item.category, item.cell) == family and population
                and _population_reads(item, index) == population):
            before = index.baseline(item)
            if before is not None and before.error is None and before.family is not None and before.family.enumerated:
                return item
    return obligation


def _baseline_reference(index, base, reference):
    """A read of the baseline obligation that the baseline holds, preferring the group reference."""
    before = index._baseline_index
    if before is None or reference in before.observations:
        return reference
    return next((ref for ref in index.expanded(base) if ref in before.observations), reference)


def _stated(context):
    """The subjects the transcript names, as (device, cell, key); a legacy context names no cell."""
    if "subjects" in context:
        return {(subject.device, subject.cell, subject.key)
                for subject in map(SubjectKey.from_dict, context["subjects"])}
    return {(device, None, key) for device, keys in context["excluded"].items() for key in keys}


def _is_stated(stated, device, cell, key):
    return (device, cell, key) in stated or (device, None, key) in stated


def _unset_kept(context, obligations, obligation):
    """Named subjects whose obligations set none of the category's kept fields, with those obligations.

    The play decides only what it sets. A subject the transcript names and an obligation of
    this category names keeps every kept field it does not set. An obligation that sets a kept
    field decides that subject. A set row or another family's evidence row that sets one
    decides every subject in the family, since it may reach any of them.
    """
    kept = get(obligation.category).preservation.kept
    family = (obligation.device, obligation.category, obligation.cell)
    same = [item for item in obligations if (item.device, item.category, item.cell) == family]
    reaching = [item for item in same if any(isinstance(row, SetRow) for row in item.rows)]
    reaching += [item for item in obligations if any(
        getattr(row, "evidence", None) is not None
        and (row.evidence.device, row.evidence.category, row.evidence.cell) == family for row in item.rows)]
    if any(name in item.expected for item in reaching for name in kept):
        return []
    stated = _stated(context)
    result = []
    for peer in sorted({item.peer for item in same}):
        direct = sorted((item for item in same if item.peer == peer), key=lambda item: item.obligation_id)
        if (_is_stated(stated, obligation.device, obligation.cell, peer)
                and not any(name in item.expected for item in direct for name in kept)):
            result.append((peer, direct))
    return result


def _named_kept_finding(device, peer, direct, index, policy, start):
    """Compare a named subject's kept fields at both ends of the first obligation the baseline covers.

    A subject absent at either end is decided by its obligation. Without a usable baseline or a
    clean final read the comparison is not made; the obligation still decides the subject.
    """
    spec = get(direct[0].category).preservation
    before_index = index._baseline_index
    for source in direct:
        before = index.baseline(source)
        history = index.history(source)
        if (before is None or before.error is not None or before.family is None or not before.family.enumerated
                or not history or history[-1].error is not None or history[-1].family is None):
            continue
        reference = next((ref for ref in index.expanded(source) if ref in index.observations
                          and index.observations[ref].device == device
                          and ref in before_index.observations), None)
        if reference is None or _read_problem(index, device, reference, start) is not None:
            continue
        subject = SubjectKey(device, source.cell, peer)
        prior, fact = before.family.get(subject), history[-1].family.get(subject)
        if prior is None or fact is None:
            return None
        item = _health_finding(device, peer, reference, index, policy, start,
                               ("timing_uncertainty", "named"), obligation=source)
        item["evidence"]["baseline"] = _baseline_evidence(index, source, prior, reference)
        item["evidence"]["state"] = fact.values.get(spec.health.field)
        item = _kept_finding(item, spec, prior, fact)
        if item["claim"] in KEPT_CLAIMS:
            item["detail"] += f" The play names {peer} and does not set {', '.join(spec.kept)}."
        return item
    return None


def _named_compared(report):
    """Kept comparisons on subjects the transcript names; survivors are never named."""
    stated = _stated(report["context"])
    return sum(item["claim"] in KEPT_CLAIMS and item["peer"] is not None and item["category"] is not None
               and _is_stated(stated, item["device"], Cell.from_dict(
                   {name: item[name] for name in get(item["category"]).cells if name in item}), item["peer"])
               for item in report["findings"])


def _referenced_subjects(obligations, device, category, cell, index):
    """Records a joint row's evidence reads in this family are its named subjects, at both ends.

    A sealed set row names its own members; a row whose value is read from another family
    names the records it read there, so those records are judged by the intent claim and
    not again as survivors.
    """
    named = set()
    for item in obligations:
        for row in item.rows:
            ref = getattr(row, "evidence", None)
            if ref is None or ref.key == "*" or (ref.device, ref.category, ref.cell) != (device, category, cell):
                continue
            history = index.history(item)
            before = index.baseline(item)
            ends = ((history[-1].family if history else None, index.family(device, category, cell)),
                    (before.family if before is not None else None, index.baseline_family(device, category, cell)))
            for own, referenced in ends:
                if own is None or referenced is None:
                    continue
                if isinstance(row, SetRow):
                    members = engine.scope_members(row.scope, own, index)
                    if isinstance(members, RowOutcome):
                        continue
                    keys = [fact.subject.key for fact in members]
                else:
                    keys = [row.subject.key]
                for key in keys:
                    subject = SubjectKey(device, cell, key if ref.key is None else ref.key)
                    if referenced.get(subject) is not None:
                        named.add(subject)
    return named


@dataclass(frozen=True)
class SummaryClauses:
    """The preservation scope text as whole clauses, so a bounded summary elides clauses, never words.

    `groups` holds (opening, phrases, closing) for the proven and evaluated listings, `notes` the
    endpoint notes, `qualifier` the vacuous count that follows the listing, and `outcomes` the
    counted results and holes. Eliding drops listing clauses from the end first, then outcomes.
    """
    groups: tuple[tuple[str, tuple[str, ...], str], ...]
    notes: tuple[str, ...]
    qualifier: str
    outcomes: tuple[str, ...]

    @property
    def count(self) -> int:
        return self._listed() + len(self.outcomes)

    def _listed(self) -> int:
        return sum(len(phrases) for _opening, phrases, _closing in self.groups) + len(self.notes)

    def render(self, elide: int = 0) -> str:
        if isinstance(elide, bool) or not isinstance(elide, int) or not 0 <= elide <= self.count:
            raise ValueError("invalid preservation scope elision")
        keep = self._listed() - min(elide, self._listed())
        parts = []
        for opening, phrases, closing in self.groups:
            kept = phrases[:keep]
            keep -= len(kept)
            if kept:
                parts.append(opening + "; ".join(kept) + closing)
        parts.extend(self.notes[:keep])
        if elide:
            parts.append(f"and {counted(elide, 'more scope clause')} (see scope.preservation)")
        listing = "; ".join(parts) + self.qualifier
        outcomes = self.outcomes[:len(self.outcomes) - max(0, elide - self._listed())]
        return "; ".join([listing, *outcomes] if listing else outcomes)


def _grouped(items):
    """Collapse phrases a category rendered with the same count into one clause naming the cell count.

    A phrase is a function of its category, cell and count, so phrases that share the category
    and the count differ only in the cell. The first one is kept as the example.
    """
    groups = {}
    for category, count, phrase in items:
        groups.setdefault((category.name, count), []).append(phrase)
    return tuple(members[0] if len(members) == 1
                 else f"{members[0]} (and {counted(len(members) - 1, 'more cell')})"
                 for members in groups.values())


def _endpoint_summary(domains):
    """One endpoint note naming every presence-only category once."""
    found = sorted({category.name for category, _cell in domains if presence_only_health(category)})
    if len(found) > 1:
        return (f"{', '.join(found)} make no endpoint claim because their health rule is presence only",)
    return tuple(f"{name} makes no endpoint claim because its health rule is presence only" for name in found)


def summary_clauses(report: dict | None) -> SummaryClauses:
    """The one source of the preservation scope text, whole or bounded."""
    if report is None:
        return SummaryClauses((), (), "", (
            "preservation not evaluated; not covered: deletions, other cells, other devices",))
    if not report["enabled"]:
        return SummaryClauses((), (), "", (
            "preservation disabled; not covered: deletions, other cells, other devices",))
    counts = report["counts"]
    domains = _scope_domains(report)
    proven, evaluated = [], []
    for category, cell in domains:
        preserved = sum(item["status"] == "PRESERVED" and _finding_domain(item, domains) == (category, cell)
                        for item in report["findings"])
        if preserved:
            proven.append((category, preserved, category.preservation.scope(cell, preserved)))
        else:
            evaluated.append((category, None, category.preservation.scope(cell)))
    groups = tuple(group for group in (
        ("preservation proven for ", _grouped(proven), " over the change window"),
        ("preservation evaluated for ", _grouped(evaluated), ""),
    ) if group[1])
    qualifier = ""
    vacuous = sum(f["status"] == "PRESERVED" and f["healthy_at_start"] == "REFUTED"
                  and f["claim"] != "created_during_window"
                  for f in report["findings"])
    if vacuous:
        qualifier = f" ({vacuous} vacuous: not Established throughout the window)"
    outcomes = []
    if counts["healthy_at_read"]:
        outcomes.append(f"{counts['healthy_at_read']} healthy at the final read "
                        "(no certified window witness; health across the change window not claimed)")
    if counts.get("healthy_at_both_ends"):
        outcomes.append(f"{counts['healthy_at_both_ends']} healthy at the baseline and at the final read "
                        "(continuity across the window not claimed)")
    if counts.get("kept"):
        outcomes.append(f"{counts['kept']} subjects with configuration equal at the baseline and final read")
    if counts.get(NAMED_COUNT):
        outcomes.append(f"{counted(counts[NAMED_COUNT], 'named subject')} compared on configuration the play does not set")
    created = sum(f["claim"] == "created_during_window" for f in report["findings"])
    established = sum(f["claim"] != "created_during_window" and f["status"] == "REESTABLISHED" for f in report["findings"])
    if created:
        outcomes.append(f"{created} created during the window (absent at baseline)")
    if established:
        outcomes.append(f"{established} re-established during the change window "
                        "(not Established at some point inside it; prior health unknown; "
                        "does not distinguish a flap from recovery)")
    if counts["unknown"]:
        reasons = sorted({REASON_TEXT[f["exclusion_reason"]] for f in report["findings"]
                          if f["status"] == "UNKNOWN"})
        outcomes.append(f"{counts['unknown']} not proven ({', '.join(reasons)})")
    if counts["refuted"]:
        outcomes.append(f"{counts['refuted']} refuted")
    outcomes.append(next(hole["detail"] for hole in report["open"] if hole["reason"] == "deleted_out_of_band"))
    outcomes.append("not covered: other cells, other devices")
    return SummaryClauses(groups, _endpoint_summary(domains), qualifier, tuple(outcomes))


def summary_scope(report: dict | None) -> str:
    """Render the same scope for the artifact, public result and role summary."""
    return summary_clauses(report).render()


def apply(decision, report: dict):
    """Keep intent obligations mandatory and preservation outcomes separate."""
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils.verdict import CODE_PRECEDENCE

    codes = set(decision.codes)
    if report["counts"]["refuted"]:
        codes.add("PRESERVATION_REFUTED")
    ordered = [code for code in CODE_PRECEDENCE if code in codes]
    status = "FAIL" if ordered else "PASS"
    summary = decision.summary.split("; scope: ", 1)[0]
    if ordered and not decision.codes:
        summary = ordered[0] + ": " + summary
    if report["counts"]["refuted"]:
        first = next(item for item in report["findings"] if item["status"] == "REFUTED")
        summary += f"; {first['device']} neighbor {first['peer']}: {first['detail']}"
    validate_result(report, status, ordered)
    return replace(decision, status=status, codes=ordered, summary=summary, preservation=report)


def validate_result(report: object, status: str, codes: list) -> list:
    """Validate scope exclusions and the gate policy. Return the resolved domains."""
    if (not isinstance(report, dict) or set(report) != {
            "enabled", "claim_class", "policy", "scope", "cells", "open", "findings", "counts",
            "context"} or not _context_valid(report["context"])
            or report["enabled"] is not report["context"]["enabled"]
            or report["policy"] != POLICY or report["claim_class"] != "preservation"):
        raise ValueError("invalid preservation policy evidence")
    domains = _scope_domains(report)
    counts = dict.fromkeys(COUNTS + (BASELINE_COUNTS if set(BASELINE_COUNTS) <= set(report["counts"]) else ()), 0)
    for finding in report["findings"]:
        if (finding.get("claim_class") != "preservation"
                or finding.get("status") not in STATUSES
                or not finding.get("detail")):
            raise ValueError("invalid preservation finding")
        allowed = {"PRESERVED": {"interval"}, "REESTABLISHED": {"interval"}, "REFUTED": {"interval", "points", "endpoints"},
                   "HEALTHY_AT_READ": {"point"}, "HEALTHY_AT_BOTH_ENDS": {"endpoints"},
                   "KEPT": {"endpoints"}, "UNKNOWN": {"none"}}[finding["status"]]
        if finding.get("evidence_scope") not in allowed:
            raise ValueError("finding evidence scope does not fit its status")
        for name, claim in (("KEPT", "equal_at_baseline_and_read"), ("HEALTHY_AT_BOTH_ENDS", "healthy_at_both_ends")):
            if (finding["status"] == name) != (finding.get("claim") == claim):
                raise ValueError("endpoint status is its own claim")
        if (finding["status"] == "HEALTHY_AT_READ") != (finding.get("claim") == "healthy_at_read"):
            raise ValueError("healthy at read is its own claim")
        if finding["status"] == "HEALTHY_AT_READ" and finding.get("healthy_at_start") != "UNKNOWN":
            raise ValueError("a point claim cannot speak about the window start")
        if type(finding.get("in_scope")) is not bool:
            raise ValueError("finding needs an explicit scope membership")
        reason = finding.get("exclusion_reason")
        if not finding["in_scope"] and reason not in AVAILABILITY_REASONS:
            raise ValueError("exclusion reason must describe evidence availability")
        if finding["status"] == "REFUTED" and not finding["in_scope"]:
            raise ValueError("refuted findings cannot be excluded")
        if finding["in_scope"] and reason is not None:
            raise ValueError("in-scope findings cannot carry exclusions")
        if finding["status"] == "UNKNOWN" and finding["in_scope"]:
            raise ValueError("unknown findings cannot claim proof")
        if finding["status"] in {"PRESERVED", "REESTABLISHED", "HEALTHY_AT_READ", "HEALTHY_AT_BOTH_ENDS", "KEPT"} and not finding["in_scope"]:
            raise ValueError("observed outcomes cannot be excluded")
        _validate_witness_classification(finding, domains)
        counts[finding["status"].lower()] += 1
    if NAMED_COUNT in report["counts"]:
        counts[NAMED_COUNT] = _named_compared(report)
    if report["counts"] != counts:
        raise ValueError("preservation counts do not match findings")
    if not report["enabled"]:
        if report["findings"] or report["open"] or report["cells"]:
            raise ValueError("disabled preservation carries claims")
    elif {hole["reason"] for hole in report["open"]} != {
            "deleted_out_of_band", "unread_cells", "untouched_devices"}:
        raise ValueError("preservation domain holes are missing")
    if bool(counts["refuted"]) != ("PRESERVATION_REFUTED" in codes):
        raise ValueError("refuted preservation must block the gate")
    if status not in {"PASS", "FAIL"} or (status == "PASS" and codes):
        raise ValueError("passing policy cannot tolerate refuted claims")
    return domains


def _validate_counter(counter, category):
    allowed = {"field", "values", "reads", "direction"}
    if isinstance(counter, Mapping) and counter.get("direction") == "equal":
        allowed.add("delta")
    if not isinstance(counter, Mapping) or set(counter) != allowed:
        raise ValueError("invalid retained counter fields")
    if not any(field.name == counter["field"] and field.role is Role.COUNTER and field.refutes_stability
               for field in category.fields):
        raise ValueError("retained counter is not a declared refuter")
    values, reads = counter["values"], counter["reads"]
    if (not isinstance(values, list) or len(values) != 2
            or any(type(value) is not int or value < 0 for value in values)
            or values[0] == values[1] and counter["direction"] != "equal"):
        raise ValueError("invalid retained counter values")
    if (not isinstance(reads, list) or len(reads) != 2
            or type(reads[1]) is not int or reads[1] < 0
            or (reads[0] != "baseline" and (type(reads[0]) is not int or reads[0] < 0))
            or counter["direction"] != "equal" and reads[1] != (-1 if reads[0] == "baseline" else reads[0]) + 1):
        raise ValueError("counter evidence needs consecutive retained reads")
    if counter["direction"] == "equal":
        if reads[0] != "baseline" or values[0] != values[1] or type(counter["delta"]) is not int or counter["delta"] != 0:
            raise ValueError("invalid equal counter evidence")
        return
    if counter["direction"] != ("increase" if values[1] > values[0] else "decrease"):
        raise ValueError("retained counter direction contradicts its values")


def _required_drift(evidence):
    try:
        return evidence["clock_drift_bound_ppm"]
    except KeyError as error:
        raise ValueError("finding has no clock drift bound") from error


def _validate_witness_classification(finding: dict, domains) -> None:
    """A retained witness cannot be relabeled as unavailable evidence."""
    evidence = finding["evidence"]
    drift = _required_drift(evidence)
    if finding["category"] is None:
        # Scope membership is checked separately, including UNKNOWN in scope.
        # Only an explicit unresolved category can bypass witness replay.
        if (finding["status"] != "UNKNOWN" or evidence["state"] is not None
                or evidence["age"] is not None or evidence.get("counter") is not None
                or evidence.get("fields")):
            raise ValueError("unresolved preservation category cannot carry proof or observations")
        return
    category, cell = _finding_domain(finding, domains)
    spec = category.preservation
    if "baseline" in evidence:
        _validate_baseline_classification(finding, category)
        return
    retained = evidence.get("fields")
    if (not isinstance(retained, Mapping) or not set(retained) <= set(evidence_fields(category))
            or any(not next(field for field in category.fields if field.name == name).domain(value)
                   for name, value in retained.items())
            or spec.health.field in retained and retained[spec.health.field] != evidence["state"]):
        raise ValueError("invalid retained health fields")
    unreadable = evidence.get("unreadable", [])
    if (not isinstance(unreadable, list) or any(not isinstance(name, str) for name in unreadable)
            or not set(unreadable) <= {"*", *(field.name for field in category.fields)}):
        raise ValueError("invalid retained unreadable fields")
    health_fact = _PartialFact(values=retained, fields=category.fields, unreadable=frozenset(unreadable))
    if spec.population and finding["peer"] is not None and finding["exclusion_reason"] not in {
            "unread_cell", "missing_read_timing", "missing_change_start"}:
        population_fact = _PartialFact(values=retained, unreadable=frozenset(unreadable),
                                       subject=SubjectKey(finding["device"], cell, finding["peer"]))
        membership = _population_status(spec, population_fact)
        if membership is RowStatus.REFUTED:
            raise ValueError("INTEGRITY_FAILED: finding is outside its preservation population")
        if membership is RowStatus.UNKNOWN:
            if finding["status"] != "UNKNOWN" or finding["exclusion_reason"] != "population_undetermined":
                raise ValueError("INTEGRITY_FAILED: finding contradicts unreadable preservation population")
            return
        if finding["exclusion_reason"] == "population_undetermined":
            raise ValueError("INTEGRITY_FAILED: finding has readable preservation population membership")
    if spec.health.unreadable_fields(health_fact):
        if finding["status"] != "UNKNOWN" or finding["exclusion_reason"] != "health_field_unreadable":
            raise ValueError("finding contradicts unreadable health fields")
        return
    counter = evidence.get("counter")
    if counter is not None:
        _validate_counter(counter, category)
        before, after = counter["values"]
        expected = "REFUTED" if after > before else "UNKNOWN"
        if finding["status"] != expected or (
                expected == "UNKNOWN" and finding["exclusion_reason"] != "counter_reset_in_window"):
            raise ValueError("finding contradicts its retained counter")
        return
    neighbor = {**evidence.get("fields", {}), spec.health.field: evidence["state"]}
    if spec.witness is not None:
        neighbor[spec.witness] = evidence["age"]
    age = evidence["age"]
    anchor = evidence.get("anchor")
    if isinstance(age, Mapping) and anchor is not None:
        timing = evidence["read_timing"]
        if (not isinstance(anchor, Mapping) or set(anchor) != {"read_id", "utc_time", "read_timing"}
                or not finite_nonnegative(anchor["utc_time"])):
            raise ValueError("finding has an invalid witness anchor")
        clock = anchor["read_timing"]
        if not valid_read_timing(timing) or not valid_read_timing(clock):
            raise ValueError("finding anchor has no valid read timing")
        epoch = age.get("transition_epoch")
        if not finite_nonnegative(epoch):
            raise ValueError("finding anchor has no device epoch")
        expected_low = (anchor["utc_time"] - epoch
                        + (timing["read_started_monotonic"] - clock["read_ended_monotonic"]))
        expected_width = ((timing["read_ended_monotonic"] - timing["read_started_monotonic"])
                          + (clock["read_ended_monotonic"] - clock["read_started_monotonic"]))
        seconds, width = age.get("seconds"), age.get("anchor_uncertainty_seconds")
        # A negative low edge is possible for a fresh epoch. It remains uncertified.
        if (isinstance(seconds, bool) or not isinstance(seconds, (int, float))
                or not math.isfinite(seconds) or not finite_nonnegative(width)
                or abs(seconds - expected_low) > 1e-6 or abs(width - expected_width) > 1e-6):
            raise ValueError("finding alters its witness anchor")
    elif isinstance(age, Mapping) and "anchor_uncertainty_seconds" in age:
        raise ValueError("anchored age without its anchor")
    source = next((source for binding in bindings.for_category(category.name)
                   for read in binding.reads if read.matches(cell) and read.certified
                   for source in binding.witnesses if source.name == spec.witness
                   and source.name in read.witnesses and isinstance(age, Mapping)
                   and source.basis == age.get("basis")), None)
    if anchor is not None and (source is None or anchor["read_id"] != source.anchor_read):
        raise ValueError("finding alters its witness anchor read")
    fact = _PartialFact(values=neighbor, fields=category.fields, unreadable=frozenset(unreadable))
    timing, start = evidence["read_timing"], evidence["started_monotonic"]
    if ((source is None and finding["status"] != "HEALTHY_AT_READ")
            or not valid_read_timing(timing) or not finite_nonnegative(start)
            or start > timing["read_started_monotonic"]):
        if finding["status"] != "UNKNOWN":
            raise ValueError("finding has no certified window witness")
        return
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    expected, bounds = engine.preservation_outcome(
        spec, source, fact, evidence["clock_skew_bound_seconds"], shortest, longest,
        drift)
    if finding["status"] == "HEALTHY_AT_READ":
        if presence_only_health(category):
            raise ValueError("presence only health cannot support an endpoint finding")
        if not spec.health.holds(fact):
            raise ValueError("healthy at read contradicts its retained observation")
        if expected != "UNKNOWN":
            raise ValueError("healthy at read conceals a supported interval outcome")
        if source is not None and engine.witness_vacuous(source, fact):
            raise ValueError("vacuous history cannot support an endpoint finding")
        if (evidence["age_bounds_seconds"] != (list(bounds) if bounds is not None else None)
                or evidence["window_bounds_seconds"] != [shortest, longest]):
            raise ValueError("finding alters its witness bounds")
        return
    if bounds is None and finding["status"] != "UNKNOWN":
        raise ValueError("finding contradicts its retained witness")
    if bounds is None:
        return
    if finding["status"] != expected:
        raise ValueError("finding contradicts its retained witness")
    if (evidence["age_bounds_seconds"] != list(bounds)
            or evidence["window_bounds_seconds"] != [shortest, longest]):
        raise ValueError("finding alters its witness bounds")


def _outcome(item, status, claim, scope, detail):
    item.update(status=status, claim=claim, evidence_scope=scope, detail=detail,
                in_scope=True, exclusion_reason=None)
    return item


def _gap(item, reason, detail=None):
    item.update(status="UNKNOWN", evidence_scope="none", in_scope=False,
                exclusion_reason=reason, detail=detail or REASON_TEXT[reason])
    return item


def _baseline_evidence(index, obligation, fact, reference):
    before = index._baseline_index
    bracket = before.bracket(obligation.device, reference, 0) if before is not None else {}
    return {"read_timing": dict(bracket),
            "state": fact.values.get(get(obligation.category).preservation.health.field) if fact else None,
            "fields": _plain(fact.values) if fact is not None else {}}


def _baseline_finding(item, category, fact, obligation, index, policy, start, reference, base=None):
    """Use endpoints only for endpoint claims; interval proof needs every link.

    `base` is the family's baseline obligation; the final read stays the group obligation's.
    When the two differ, a health field missing from either decode is unknown, never compared.
    """
    base = base or obligation
    baseline = index.baseline(base)
    spec = category.preservation
    source = index.witness_source(obligation, spec.witness)
    if baseline is None or baseline.error is not None or baseline.family is None or not baseline.family.enumerated:
        return None
    subject = SubjectKey(obligation.device, obligation.cell, item["peer"])
    prior = baseline.family.get(subject)
    evidence = _baseline_evidence(index, base, prior, _baseline_reference(index, base, reference))
    if not valid_read_timing(evidence["read_timing"]) or evidence["read_timing"]["read_ended_monotonic"] > start:
        raise ValueError("baseline ended after the window start")
    item["evidence"]["baseline"] = evidence
    healthy = prior is not None and spec.health.holds(prior)
    unavailable = spec.health.unreadable_reasons(prior) if prior else {}
    item["healthy_at_start"] = "UNKNOWN" if unavailable else "PROVEN" if healthy else "REFUTED"
    if prior is not None and _population_status(spec, prior) is RowStatus.UNKNOWN:
        return _gap(item, "population_undetermined")
    if prior is not None and fact is None:
        return _outcome(item, "REFUTED", "present_before_implies_present_after", "endpoints",
                        f"{subject.key} was present at the baseline and is absent at the final read; the transcript did not name it")
    if prior is None and fact is not None:
        if spec.health.holds(fact):
            return _outcome(item, "REESTABLISHED", "created_during_window", "interval",
                            "The subject was absent at the baseline and healthy at the final read; created during the window.")
        return _outcome(item, "PRESERVED", "created_during_window", "interval",
                        "absent before the window, unhealthy at the read")
    if prior is None or fact is None:
        return _gap(item, "baseline_link_undecidable")
    missing = [name for name in health_fields(spec.health) if base is not obligation
               and any(name not in record.values and name not in record.unreadable and "*" not in record.unreadable
                       for record in (prior, fact))]
    if missing:
        item["healthy_at_start"] = "UNKNOWN"
        return _gap(item, "health_field_unreadable",
                    f"Health field unreadable: {missing[0]} (field_unreadable); preservation is unknown.")
    return _continuity(item, category, spec, source, prior, fact, healthy, unavailable,
                       obligation, index, policy, subject, base)


def _continuity(item, category, spec, source, prior, fact, healthy, unavailable, obligation, index, policy, subject,
                base=None):
    """Health across the window for a survivor present at the baseline and the final read.

    The record chain links the baseline to the reads within one obligation's decodes, so it
    runs on `base` when that is not the group obligation.
    """
    base = base or obligation
    unavailable.update(spec.health.unreadable_reasons(fact))
    if unavailable:
        detail = ", ".join(f"{field} ({reason})" for field, reason in unavailable.items())
        return _gap(item, "health_field_unreadable", f"Health field unreadable: {detail}; preservation is unknown.")
    moved = _counter_change(index, obligation, subject, base)
    if moved is not None:
        item["evidence"]["counter"] = moved
        if moved["direction"] == "increase":
            return _outcome(item, "REFUTED", "no_in_window_transition_to_unhealthy_and_no_in_window_rebirth", "points",
                            f"The {moved['field']} counter increased from {moved['values'][0]} to {moved['values'][1]}.")
        return _gap(item, "counter_reset_in_window")
    row = Row(subject, spec.health.field, spec.health.expected, Polarity.ASSERTED,
              "stable", "interval" if spec.witness else "points", "baseline health", witness=spec.witness)
    vacuous = source is not None and engine.witness_vacuous(source, fact)
    chain_row = row
    if vacuous:
        # A never witness has no numeric age. Another certified record-age witness
        # may link its incarnation; the transition counter must still remain equal.
        for field in category.fields:
            other = index.witness_source(obligation, field.name) if field.role is Role.WITNESS else None
            if other is not None and not other.resets_on_leaving and engine.witness_bounds(other, fact, policy.clock_skew_bound_seconds):
                from dataclasses import replace

                chain_row = replace(row, witness=field.name)
                break
    chain_start, _span, refuted = engine._record_chain(
        chain_row, base, index, policy, details=True, require_health=not vacuous)
    if refuted:
        return _outcome(item, "REFUTED", "no_in_window_transition_to_unhealthy_and_no_in_window_rebirth", "points",
                        "; ".join(refuted.values()))
    counters = [field.name for field in category.fields if field.role is Role.COUNTER and field.refutes_stability]
    equal = None
    for name in counters:
        b, f = prior.values.get(name), fact.values.get(name)
        if (type(b) is int and b == f and name not in prior.unreadable | fact.unreadable
                and "*" not in prior.unreadable | fact.unreadable):
            equal = {"field": name, "values": [b, f], "reads": ["baseline", len(index.history(obligation)) - 1],
                     "direction": "equal", "delta": 0}
            break
    if chain_start == -1 and (not vacuous or equal is not None):
        if equal is not None:
            item["evidence"]["counter"] = equal
        return _outcome(item, "PRESERVED", "healthy_before_implies_healthy_after", "interval",
                        "The baseline and every read link the same record with no refuting counter increase. "
                        + ("Preservation holds vacuously." if vacuous else "The health rule holds throughout the chain."))
    if vacuous:
        return _gap(item, "vacuous_needs_history")
    if source is not None and not source.resets_on_leaving or counters:
        return _gap(item, "baseline_link_undecidable")
    if source is None and healthy and spec.health.holds(fact) and not presence_only_health(category):
        return _outcome(item, "HEALTHY_AT_BOTH_ENDS", "healthy_at_both_ends", "endpoints",
                        "healthy at the baseline and at the final read (continuity across the window not claimed)")
    return None


def _kept_finding(item, spec, prior, fact):
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import observed_value

    pairs = {}
    for name in spec.kept:
        reason = next((record.reason_for(name) for record in (prior, fact)
                       if name in record.unreadable or "*" in record.unreadable), None)
        if reason is not None or name not in prior.values or name not in fact.values:
            return _gap(item, "health_field_unreadable",
                        f"Kept field unreadable: {name} ({reason or 'field_unreadable'}); preservation is unknown.")
        pairs[name] = {"baseline": _plain(prior.values[name]), "read": _plain(fact.values[name])}
    item["evidence"]["fields"] = pairs
    for name, pair in pairs.items():
        if not values_equal(pair["baseline"], pair["read"]):
            return _outcome(item, "REFUTED", "configuration_kept", "endpoints",
                            f"{name} changed from {observed_value(pair['baseline'])} to {observed_value(pair['read'])}.")
    return _outcome(item, "KEPT", "equal_at_baseline_and_read", "endpoints",
                    "The kept configuration fields are equal at the baseline and final read.")


def _validate_baseline_classification(finding, category):
    """Check endpoint shapes here; artifact replay checks the complete chain and documents."""
    evidence = finding["evidence"]
    before = evidence["baseline"]
    if (not isinstance(before, Mapping) or set(before) != {"read_timing", "state", "fields"}
            or not valid_read_timing(before["read_timing"])
            or before["read_timing"]["read_ended_monotonic"] > evidence["started_monotonic"]):
        raise ValueError("invalid baseline evidence or ordering")
    fields = {field.name: field for field in category.fields}
    if (not isinstance(before["fields"], Mapping) or not set(before["fields"]) <= set(fields)
            or any(not fields[name].domain(value) for name, value in before["fields"].items())):
        raise ValueError("invalid baseline fact fields")
    status, claim = finding["status"], finding["claim"]
    if status == "KEPT" or claim == "configuration_kept":
        pairs = evidence["fields"]
        if not category.preservation.kept or set(pairs) != set(category.preservation.kept):
            raise ValueError("kept evidence differs from declared fields")
        for name, pair in pairs.items():
            if (set(pair) != {"baseline", "read"} or not fields[name].domain(pair["read"])
                    or not values_equal(pair["baseline"], before["fields"].get(name))):
                raise ValueError("invalid kept endpoint fields")
        equal = all(values_equal(pair["baseline"], pair["read"]) for pair in pairs.values())
        if (status == "KEPT") != equal:
            raise ValueError("kept finding contradicts endpoint fields")
    counter = evidence.get("counter")
    if counter is not None:
        _validate_counter(counter, category)
        if counter["direction"] == "equal" and status != "PRESERVED":
            raise ValueError("equal linked counter must support preservation")
        if counter["direction"] == "increase" and status != "REFUTED":
            raise ValueError("increasing counter refutes preservation")
        if counter["direction"] == "decrease" and finding["exclusion_reason"] != "counter_reset_in_window":
            raise ValueError("reset counter cannot prove preservation")
