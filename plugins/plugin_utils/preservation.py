# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped observed preservation. All interval claims are conditional on Sigma."""
from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace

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
    RowOutcome,
    SetRow,
    SubjectKey,
)
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    Obligation,
    _plain,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
    finite_nonnegative,
    valid_read_timing,
)

POLICY = "preservation_unknown_nonblocking"
# Exclusions describe unavailable evidence, never an observed outcome.
AVAILABILITY_REASONS = frozenset({
    "no_certified_age_witness", "uncertified_clock_basis", "unread_cell",
    "missing_read_timing", "missing_change_start", "timing_uncertainty",
    "deleted_out_of_band", "unread_cells", "untouched_devices", "record_age_needs_baseline", "vacuous_needs_history",
})
REASON_TEXT = {
    "vacuous_needs_history": "never-established record needs pre-change history",
    "record_age_needs_baseline": "record age needs a pre-change read",
    "no_certified_age_witness": "no certified age witness",
    "uncertified_clock_basis": "uncertified clock basis",
    "unread_cell": "cell not read", "missing_read_timing": "read timing unavailable",
    "missing_change_start": "change start unavailable",
    "timing_uncertainty": "timing uncertainty",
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


def _declared_domains():
    return [(get(name), cell) for name in names()
            for cell in sorted({read.cell for binding in bindings.for_category(name)
                                for read in binding.reads})]


def _scope(domains):
    return "; ".join(category.preservation.scope(cell) for category, cell in domains)


def _scope_domains(report):
    """Resolve the printed scope back to declared cells without a category default."""
    remaining = report["scope"]
    selected = []
    for category, cell in _declared_domains():
        phrase = category.preservation.scope(cell)
        if remaining == phrase:
            selected.append((category, cell))
            remaining = ""
            break
        if remaining.startswith(phrase + "; "):
            selected.append((category, cell))
            remaining = remaining[len(phrase) + 2:]
    if remaining or not selected:
        raise ValueError("invalid preservation scope description")
    return selected


def _finding_domain(finding, domains):
    declared = _declared_domains()
    dimension_names = {key for _category, cell in declared for key, _value in cell.dimensions}
    dimensions = {key: finding[key] for key in dimension_names if key in finding}
    category = get(finding["category"])
    matches = [(category, cell) for cell in sorted(
        {read.cell for binding in bindings.for_category(category.name) for read in binding.reads})
        if cell.to_dict() == dimensions]
    if len(matches) != 1 or matches[0] not in domains:
        raise ValueError("preservation cell is not declared by its category or scope")
    return matches[0]


def _read_problem(index: FactIndex, device: str, reference: str, start: object) -> tuple[str, str] | None:
    obs = index.observations[reference]
    if not obs.rounds:
        return "unread_cell", "No complete read cell is available; preservation is unknown."
    if obs.error:
        return "unread_cell", "The final read failed; preservation has no usable observation."
    timing = index.bracket(device, reference)
    if not valid_read_timing(timing):
        return "missing_read_timing", "The final read has no valid retained timing and value."
    if not finite_nonnegative(start):
        return "missing_change_start", "The first captured mutating task has no valid start before the read."
    if start > timing["read_started_monotonic"]:
        raise ValueError(f"{device} change start is after the final read start")
    return None


def _finding(device: str, peer: str | None, reference: str | None,
             index: FactIndex, policy, start: object,
             problem: tuple[str, str] | None = None, *,
             obligation: Obligation | None = None) -> dict:
    cell = (obligation.cell.to_dict()
            if obligation is not None and isinstance(obligation.cell, Cell) else {})
    item = {"claim_class": "preservation", "device": device, "peer": peer, **cell,
            "category": obligation.category if obligation is not None else None,
            "status": "UNKNOWN", "in_scope": False,
            "exclusion_reason": "timing_uncertainty", "detail": "", "healthy_at_start": "UNKNOWN",
            "claim": "healthy_before_implies_healthy_after",
            "evidence": {"started_monotonic": start, "read_timing": {}, "age": None,
                         "state": None, "age_bounds_seconds": None,
                         "window_bounds_seconds": None, "clock_skew_bound_seconds": None}}
    if reference is not None:
        item["evidence"]["read_timing"] = dict(index.bracket(device, reference))
        item["evidence"]["clock_skew_bound_seconds"] = policy.clock_skew_bound_seconds
    if problem:
        item["exclusion_reason"], item["detail"] = problem
        return item
    category = get(obligation.category)
    read = index.read_for(obligation, reference)
    fact = index.history(obligation)[-1].family.get(SubjectKey(device, obligation.cell, peer))
    neighbor = fact.values if fact is not None else {}
    spec = category.preservation
    item["evidence"].update(state=neighbor.get(spec.health.field),
                            age=_plain(neighbor.get(spec.witness)) if spec.witness else None)
    timing = index.bracket(device, reference)
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    source = index.witness_source(obligation, spec.witness)
    status, bounds = engine.preservation_outcome(
        spec, source, fact, policy.clock_skew_bound_seconds, shortest, longest
    ) if fact is not None else ("UNKNOWN", None)
    if bounds is None:
        item["exclusion_reason"] = "no_certified_age_witness"
        item["detail"] = "No certified age witness covers this session; preservation is unknown."
        if (read.availability_reason == "uncertified_clock_basis" or any(
                index.read_for(obligation, ref).availability_reason == "uncertified_clock_basis"
                for ref in obligation.reads)):
            item["exclusion_reason"] = "uncertified_clock_basis"
            item["detail"] = "The EOS clock basis is uncertified; preservation is unknown."
        if source is not None and fact is not None and engine.witness_vacuous(source, fact):
            item["exclusion_reason"] = "vacuous_needs_history"
            item["detail"] = (
                "The session has not been Established since its record was created, and the record's "
                "age is not shown; whether it was Established before the change is unknown. "
                "A pre-change read of the same record and the device's transition history over "
                "the window would close this."
            )
        elif (source is not None and not source.resets_on_leaving and fact is not None
                and engine.witness_bounds(source, fact, policy.clock_skew_bound_seconds) is not None):
            item["exclusion_reason"] = "record_age_needs_baseline"
            item["detail"] = ("The record age predates the change but does not show continuous health; "
                              "a pre-change read of the same record is needed.")
        return item
    item["evidence"].update(age_bounds_seconds=list(bounds),
                            window_bounds_seconds=[shortest, longest])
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
              "findings": [], "counts": {"preserved": 0, "reestablished": 0, "unknown": 0, "refuted": 0},
              "context": context}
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
    for device in sorted(devices):
        groups = {(item.category, item.cell): item
                  for item in obligations if item.device == device and isinstance(item.cell, Cell)}
        start = context["started_monotonic"]
        for reference, obs in index.observations.items():
            if obs.device != device:
                continue
            matching = [item for item in obligations if obs.read in item.reads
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
            reference = next((read for read in obligation.reads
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
                reference = next((ref for ref in obligation.reads if ref in index.observations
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
                                members = engine.scope_members(row.scope, entry.family)
                                if not isinstance(members, RowOutcome):
                                    named.update(fact.subject for fact in members)
                peers = sorted(fact.subject.key for fact in
                               engine.preservation_population(entry.family.records, named)) if entry else []
            if entry is not None and not index.observations[reference].error:
                report["cells"].append({"device": device, **obligation.cell.to_dict(),
                                        "population": "present_at_read"})
            if problem and not peers:
                report["findings"].append(_finding(device, None, reference, index, policy, start, problem,
                                                   obligation=obligation))
            for peer in peers:
                report["findings"].append(_finding(device, peer, reference, index, policy, start, problem,
                                                   obligation=obligation))
    for item in report["findings"]:
        report["counts"][item["status"].lower()] += 1
    return report


def summary_scope(report: dict | None) -> str:
    """Render the same scope for the artifact, public result and role summary."""
    if report is None:
        return "preservation not evaluated; not covered: deletions, other cells, other devices"
    if not report["enabled"]:
        return "preservation disabled; not covered: deletions, other cells, other devices"
    counts = report["counts"]
    domains = _scope_domains(report)
    phrases = [category.preservation.scope(cell, sum(
        item["status"] == "PRESERVED" and _finding_domain(item, domains) == (category, cell)
        for item in report["findings"])) for category, cell in domains]
    detail = f"preservation proven for {'; '.join(phrases)} over the change window"
    vacuous = sum(f["status"] == "PRESERVED" and f["healthy_at_start"] == "REFUTED"
                  for f in report["findings"])
    if vacuous:
        detail += f" ({vacuous} vacuous: not Established throughout the window)"
    if counts["reestablished"]:
        detail += (f"; {counts['reestablished']} re-established during the change window "
                   "(not Established at some point inside it; prior health unknown; "
                   "does not distinguish a flap from recovery)")
    if counts["unknown"]:
        reasons = sorted({REASON_TEXT[f["exclusion_reason"]] for f in report["findings"]
                          if f["status"] == "UNKNOWN"})
        detail += f"; {counts['unknown']} not proven ({', '.join(reasons)})"
    if counts["refuted"]:
        detail += f"; {counts['refuted']} refuted"
    return detail + "; not covered: deletions, other cells, other devices"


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


def validate_result(report: object, status: str, codes: list) -> None:
    """Independently validate scope exclusions and the gate policy."""
    if (not isinstance(report, dict) or set(report) != {
            "enabled", "claim_class", "policy", "scope", "cells", "open", "findings", "counts",
            "context"} or not _context_valid(report["context"])
            or report["enabled"] is not report["context"]["enabled"]
            or report["policy"] != POLICY or report["claim_class"] != "preservation"):
        raise ValueError("invalid preservation policy evidence")
    domains = _scope_domains(report)
    counts = {"preserved": 0, "reestablished": 0, "unknown": 0, "refuted": 0}
    for finding in report["findings"]:
        if (finding.get("claim_class") != "preservation"
                or finding.get("status") not in {"PRESERVED", "REESTABLISHED", "UNKNOWN", "REFUTED"}
                or not finding.get("detail")):
            raise ValueError("invalid preservation finding")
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
        if finding["status"] in {"PRESERVED", "REESTABLISHED"} and not finding["in_scope"]:
            raise ValueError("observed outcomes cannot be excluded")
        _validate_witness_classification(finding, domains)
        counts[finding["status"].lower()] += 1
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


def _validate_witness_classification(finding: dict, domains) -> None:
    """A retained witness cannot be relabeled as unavailable evidence."""
    evidence = finding["evidence"]
    if finding["category"] is None:
        # Scope membership is checked separately, including UNKNOWN in scope.
        # Only an explicit unresolved category can bypass witness replay.
        if (finding["status"] != "UNKNOWN" or evidence["state"] is not None
                or evidence["age"] is not None):
            raise ValueError("unresolved preservation category cannot carry proof or observations")
        return
    category, cell = _finding_domain(finding, domains)
    spec = category.preservation
    neighbor = {spec.health.field: evidence["state"]}
    if spec.witness is not None:
        neighbor[spec.witness] = evidence["age"]
    age = evidence["age"]
    source = next((source for binding in bindings.for_category(category.name)
                   for read in binding.reads if read.cell == cell and read.certified
                   for source in binding.witnesses if source.name == spec.witness
                   and source.name in read.witnesses and isinstance(age, Mapping)
                   and source.basis == age.get("basis")), None)
    fact = SimpleNamespace(values=neighbor, fields=category.fields)
    timing, start = evidence["read_timing"], evidence["started_monotonic"]
    if (source is None or not valid_read_timing(timing) or not finite_nonnegative(start)
            or start > timing["read_started_monotonic"]):
        if finding["status"] != "UNKNOWN":
            raise ValueError("finding has no certified window witness")
        return
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    expected, bounds = engine.preservation_outcome(
        spec, source, fact, evidence["clock_skew_bound_seconds"], shortest, longest)
    if bounds is None and finding["status"] != "UNKNOWN":
        raise ValueError("finding contradicts its retained witness")
    if bounds is None:
        return
    if finding["status"] != expected:
        raise ValueError("finding contradicts its retained witness")
    if (evidence["age_bounds_seconds"] != list(bounds)
            or evidence["window_bounds_seconds"] != [shortest, longest]):
        raise ValueError("finding alters its witness bounds")
