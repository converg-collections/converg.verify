# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped observed preservation. All interval claims are conditional on Sigma."""
from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils import adapters, classify, engine
from ansible_collections.converg.verify.plugins.plugin_utils.categories import for_pack
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CATEGORY
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CELL as BGP_CELL
from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    Observation,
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
    "deleted_out_of_band", "unread_cells", "untouched_devices",
})
REASON_TEXT = {
    "no_certified_age_witness": "no certified age witness",
    "uncertified_clock_basis": "uncertified clock basis",
    "unread_cell": "cell not read", "missing_read_timing": "read timing unavailable",
    "missing_change_start": "change start unavailable",
    "timing_uncertainty": "timing uncertainty",
}
SCOPE = "sessions present at read outside transcript intent in ipv4 unicast (default vrf)"
CELL = BGP_CELL.to_dict()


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
                if subject.cell == BGP_CELL:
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


def _witness_bounds(neighbor: Mapping, skew: float) -> tuple[float, float] | None:
    return CATEGORY.witness.bounds(SimpleNamespace(values=neighbor), skew)


def _context_valid(context: object) -> bool:
    if isinstance(context, dict) and "subjects" in context:
        try:
            projection = {}
            for value in context["subjects"]:
                subject = SubjectKey.from_dict(value)
                if subject.cell == BGP_CELL:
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


def _read_problem(obs: Observation, start: object) -> tuple[str, str] | None:
    if obs.error:
        return "unread_cell", "The final read failed; preservation has no usable observation."
    if (not valid_read_timing(obs.read_timing) or not obs.sample_values
            or len(obs.sample_timings) != len(obs.sample_values)
            or obs.sample_timings[-1] != obs.read_timing or obs.sample_values[-1] != obs.value):
        return "missing_read_timing", "The final read has no valid retained timing and value."
    if not finite_nonnegative(start) or start > obs.read_timing["read_started_monotonic"]:
        return "missing_change_start", "The first captured mutating task has no valid start before the read."
    return None


def _finding(device: str, peer: str | None, obs: Observation | None, start: object,
             problem: tuple[str, str] | None = None) -> dict:
    item = {"claim_class": "preservation", "device": device, "peer": peer, **CELL,
            "status": "UNKNOWN", "in_scope": False,
            "exclusion_reason": "timing_uncertainty", "detail": "", "healthy_at_start": "UNKNOWN",
            "claim": "healthy_before_implies_healthy_after",
            "evidence": {"started_monotonic": start, "read_timing": {}, "age": None,
                         "state": None, "age_bounds_seconds": None,
                         "window_bounds_seconds": None, "clock_skew_bound_seconds": None}}
    if obs is not None:
        item["evidence"]["read_timing"] = dict(obs.read_timing)
        item["evidence"]["clock_skew_bound_seconds"] = obs.clock_skew_bound_seconds
    if problem:
        item["exclusion_reason"], item["detail"] = problem
        return item
    category, platform = for_pack(obs.pack)
    read = category.read(platform, BGP_CELL)
    try:
        fact = category.decode(device, obs.value, read.cell).get(SubjectKey(device, read.cell, peer))
    except ValueError:
        fact = None
    neighbor = fact.values if fact is not None else {}
    item["evidence"].update(state=neighbor.get("state"),
                            age=_plain(neighbor.get("age")))
    timing = obs.read_timing
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    status, bounds = engine.preservation_outcome(
        category, fact, read, obs.clock_skew_bound_seconds, shortest, longest
    ) if fact is not None else ("UNKNOWN", None)
    if bounds is None:
        item["exclusion_reason"] = "no_certified_age_witness"
        item["detail"] = "No certified age witness covers this session; preservation is unknown."
        if read.availability_reason == "uncertified_clock_basis":
            item["exclusion_reason"] = "uncertified_clock_basis"
            item["detail"] = "The EOS clock basis is uncertified; preservation is unknown."
        return item
    item["evidence"].update(age_bounds_seconds=list(bounds),
                            window_bounds_seconds=[shortest, longest])
    if status == "PRESERVED":
        item["status"] = "PRESERVED"
        if category.health.holds(fact):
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
    elif category.health.holds(fact):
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


def evaluate(context: dict, devices: list[str], observations: list[Observation]) -> dict:
    """Derive the population from the complete read cell, never a selected peer list."""
    if not _context_valid(context):
        raise ValueError("missing or invalid sealed preservation context")
    report = {"enabled": context["enabled"], "claim_class": "preservation", "policy": POLICY,
              "scope": SCOPE, "cells": [], "open": [],
              "findings": [], "counts": {"preserved": 0, "reestablished": 0, "unknown": 0, "refuted": 0},
              "context": context}
    if not context["enabled"]:
        return report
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
        candidates = [obs for obs in observations if obs.device == device]
        obs = candidates[0] if candidates else None
        if any((other.value, other.read_timing, other.error, other.sample_values,
                other.sample_timings, other.clock_skew_bound_seconds) !=
               (obs.value, obs.read_timing, obs.error, obs.sample_values,
                obs.sample_timings, obs.clock_skew_bound_seconds) for other in candidates):
            raise ValueError(f"inconsistent preservation reads for {device}")
        start = context["started_monotonic"]
        if obs is None or not isinstance(obs.value.get("neighbors"), Mapping):
            report["findings"].append(_finding(
                device, None, obs, start,
                ("unread_cell", "No complete read cell is available; preservation is unknown.")
            ))
            continue
        problem = _read_problem(obs, start)
        if not obs.error:
            report["cells"].append({"device": device, **CELL, "population": "present_at_read"})
        category, platform = for_pack(obs.pack)
        read = category.read(platform, BGP_CELL)
        named = {SubjectKey.from_dict(item) for item in context["subjects"]} if "subjects" in context else {
            SubjectKey(device, read.cell, peer) for peer in context["excluded"].get(device, [])}
        try:
            family = category.decode(device, obs.value, read.cell)
            peers = sorted(fact.subject.key for fact in
                           engine.preservation_population(family.records, named))
        except ValueError:
            peers = []
            problem = ("no_certified_age_witness", "No certified fact record covers this read.")
        if problem and not peers:
            report["findings"].append(_finding(device, None, obs, start, problem))
        for peer in peers:
            report["findings"].append(_finding(device, peer, obs, start, problem))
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
    detail = (f"preservation proven for {counts['preserved']} "
              f"session{'s' if counts['preserved'] != 1 else ''} present at read "
              "outside transcript intent in ipv4 unicast (default vrf) over the change window")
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
            or report["policy"] != POLICY or report["claim_class"] != "preservation"
            or report["scope"] != SCOPE):
        raise ValueError("invalid preservation policy evidence")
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
        _validate_witness_classification(finding)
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


def _validate_witness_classification(finding: dict) -> None:
    """A retained witness cannot be relabeled as unavailable evidence."""
    evidence = finding["evidence"]
    neighbor = {"state": evidence["state"], "age": evidence["age"]}
    bounds = _witness_bounds(neighbor, evidence["clock_skew_bound_seconds"])
    timing, start = evidence["read_timing"], evidence["started_monotonic"]
    if (bounds is None or not valid_read_timing(timing) or not finite_nonnegative(start)
            or start > timing["read_started_monotonic"]):
        if finding["status"] != "UNKNOWN":
            raise ValueError("finding has no certified window witness")
        return
    shortest = timing["read_started_monotonic"] - start
    longest = timing["read_ended_monotonic"] - start
    expected, _reason = engine.preservation_outcome(
        CATEGORY, SimpleNamespace(values=neighbor, fields=CATEGORY.fields), CATEGORY.reads[0],
        evidence["clock_skew_bound_seconds"], shortest, longest)
    if finding["status"] != expected:
        raise ValueError("finding contradicts its retained witness")
    if (evidence["age_bounds_seconds"] != list(bounds)
            or evidence["window_bounds_seconds"] != [shortest, longest]):
        raise ValueError("finding alters its witness bounds")
