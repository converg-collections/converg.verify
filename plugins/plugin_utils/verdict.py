# SPDX-License-Identifier: GPL-3.0-or-later
"""Decide PASS or FAIL from obligations and normalized observations.

PASS requires one trustworthy, successful observation for every obligation.
Any missing coverage, ambiguous record, unmet state, or internal evaluator error
fails closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import obligations as obl
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import sanitize_message
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Finding,
    Obligation,
    Observation,
)

PASS = "PASS"
FAIL = "FAIL"

CODE_PRECEDENCE = (
    "INTEGRITY_FAILED",
    "CAPTURE_MISSING",
    "AUTOMATION_FAILED",
    "CHECK_MODE_ONLY",
    "TASK_UNSUPPORTED",
    "NO_VERIFIABLE_INTENT",
    "INTENT_CONFLICT",
    "PLATFORM_UNSUPPORTED",
    "OBSERVATION_FAILED",
    "STATE_MISMATCH",
    "CONVERGENCE_TIMEOUT",
)
KNOWN_CODES = frozenset(CODE_PRECEDENCE)


@dataclass(frozen=True)
class Verdict:
    status: str
    summary: str
    codes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)


def decide(
    obligations: list[Obligation],
    observations: list[Observation],
    problems: list[tuple[str, str]],
) -> Verdict:
    """Return a fail-closed verdict without leaking evaluator exceptions."""
    try:
        return _decide(obligations, observations, problems)
    except Exception as error:  # noqa: BLE001
        detail = f"internal verdict failure: {type(error).__name__}"
        return Verdict(
            status=FAIL,
            summary=f"INTEGRITY_FAILED: {detail}",
            codes=["INTEGRITY_FAILED"],
            findings=[],
            problems=[("INTEGRITY_FAILED", detail)],
        )


def _decide(
    obligations: list[Obligation],
    observations: list[Observation],
    problems: list[tuple[str, str]],
) -> Verdict:
    """Evaluate a stable snapshot of all inputs."""
    items = list(obligations)
    observed = list(observations)
    reported = []
    for code, detail in problems:
        normalized_code = str(code)
        normalized_detail = sanitize_message(detail)
        if normalized_code not in KNOWN_CODES:
            reported.append(
                (
                    "INTEGRITY_FAILED",
                    f"unrecognized failure code {normalized_code!r}: {normalized_detail}",
                )
            )
            continue
        reported.append((normalized_code, normalized_detail))
    codes = {code for code, _ in reported}

    obligations_by_id: dict[str, Obligation] = {}
    for item in items:
        existing = obligations_by_id.get(item.obligation_id)
        if existing is not None:
            detail = f"obligation id {item.obligation_id!r} occurs more than once in the plan"
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        obligations_by_id[item.obligation_id] = item

    observations_by_id: dict[str, Observation] = {}
    for observation in observed:
        item = obligations_by_id.get(observation.obligation_id)
        if item is None:
            detail = f"observation {observation.obligation_id!r} does not belong to this plan"
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        if observation.obligation_id in observations_by_id:
            detail = f"obligation {observation.obligation_id} was observed more than once"
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        if observation.device != item.device:
            detail = (
                f"observation {observation.obligation_id} names device "
                f"{observation.device!r}, but its obligation names {item.device!r}"
            )
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        if not observation.pack.strip() or not observation.pack_version.strip():
            detail = f"observation {observation.obligation_id} has no pack identity or version"
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        observations_by_id[observation.obligation_id] = observation

    findings: list[Finding] = []
    for item in items:
        observation = observations_by_id.get(item.obligation_id)
        finding, finding_codes = _evaluate(item, observation)
        findings.append(finding)
        codes.update(finding_codes)

    if not items:
        codes.add("NO_VERIFIABLE_INTENT")
        if not any(code == "NO_VERIFIABLE_INTENT" for code, _ in reported):
            reported.append(
                (
                    "NO_VERIFIABLE_INTENT",
                    "no obligations were produced, so there is nothing to verify",
                )
            )

    ordered = _ordered(codes)
    if ordered:
        return Verdict(
            status=FAIL,
            summary=_summarize(ordered, findings, reported),
            codes=ordered,
            findings=findings,
            problems=reported,
        )

    return Verdict(
        status=PASS,
        summary=(
            f"{len(findings)} obligations met on {len({item.device for item in items})} devices"
        ),
        codes=[],
        findings=findings,
        problems=[],
    )


def _evaluate(obligation: Obligation, observation: Observation | None) -> tuple[Finding, set[str]]:
    if observation is None or observation.error:
        detail = observation.error if observation else "no observation was returned"
        return _failed(
            obligation,
            {"OBSERVATION_FAILED": f"{obligation.kind} was not observed: {detail}"},
        )

    failures: dict[str, str] = {}
    _check_sampling(obligation, observation, failures)

    value = observation.value
    if not isinstance(value, Mapping):
        failures["INTEGRITY_FAILED"] = "the normalized observation is not a mapping"
        return _failed(obligation, failures)

    neighbors = value.get("neighbors")
    if not isinstance(neighbors, Mapping):
        failures["INTEGRITY_FAILED"] = "the normalized observation has no neighbors mapping"
        return _failed(obligation, failures)

    if obligation.kind == obl.PROCESS_PRESENT:
        expected = _required_as(obligation, "local_as", failures)
        actual = value.get("local_as")
        if expected is not None and actual != expected:
            failures["STATE_MISMATCH"] = (
                f"expected local AS {expected}, but the device reports {actual}"
            )
        return _result(obligation, failures)

    if not obligation.peer:
        failures["INTEGRITY_FAILED"] = f"obligation kind {obligation.kind} has no neighbor address"
        return _failed(obligation, failures)

    neighbor = neighbors.get(obligation.peer)
    if neighbor is not None and not isinstance(neighbor, Mapping):
        failures["INTEGRITY_FAILED"] = f"normalized neighbor {obligation.peer} is not a mapping"
        return _failed(obligation, failures)
    if isinstance(neighbor, Mapping):
        _validate_neighbor(obligation, neighbor, failures)
        if "INTEGRITY_FAILED" in failures:
            return _failed(obligation, failures)

    if obligation.kind == obl.NEIGHBOR_CONFIGURED:
        expected = _required_as(obligation, "remote_as", failures)
        if neighbor is None:
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} is not present in the address family summary"
            )
        elif expected is not None and neighbor.get("remote_as") != expected:
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} reports remote AS "
                f"{neighbor.get('remote_as')}, not {expected}"
            )
        return _result(obligation, failures)

    if obligation.kind == obl.NEIGHBOR_ABSENT:
        failures["INTEGRITY_FAILED"] = (
            "the address family summary cannot prove that a neighbor configuration is absent"
        )
        return _failed(obligation, failures)

    if obligation.kind == obl.IPV4_UNICAST_ACTIVE:
        if neighbor is None:
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} is not present in the IPv4 unicast summary"
            )
        return _result(obligation, failures)

    if obligation.kind == obl.SESSION_ESTABLISHED:
        expected = _required_as(obligation, "remote_as", failures)
        if neighbor is None:
            failures["STATE_MISMATCH"] = f"no session to neighbor {obligation.peer} exists"
            return _failed(obligation, failures)
        if expected is not None and neighbor.get("remote_as") != expected:
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} reports remote AS "
                f"{neighbor.get('remote_as')}, not {expected}"
            )
        if neighbor.get("state") != "Established":
            failures["CONVERGENCE_TIMEOUT"] = (
                f"the session to {obligation.peer} did not reach Established; "
                f"it is {neighbor.get('state')}"
            )
        return _result(obligation, failures)

    if obligation.kind == obl.SESSION_ADMIN_DOWN:
        expected = _required_as(obligation, "remote_as", failures)
        if neighbor is None or neighbor.get("state") != "Idle (Admin)":
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} lacks administrative shutdown evidence; "
                "non-establishment alone cannot distinguish shutdown from connection failure"
            )
        elif expected is not None and neighbor.get("remote_as") != expected:
            failures["STATE_MISMATCH"] = (
                f"neighbor {obligation.peer} reports remote AS "
                f"{neighbor.get('remote_as')}, not {expected}"
            )
        return _result(obligation, failures)

    if obligation.kind == obl.SESSION_NOT_ESTABLISHED:
        if neighbor is not None and neighbor.get("state") == "Established":
            failures["STATE_MISMATCH"] = (
                f"the session to {obligation.peer} is Established but must be down"
            )
        return _result(obligation, failures)

    failures["INTEGRITY_FAILED"] = (
        f"converg has no evaluation rule for obligation kind {obligation.kind!r}"
    )
    return _failed(obligation, failures)


def _check_sampling(
    obligation: Obligation,
    observation: Observation,
    failures: dict[str, str],
) -> None:
    required = obligation.required_samples
    if required is None:
        return
    if isinstance(required, bool) or not isinstance(required, int) or required < 1:
        failures["INTEGRITY_FAILED"] = (
            f"obligation {obligation.obligation_id} has invalid required_samples {required!r}"
        )
        return
    actual = observation.samples
    if isinstance(actual, bool) or not isinstance(actual, int) or actual < required:
        failures["CONVERGENCE_TIMEOUT"] = (
            f"{obligation.kind} required {required} consecutive healthy samples, "
            f"but the observation records {actual!r}"
        )


def _required_as(
    obligation: Obligation,
    field_name: str,
    failures: dict[str, str],
) -> int | None:
    value: Any = obligation.expected.get(field_name)
    if isinstance(value, bool) or not isinstance(value, int):
        failures["INTEGRITY_FAILED"] = (
            f"obligation {obligation.obligation_id} has no valid {field_name} expectation"
        )
        return None
    return value


def _validate_neighbor(
    obligation: Obligation,
    neighbor: Mapping[str, Any],
    failures: dict[str, str],
) -> None:
    remote_as = neighbor.get("remote_as")
    state = neighbor.get("state")
    prefixes = neighbor.get("prefixes")
    if isinstance(remote_as, bool) or not isinstance(remote_as, int):
        failures["INTEGRITY_FAILED"] = (
            f"normalized neighbor {obligation.peer} has an invalid remote AS"
        )
    elif state not in {"Established", "Idle", "Idle (Admin)"}:
        failures["INTEGRITY_FAILED"] = (
            f"normalized neighbor {obligation.peer} has invalid state {state!r}"
        )
    elif state == "Established" and (isinstance(prefixes, bool) or not isinstance(prefixes, int)):
        failures["INTEGRITY_FAILED"] = (
            f"normalized Established neighbor {obligation.peer} has invalid prefixes"
        )
    elif state in {"Idle", "Idle (Admin)"} and prefixes is not None:
        failures["INTEGRITY_FAILED"] = (
            f"normalized Idle neighbor {obligation.peer} has nonempty prefixes"
        )


def _result(obligation: Obligation, failures: dict[str, str]) -> tuple[Finding, set[str]]:
    if failures:
        return _failed(obligation, failures)
    return (
        Finding(obligation.obligation_id, obligation.device, "met"),
        set(),
    )


def _failed(obligation: Obligation, failures: dict[str, str]) -> tuple[Finding, set[str]]:
    codes = set(failures)
    leading = _ordered(codes)[0]
    return (
        Finding(
            obligation.obligation_id,
            obligation.device,
            "failed",
            leading,
            sanitize_message(failures[leading]),
        ),
        codes,
    )


def _ordered(codes: set[str]) -> list[str]:
    unknown = codes - KNOWN_CODES
    if unknown:
        raise ValueError(f"unrecognized internal failure codes: {sorted(unknown)!r}")
    return [code for code in CODE_PRECEDENCE if code in codes]


def _summarize(
    codes: list[str],
    findings: list[Finding],
    problems: list[tuple[str, str]],
) -> str:
    leading = codes[0]
    for code, detail in problems:
        if code == leading:
            return sanitize_message(f"{leading}: {detail}")
    for finding in findings:
        if finding.code == leading:
            return sanitize_message(f"{leading}: {finding.detail}")
    return leading
