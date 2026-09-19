# SPDX-License-Identifier: GPL-3.0-or-later
"""Decide PASS or FAIL from obligations and normalized observations.

PASS requires one trustworthy, successful observation for every obligation.
Any missing coverage, ambiguous record, unmet state, or internal evaluator error
fails closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import obligations as obl
from ansible_collections.converg.verify.plugins.plugin_utils.age import (
    CLOCK_SKEW_BOUND_SECONDS,
    licensed_seconds,
)
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import sanitize_message
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    Finding,
    Obligation,
    Observation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
    finite_nonnegative,
    valid_read_timing,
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
    "PRESERVATION_REFUTED",
)
KNOWN_CODES = frozenset(CODE_PRECEDENCE)


@dataclass(frozen=True)
class Verdict:
    status: str
    summary: str
    codes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)
    preservation: dict | None = None

    scope: dict = field(init=False)

    def __post_init__(self):
        from ansible_collections.converg.verify.plugins.plugin_utils import preservation

        scope = {
            "intent": {
                "domain": "transcript intent in ipv4 unicast (default vrf)",
                "devices": sorted({f.device for f in self.findings}),
                "obligations": [f.obligation_id for f in self.findings],
                "proven": [f.obligation_id for f in self.findings if f.status == "met"],
                "evidence_scopes": sorted({f.evidence_scope for f in self.findings
                                           if f.status == "met"}),
            },
            "preservation": preservation.summary_scope(self.preservation),
        }
        object.__setattr__(self, "scope", scope)
        text = scope_text(scope)
        base = self.summary.split("; scope: ", 1)[0]
        suffix = "; scope: " + text
        # Keep the full scope and warning when a diagnostic needs truncation.
        object.__setattr__(self, "summary", base[:max(0, 1024 - len(suffix))] + suffix)


def scope_text(scope: dict) -> str:
    intent = scope["intent"]
    labels = {"point": "read", "points": "sampled reads",
              "interval": "certified interval", "none": "none"}
    evidence = ", ".join(labels[item] for item in intent["evidence_scopes"]) or "none"
    return (f"{len(intent['proven'])}/{len(intent['obligations'])} obligations proven for "
            f"{intent['domain']} on {len(intent['devices'])} "
            f"device{'s' if len(intent['devices']) != 1 else ''} "
            f"(evidence: {evidence}); "
            + scope["preservation"])


def validate_scope(scope: object, summary: object, report: dict | None, status: str) -> None:
    """Require an explicit, summary-visible scope even without preservation."""
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation

    if not isinstance(scope, dict) or set(scope) != {"intent", "preservation"}:
        raise ValueError("missing or invalid verdict scope")
    intent = scope["intent"]
    if (not isinstance(intent, dict) or set(intent) != {
            "domain", "devices", "obligations", "proven", "evidence_scopes"}
            or intent["domain"] != "transcript intent in ipv4 unicast (default vrf)"
            or any(not isinstance(intent[key], list) for key in
                   ("devices", "obligations", "proven", "evidence_scopes"))
            or not set(intent["proven"]) <= set(intent["obligations"])
            or not set(intent["evidence_scopes"]) <= {"none", "point", "points", "interval"}):
        raise ValueError("invalid intent scope")
    if status == "PASS" and (not intent["obligations"]
                             or intent["proven"] != intent["obligations"]):
        raise ValueError("every intent obligation must be proven")
    if scope["preservation"] != preservation.summary_scope(report):
        raise ValueError("scope differs from preservation evidence")
    if not isinstance(summary, str) or not summary.endswith("; scope: " + scope_text(scope)):
        raise ValueError("summary must display the verdict scope")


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
            f"{len(findings)} obligation{'s' if len(findings) != 1 else ''} met on "
            f"{len({item.device for item in items})} "
            f"device{'s' if len({item.device for item in items}) != 1 else ''}"
        ),
        codes=[],
        findings=findings,
        problems=[],
    )


def _evaluate(obligation: Obligation, observation: Observation | None) -> tuple[Finding, set[str]]:
    if observation is None or observation.error:
        detail = observation.error if observation else "no observation was returned"
        missing = {obl.SESSION_ADMIN_DOWN: (
            "administrative shutdown evidence is missing; cannot distinguish shutdown "
            "from connection failure"
        )}.get(obligation.kind, obligation.kind)
        return _failed(
            obligation,
            {("CONVERGENCE_TIMEOUT" if detail == DEADLINE_EXPIRED else "OBSERVATION_FAILED"):
             f"{missing} was not observed: {detail}"},
        )

    failures: dict[str, str] = {}
    _check_sampling(obligation, observation, failures)

    finding, codes = _evaluate_value(obligation, observation.value, failures)
    if finding.status == "met":
        basis = observation.evidence_basis if obligation.required_samples is not None else "point"
        scope = {"age_witness": "interval", "samples": "points", "point": "point"}[basis]
        finding = replace(finding, evidence_basis=basis, evidence_scope=scope)
    return finding, codes


def sample_satisfies(obligation: Obligation, value: Mapping[str, Any]) -> bool:
    """Apply the same complete state predicate used by the final decision."""
    finding, _codes = _evaluate_value(obligation, value, {})
    return finding.status == "met"


def _evaluate_value(
    obligation: Obligation, value: Mapping[str, Any], failures: dict[str, str],
) -> tuple[Finding, set[str]]:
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


def age_satisfies(
    obligation: Obligation, value: Mapping[str, Any], interval: float | None,
    skew_bound: float = CLOCK_SKEW_BOUND_SECONDS,
    target_seconds: float = 0,
) -> bool:
    """An Established timer licenses only that session's Established partition."""
    required = obligation.required_samples
    if obligation.kind != obl.SESSION_ESTABLISHED:
        return False
    if isinstance(required, bool) or not isinstance(required, int) or required < 1:
        return False
    if not finite_nonnegative(interval) or not finite_nonnegative(target_seconds):
        return False
    if not sample_satisfies(obligation, value):
        return False
    neighbor = value["neighbors"][obligation.peer]
    licensed = licensed_seconds(neighbor, skew_bound)
    return licensed is not None and licensed >= max(required * interval, target_seconds)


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
    history = observation.sample_values
    if not isinstance(history, (tuple, list)):
        failures["INTEGRITY_FAILED"] = "the observation has no valid sample values sequence"
        return
    if history and history[-1] != observation.value:
        failures["INTEGRITY_FAILED"] = "the final observation differs from its last sample value"
        return
    if observation.evidence_basis == "age_witness":
        if (
            not history or not valid_read_timing(observation.read_timing)
            or not finite_nonnegative(observation.stability_target_seconds)
            or not observation.sample_timings
            or len(observation.sample_timings) != len(history)
            or observation.sample_timings[-1] != observation.read_timing
            or not age_satisfies(obligation, observation.value, observation.interval_seconds,
                                 observation.clock_skew_bound_seconds, observation.stability_target_seconds)
        ):
            failures["INTEGRITY_FAILED"] = "the claimed age witness does not license the interval"
        return
    if observation.evidence_basis != "samples":
        failures["INTEGRITY_FAILED"] = "the stability evidence basis is invalid"
        return
    actual = 0
    for value in history:
        actual = actual + 1 if sample_satisfies(obligation, value) else 0
    if actual < required:
        failures["CONVERGENCE_TIMEOUT"] = (
            f"{obligation.kind} required {required} consecutive healthy samples, "
            f"but the retained sample values prove {actual}"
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
