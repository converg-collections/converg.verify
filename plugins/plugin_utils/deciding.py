# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile stored observation fragments against the sealed plan."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import (
    packs,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.observing import (
    ObservationPlanError,
    policy_from_plan,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Obligation,
    Observation,
)


def _problem(problems: list[tuple[str, str]], detail: str) -> None:
    problems.append(("INTEGRITY_FAILED", detail))


def _plan_problems(plan: Mapping[str, Any]) -> list[tuple[str, str]]:
    problems: list[tuple[str, str]] = []
    stored = plan.get("problems", [])
    if not isinstance(stored, list):
        _problem(problems, "the sealed plan has no valid problems list")
        return problems
    for index, item in enumerate(stored):
        if not isinstance(item, Mapping) or set(item) != {"code", "detail"}:
            _problem(problems, f"sealed plan problem {index} is not a code and detail pair")
            continue
        problems.append((str(item["code"]), str(item["detail"])))
    return problems


def _obligations(
    plan: Mapping[str, Any],
    problems: list[tuple[str, str]],
) -> list[Obligation]:
    stored = plan.get("obligations", [])
    if not isinstance(stored, list):
        _problem(problems, "the sealed plan has no valid obligations list")
        return []
    obligations: list[Obligation] = []
    for index, item in enumerate(stored):
        try:
            if not isinstance(item, Mapping):
                raise TypeError
            obligations.append(Obligation(**dict(item)))
        except (TypeError, ValueError):
            _problem(problems, f"sealed plan obligation {index} is malformed")
    return obligations


def reconcile(plan: dict, fragments: list[dict], *, run_id: str | None = None) -> verdict.Verdict:
    """Require one fresh fragment per device, then invoke the verdict engine."""
    if not isinstance(plan, Mapping):
        return verdict.decide([], [], [("INTEGRITY_FAILED", "the sealed plan is malformed")])

    try:
        planning.verify_plan(plan, run_id=run_id)
    except planning.PlanIntegrityError as error:
        return verdict.decide([], [], [("INTEGRITY_FAILED", str(error))])

    problems = _plan_problems(plan)
    stored_devices = plan.get("devices", [])
    if not isinstance(stored_devices, list) or any(
        not isinstance(device, str) or not device for device in stored_devices
    ):
        _problem(problems, "the sealed plan has no valid devices list")
        expected_devices: set[str] = set()
    else:
        expected_devices = set(stored_devices)
        if len(expected_devices) != len(stored_devices):
            _problem(problems, "a device occurs more than once in the sealed plan")

    plan_digest = plan.get("digest")
    if not isinstance(plan_digest, str) or not plan_digest:
        _problem(problems, "the sealed plan has no valid digest")

    if not isinstance(fragments, list):
        _problem(problems, "the observation fragments are not a list")
        fragments = []

    seen: set[str] = set()
    observations: list[Observation] = []

    for index, fragment in enumerate(fragments):
        if not isinstance(fragment, Mapping):
            _problem(problems, f"observation fragment {index} is malformed")
            continue
        device = fragment.get("device")
        if not isinstance(device, str) or not device:
            _problem(problems, f"observation fragment {index} has no device identity")
            continue
        if fragment.get("plan_digest") != plan_digest:
            _problem(
                problems,
                f"the observations from {device} name a different sealed plan",
            )
            continue
        if device not in expected_devices:
            _problem(problems, f"{device} returned observations but is not in the sealed plan")
            continue
        if device in seen:
            _problem(problems, f"{device} returned observations more than once for this run")
            continue
        seen.add(device)

        fragment_samples = fragment.get("samples")
        if (
            isinstance(fragment_samples, bool)
            or not isinstance(fragment_samples, int)
            or fragment_samples < 0
        ):
            _problem(problems, f"the observation fragment for {device} has an invalid sample count")
            continue

        records = fragment.get("observations")
        if not isinstance(records, list):
            _problem(problems, f"the observation fragment for {device} has no observations list")
            continue
        for record_index, record in enumerate(records):
            if not isinstance(record, Mapping):
                _problem(
                    problems,
                    f"observation {record_index} from {device} is malformed",
                )
                continue
            if record.get("device") != device:
                _problem(
                    problems,
                    f"an observation in the {device} fragment names a different device",
                )
                continue
            if record.get("samples") != fragment_samples:
                _problem(
                    problems,
                    f"an observation in the {device} fragment alters its sample count",
                )
                continue
            planned_packs = plan.get("packs")
            expected_pack = (
                packs.for_platform(planned_packs.get(device))
                if isinstance(planned_packs, Mapping) else None
            )
            if expected_pack is None or (
                record.get("pack"), record.get("pack_version")
            ) != (expected_pack.name, expected_pack.version):
                _problem(
                    problems,
                    f"observation {record_index} from {device} has a pack identity or "
                    "version that does not match its planned platform",
                )
                continue
            if record.get("evidence_basis") == "age_witness":
                try:
                    policy = policy_from_plan(plan)
                except ObservationPlanError:
                    _problem(problems, f"age witness from {device} has no valid sealed policy")
                    continue
                if (
                    record.get("interval_seconds") != policy.interval
                    or record.get("stability_target_seconds") != policy.required_samples * policy.interval
                ):
                    _problem(problems, f"observation {record_index} from {device} alters its interval")
                    continue
            try:
                observations.append(Observation(**dict(record)))
            except (TypeError, ValueError):
                _problem(
                    problems,
                    f"observation {record_index} from {device} is malformed",
                )

    for device in sorted(expected_devices - seen):
        problems.append(
            (
                "OBSERVATION_FAILED",
                f"{device} was affected by the change but returned no observations",
            )
        )

    obligations = _obligations(plan, problems)
    decision = verdict.decide(obligations, observations, problems, coverage=plan.get("coverage", []))
    try:
        report = preservation.evaluate(plan.get("preservation"), sorted(expected_devices),
                                       observations, obligations)
        return preservation.apply(decision, report)
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        _problem(problems, f"preservation integrity failed: {error}")
        return verdict.decide(obligations, observations, problems, coverage=plan.get("coverage", []))
