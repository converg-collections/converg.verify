# SPDX-License-Identifier: GPL-3.0-or-later
"""Gather fresh device observations without deciding the verdict.

Each sample comes from the delegated device connection. A successful sample is
normalized by the read's binding. Read and normalization failures are recorded
as observation errors so they cannot be confused with legitimate empty output.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Callable, Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import sanitize_message
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    HORIZON_EXPIRED,
    Acquisition,
    Obligation,
    Observation,
    ReadInstance,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import utc_now
from ansible_collections.converg.verify.plugins.plugin_utils.verdict import licence_for

Reader = Callable[[str, float], Any]


class ObservationPlanError(ValueError):
    """The sealed observation plan cannot be executed safely."""


def policy_from_plan(plan: Mapping[str, Any]) -> SamplingPolicy:
    """Rebuild and validate the sampling policy stored in a sealed plan."""
    data = plan.get("sampling_policy")
    expected = {
        "initial_delay",
        "interval",
        "deadline",
        "required_samples",
        "read_timeout",
        "clock_skew_bound_seconds",
        "clock_drift_bound_ppm",
        "acquisition_budget",
        "overall_horizon",
    }
    if not isinstance(data, Mapping) or set(data) != expected:
        raise ObservationPlanError(
            "the sealed observation plan has an incomplete sampling policy"
        )
    # A stored None would otherwise be derived from the other numbers. The sealed
    # plan must state both values itself.
    for field_name in ("acquisition_budget", "overall_horizon"):
        if data[field_name] is None:
            raise ObservationPlanError(f"sampling policy {field_name} is not a number")
    policy = SamplingPolicy(
        initial_delay=data["initial_delay"],
        interval=data["interval"],
        deadline=data["deadline"],
        required_samples=data["required_samples"],
        read_timeout=data["read_timeout"],
        clock_skew_bound_seconds=data["clock_skew_bound_seconds"],
        clock_drift_bound_ppm=data["clock_drift_bound_ppm"],
        acquisition_budget=data["acquisition_budget"],
        overall_horizon=data["overall_horizon"],
    )
    _validate_policy(policy)
    return policy


def start_from_plan(plan: Mapping[str, Any]) -> float:
    """Return the sealed controller clock that anchors the delay, deadline and horizon."""
    started = plan.get("observation_started_at")
    if isinstance(started, bool) or not isinstance(started, (int, float)) or not math.isfinite(started):
        raise ObservationPlanError("the sealed plan has no valid observation start time")
    return started


def observation_document_name(device: str) -> str:
    """Return a valid, collision-resistant spool name for one device."""
    digest = hashlib.sha256(device.encode("utf-8")).hexdigest()[:32]
    return f"observations_{digest}"


def not_observed(template: ReadInstance) -> str:
    return f"parameters not yet observed on {template.derivation['source']['device']}"


def resolve_derived(plan_reads, obligations, templates, sources) -> dict[str, tuple[ReadInstance, ...] | str]:
    """Resolve each derived template from its source device's last complete round.

    ``sources(device)`` returns that device's concrete reads and observations, or None when
    no fragment exists. Each template becomes one concrete instance per distinct value
    tuple, validated as any sealed request; any failure fails the template with a reason.
    """
    resolved: dict[str, tuple[ReadInstance, ...] | str] = {}
    for template in templates:
        source = template.derivation["source"]
        loaded = sources(source["device"])
        if loaded is None:
            resolved[template.read] = not_observed(template)
            continue
        extra, observations = loaded
        try:
            index = FactIndex([*plan_reads, *extra], observations, obligations)
            family = index.family(source["device"], source["category"], Cell.from_dict(source["cell"]))
            if family is None or not family.enumerated:
                resolved[template.read] = (f"{not_observed(template)}: no complete {source['category']} facts")
                continue
            resolved[template.read] = _instances(template, family)
        except (TypeError, ValueError, KeyError) as error:
            resolved[template.read] = sanitize_message(
                f"derived read parameters from {source['device']} could not be resolved: {error}")
    return resolved


def _instances(template, family) -> tuple[ReadInstance, ...]:
    source = template.derivation["source"]
    cell = Cell.from_dict(source["cell"])
    declared = bindings.read_for(template.platform, template.read_id, template.cell)
    fixed = {name: template.cell.to_dict()[declared.sources.get(name, name)]
             for name in declared.parameters if name not in template.derivation["map"]}
    tuples = set()
    for fact in family.records:
        if fact.subject.device != source["device"] or fact.subject.cell != cell:
            continue
        values = []
        for parameter, name in sorted(template.derivation["map"].items()):
            if name in fact.unreadable or "*" in fact.unreadable or not isinstance(fact.values.get(name), str):
                raise ValueError(f"{fact.subject.key} has no readable {name} for parameter {parameter}")
            values.append((parameter, fact.values[name]))
        tuples.add(tuple(values))
    instances = []
    for values in sorted(tuples):
        parameters = {**fixed, **dict(values)}
        # The same floor as any sealed request: every value is one command token in its domain.
        command = declared.command_for(parameters, template.cell)
        instances.append(ReadInstance.create(template.device, template.platform, template.read_id, template.cell,
                                             parameters, command, templates=(template.read,)))
    return tuple(instances)


def concrete_reads(resolved) -> list[ReadInstance]:
    """Every concrete instance once, naming every template it serves."""
    found: dict[str, ReadInstance] = {}
    for result in resolved.values():
        for item in () if isinstance(result, str) else result:
            known = found.get(item.read)
            templates = tuple(sorted(set(item.templates) | set(known.templates if known else ())))
            found[item.read] = ReadInstance.create(item.device, item.platform, item.read_id, item.cell,
                                                   item.parameters, item.command, templates=templates)
    return list(found.values())


def ordered_reads(reads, resolved) -> list[ReadInstance]:
    """The device's reads in sealed order, each template followed by its concrete instances."""
    concretes = {item.read: item for item in concrete_reads(resolved)}
    result, seen = [], set()
    for read in reads:
        result.append(read)
        if read.derivation is None or isinstance(resolved.get(read.read), str):
            continue
        for item in resolved.get(read.read, ()):
            if item.read not in seen:
                seen.add(item.read)
                result.append(concretes[item.read])
    return result


def template_observation(template, pack, resolved) -> Observation:
    """A template has no rounds; its record says whether its parameters were resolved."""
    result = resolved.get(template.read, not_observed(template))
    return Observation(template.read, template.device, pack.name, pack.version, (),
                       result if isinstance(result, str) else None)


def observe_device(
    device: str,
    pack: Any,
    plan_obligations: list[dict[str, Any]],
    reader: Reader,
    *,
    reads: list[ReadInstance | Mapping[str, Any]],
    policy: SamplingPolicy,
    started_at: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.monotonic,
    utcnow: Callable[[], str] = utc_now,
    derived: Mapping[str, Any] | None = None,
    baseline: list[tuple[list[ReadInstance], list[Observation]]] | None = None,
) -> tuple[list[Observation], int]:
    """Read complete device rounds and emit one record per sealed read.

    ``baseline`` is the accepted read of the device before the change, as the decision
    uses it, so a claim scoped by it can settle while observing; None when there is none.

    The initial delay is counted from seal, so a device first read late does not
    wait again. The acquisition budget is counted from this device's first read,
    so time spent queued behind other devices does not consume it. The overall
    horizon from seal caps both, and a device cut by it reports that converg ran
    out of time to read it, never that the network failed to converge.
    """
    _validate_policy(policy)
    started = now() if started_at is None else started_at
    horizon = started + policy.overall_horizon
    if policy.initial_delay:
        sleep(max(0.0, min(started + policy.initial_delay, horizon) - now()))
    first_read = now()
    budget_ends = first_read + policy.acquisition_budget
    expires = min(horizon, budget_ends)
    # Only a device that had its whole budget before the horizon can blame the network.
    had_budget = first_read < horizon and budget_ends <= horizon
    cause = DEADLINE_EXPIRED if had_budget else HORIZON_EXPIRED
    obligations = [Obligation(**dict(item)) for item in plan_obligations]
    sealed = [ReadInstance(**dict(item)) if isinstance(item, Mapping) else item for item in reads]
    resolved = dict(derived or {})
    templates = [read for read in sealed if read.derivation is not None]
    failed = {read.read for read in templates if not isinstance(resolved.get(read.read), tuple)}
    # An obligation whose derived parameters failed cannot settle by sampling.
    temporal = [item for item in obligations if item.required_samples is not None
                and not failed.intersection(item.reads)]
    every = ordered_reads(sealed, resolved)
    requests = [read for read in every if read.derivation is None]
    rounds: dict[str, list[Acquisition]] = {read.read: [] for read in requests}
    error = None
    count = 0
    index = FactIndex(every, [], obligations, baseline=baseline)

    def records():
        return [*(template_observation(read, pack, resolved) for read in templates),
                *(Observation(reference, device, pack.name, pack.version, tuple(history), error)
                  for reference, history in rounds.items())]

    while True:
        if now() >= expires:
            error = DEADLINE_EXPIRED
            break
        acquired, error = _read_once(pack, requests, reader, policy.read_timeout, expires, now, utcnow, count)
        if error is not None:
            break
        for read, acquisition in acquired.items():
            rounds[read].append(acquisition)
        count += 1
        index.update(records())
        if all(licence_for(item, index, policy).settled for item in temporal):
            break
        if policy.interval:
            sleep(min(policy.interval, max(0.0, expires - now())))
    if error == DEADLINE_EXPIRED:
        error = cause
    result = records()
    return result, count


def _read_once(
    pack: Any,
    reads: list[ReadInstance | Mapping[str, Any]],
    reader: Reader,
    read_timeout: float,
    expires: float,
    now: Callable[[], float],
    utcnow: Callable[[], str],
    round: int,
) -> tuple[dict[str, Acquisition], str | None]:
    try:
        requests = [ReadInstance.from_dict(item if isinstance(item, Mapping) else item.to_dict())
                    for item in reads]
        # Validate every request before sending even the first command.
        for planned_read in requests:
            if planned_read.platform != pack.platform:
                raise ValueError(f"read {planned_read.read_id!r} platform differs from planned pack")
            declared = bindings.declared_read(planned_read.platform, planned_read.read_id, planned_read.cell)
            if declared is None:
                raise ValueError(f"read {planned_read.read_id!r} is not declared")
            if planned_read.command != declared.command_for(planned_read.parameters, planned_read.cell):
                raise ValueError(f"read {planned_read.read_id!r} command differs from declared read")
    except (TypeError, ValueError) as error:
        return {}, sanitize_message(f"read failed: {type(error).__name__}: {error}")

    acquired: dict[str, Acquisition] = {}
    try:
        for planned_read in requests:
            try:
                remaining = expires - now()
                if remaining <= 0:
                    return {}, DEADLINE_EXPIRED
                read_start = now()
                read_start_utc = utcnow()
                raw = reader(planned_read.command, min(read_timeout, remaining))
            except Exception as error:  # noqa: BLE001
                if now() >= expires:
                    return {}, DEADLINE_EXPIRED
                return {}, sanitize_message(f"read failed: {type(error).__name__}: {error}")
            normalized = bindings.normalize(planned_read.platform, planned_read.read_id, raw, planned_read.cell)
            timing = {
                "read_started_at": read_start_utc,
                "read_ended_at": utcnow(),
                "read_started_monotonic": read_start,
                "read_ended_monotonic": now(),
            }
            acquired[planned_read.read] = Acquisition(round, normalized, timing)
            if now() >= expires:
                return {}, DEADLINE_EXPIRED
    except Exception as error:  # noqa: BLE001
        if now() >= expires:
            return {}, DEADLINE_EXPIRED
        return {}, sanitize_message(f"pack failed: {type(error).__name__}: {error}")
    return acquired, None


def _validate_policy(policy: SamplingPolicy) -> None:
    for field_name in ("initial_delay", "interval", "deadline", "clock_skew_bound_seconds", "clock_drift_bound_ppm"):
        value = getattr(policy, field_name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ObservationPlanError(f"sampling policy {field_name} is not a number")
        if not math.isfinite(value) or value < 0:
            raise ObservationPlanError(
                f"sampling policy {field_name} must be a finite nonnegative number"
            )
    for field_name in ("acquisition_budget", "overall_horizon"):
        bound = getattr(policy, field_name)
        if isinstance(bound, bool) or not isinstance(bound, (int, float)):
            raise ObservationPlanError(f"sampling policy {field_name} is not a number")
        if not math.isfinite(bound) or bound < 0:
            raise ObservationPlanError(
                f"sampling policy {field_name} must be a finite nonnegative number"
            )
    # An on-time device is first read at seal plus the initial delay, so this keeps
    # every device's budget ending no earlier than seal plus the deadline.
    if policy.acquisition_budget < policy.deadline - policy.initial_delay:
        raise ObservationPlanError(
            "sampling policy acquisition_budget must be at least deadline minus initial_delay"
        )
    if policy.overall_horizon < policy.deadline:
        raise ObservationPlanError("sampling policy overall_horizon must be at least deadline")

    from ansible_collections.converg.verify.plugins.plugin_utils.age import CLOCK_DRIFT_BOUND_PPM

    if policy.clock_drift_bound_ppm < CLOCK_DRIFT_BOUND_PPM:
        raise ObservationPlanError("sampling policy clock drift is below the assumed bound")
    required = policy.required_samples
    if isinstance(required, bool) or not isinstance(required, int) or required < 1:
        raise ObservationPlanError(
            "sampling policy required_samples must be a positive integer"
        )

    timeout = policy.read_timeout
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ObservationPlanError("sampling policy read_timeout is not a number")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ObservationPlanError(
            "sampling policy read_timeout must be a finite positive number"
        )
