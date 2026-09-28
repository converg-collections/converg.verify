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
) -> tuple[list[Observation], int]:
    """Read complete device rounds and emit one record per sealed read.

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
    temporal = [item for item in obligations if item.required_samples is not None]
    requests = [ReadInstance(**dict(item)) if isinstance(item, Mapping) else item for item in reads]
    rounds: dict[str, list[Acquisition]] = {read.read: [] for read in requests}
    error = None
    count = 0
    index = FactIndex(requests, [], obligations)

    def records():
        return [Observation(reference, device, pack.name, pack.version, tuple(history), error)
                for reference, history in rounds.items()]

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
    # Stored evidence has no wire form for parts yet. A touched part must not
    # become proof when serialization retains only its normalized value.
    touched = any("EVIDENCE_UNAVAILABLE" in licence_for(item, index, policy).failures
                  for item in obligations)
    if touched and index.unreadable_summary():
        from dataclasses import replace
        diagnostic = sanitize_message(
            "partial read cannot be replayed until stored evidence keeps its parts: " + index.unreadable_summary())
        result = [replace(record, error=diagnostic) if any(
            getattr(acquisition.value, "unreadable", ()) for acquisition in record.rounds)
            else record for record in result]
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
            declared = bindings.declared_read(planned_read.platform, planned_read.read_id)
            if declared is None:
                raise ValueError(f"read {planned_read.read_id!r} is not declared")
            # Current declarations are literal commands and take no parameters.
            if planned_read.parameters:
                raise ValueError(f"read {planned_read.read_id!r} takes no parameters")
            if planned_read.command != declared.command:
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
            normalized = bindings.normalize(planned_read.platform, planned_read.read_id, raw)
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
    for field_name in ("initial_delay", "interval", "deadline", "clock_skew_bound_seconds"):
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
