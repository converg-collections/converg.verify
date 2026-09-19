# SPDX-License-Identifier: GPL-3.0-or-later
"""Gather fresh device observations without deciding the verdict.

Each sample comes from the delegated device connection. A successful sample is
normalized by the platform pack. Read and normalization failures are recorded
as observation errors so they cannot be confused with legitimate empty output.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import sanitize_message
from ansible_collections.converg.verify.plugins.plugin_utils.obligations import (
    SESSION_ADMIN_DOWN,
    SESSION_ESTABLISHED,
    SESSION_NOT_ESTABLISHED,
)
from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    Obligation,
    Observation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import utc_now
from ansible_collections.converg.verify.plugins.plugin_utils.verdict import (
    age_satisfies,
    sample_satisfies,
)

Reader = Callable[[str, float], Any]
_SESSION_KINDS = frozenset({SESSION_ESTABLISHED, SESSION_NOT_ESTABLISHED, SESSION_ADMIN_DOWN})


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
    }
    if not isinstance(data, Mapping) or set(data) != expected:
        raise ObservationPlanError(
            "the sealed observation plan has an incomplete sampling policy"
        )
    policy = SamplingPolicy(
        initial_delay=data["initial_delay"],
        interval=data["interval"],
        deadline=data["deadline"],
        required_samples=data["required_samples"],
        read_timeout=data["read_timeout"],
    )
    _validate_policy(policy)
    return policy


def start_from_plan(plan: Mapping[str, Any]) -> float:
    """Use the sealed controller clock so queue time consumes the device budget."""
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
    policy: SamplingPolicy,
    started_at: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.monotonic,
    utcnow: Callable[[], str] = utc_now,
) -> tuple[list[Observation], int]:
    """Sample one device and return one observation per planned obligation."""
    _validate_policy(policy)
    started = now() if started_at is None else started_at
    expires = started + policy.deadline
    if policy.initial_delay:
        sleep(min(policy.initial_delay, max(0.0, expires - now())))

    temporal = [
        item for item in plan_obligations if item.get("kind") in _SESSION_KINDS
    ]
    required_samples = policy.required_samples if temporal else 1
    target_seconds = policy.required_samples * policy.interval
    value: dict[str, Any] = {}
    error: str | None = None
    healthy_streak = 0
    sample_values: list[dict[str, Any]] = []
    sample_timings: list[dict[str, Any]] = []
    read_timing: dict[str, Any] = {}

    while True:
        if now() >= expires:
            error = DEADLINE_EXPIRED
            break
        read_start = now()
        read_start_utc = utcnow()
        value, error = _read_once(
            pack,
            plan_obligations,
            reader,
            policy.read_timeout,
            expires,
            now,
        )
        read_timing = {
            "read_started_at": read_start_utc,
            "read_ended_at": utcnow(),
            "read_started_monotonic": read_start,
            "read_ended_monotonic": now(),
            "device_time": None,
        }
        if error is not None:
            healthy_streak = 0
            break

        sample_values.append(value)
        sample_timings.append(read_timing)
        if _temporally_healthy(value, temporal):
            healthy_streak += 1
        else:
            healthy_streak = 0

        if temporal and all(
            age_satisfies(Obligation(**dict(item)), value, policy.interval,
                          target_seconds=target_seconds) for item in temporal
        ):
            break
        if healthy_streak >= required_samples:
            break
        if policy.interval:
            sleep(min(policy.interval, max(0.0, expires - now())))

    observations = [
        Observation(
            obligation_id=str(item.get("obligation_id")),
            device=device,
            pack=pack.name,
            pack_version=pack.version,
            value=value,
            samples=healthy_streak,
            error=error,
            sample_values=sample_values,
            read_timing=read_timing,
            sample_timings=sample_timings,
            evidence_basis=(
                "age_witness" if error is None
                and age_satisfies(Obligation(**dict(item)), value, policy.interval,
                          target_seconds=target_seconds) else "samples"
            ),
            interval_seconds=policy.interval,
            stability_target_seconds=target_seconds,
        )
        for item in plan_obligations
    ]
    return observations, healthy_streak


def _read_once(
    pack: Any,
    plan_obligations: list[dict[str, Any]],
    reader: Reader,
    read_timeout: float,
    expires: float,
    now: Callable[[], float],
) -> tuple[dict[str, Any], str | None]:
    merged: dict[str, Any] = {}
    try:
        for planned_read in pack.plan_reads(plan_obligations):
            try:
                remaining = expires - now()
                if remaining <= 0:
                    return merged, DEADLINE_EXPIRED
                raw = reader(planned_read.command, min(read_timeout, remaining))
            except Exception as error:  # noqa: BLE001
                if now() >= expires:
                    return merged, DEADLINE_EXPIRED
                return {}, sanitize_message(f"read failed: {type(error).__name__}: {error}")
            normalized = pack.normalize(planned_read.read_id, raw)
            merged.update(normalized)
            if now() >= expires:
                return merged, DEADLINE_EXPIRED
    except Exception as error:  # noqa: BLE001
        if now() >= expires:
            return merged, DEADLINE_EXPIRED
        return {}, sanitize_message(f"pack failed: {type(error).__name__}: {error}")
    return merged, None


def _temporally_healthy(
    value: Mapping[str, Any],
    temporal_obligations: Iterable[Mapping[str, Any]],
) -> bool:
    return all(sample_satisfies(Obligation(**dict(item)), value) for item in temporal_obligations)


def _validate_policy(policy: SamplingPolicy) -> None:
    for field_name in ("initial_delay", "interval", "deadline"):
        value = getattr(policy, field_name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ObservationPlanError(f"sampling policy {field_name} is not a number")
        if not math.isfinite(value) or value < 0:
            raise ObservationPlanError(
                f"sampling policy {field_name} must be a finite nonnegative number"
            )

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
