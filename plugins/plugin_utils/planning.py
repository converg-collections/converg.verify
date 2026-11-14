# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn a captured task stream into one immutable observation plan.

Every captured task is accounted for. Tasks that cannot contribute safe,
verifiable intent receive named coverage instead of disappearing from the plan.
The sampling policy is part of the digested plan so later actions cannot weaken
it through playbook variables.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, replace
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import (
    baseline as baseline_record,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    classify,
    engine,
    packs,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    coverage as coverage_record,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    intent as intent_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    obligations as obligations_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils.age import (
    CLOCK_DRIFT_BOUND_PPM,
    CLOCK_SKEW_BOUND_SECONDS,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    AssertionSet,
    ReadUnavailableError,
)
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import sanitize_message
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    Obligation,
    ReadInstance,
)


@dataclass(frozen=True)
class SamplingPolicy:
    """The timing rules sealed into every observation plan.

    Three numbers bound when a device is read. ``deadline`` is the stability
    horizon: counted from seal, the network always gets at least this long before
    converg reports a convergence timeout. ``acquisition_budget`` is how long
    converg keeps reading one device, counted from that device's first read.
    ``overall_horizon`` bounds the whole observation, counted from seal. When a
    budget is not given it is derived so an on-time device keeps the deadline it
    had before: ``deadline - initial_delay``. The horizon defaults to one device
    slot; sealing sets it from the device count.
    """

    initial_delay: float = 5.0
    interval: float = 5.0
    deadline: float = 120.0
    required_samples: int = 3
    read_timeout: float = 30.0
    clock_skew_bound_seconds: float = CLOCK_SKEW_BOUND_SECONDS
    clock_drift_bound_ppm: float = CLOCK_DRIFT_BOUND_PPM
    acquisition_budget: float | None = None
    overall_horizon: float | None = None

    def __post_init__(self) -> None:
        # Derive only from real numbers; anything else is left for validation to refuse.
        if self.acquisition_budget is None and _is_number(self.deadline) and _is_number(self.initial_delay):
            object.__setattr__(self, "acquisition_budget", self.deadline - self.initial_delay)
        if self.overall_horizon is None:
            slot = device_slot(self)
            if slot is not None:
                object.__setattr__(self, "overall_horizon", slot)

    def to_dict(self) -> dict[str, float | int]:
        return {
            "initial_delay": self.initial_delay,
            "interval": self.interval,
            "deadline": self.deadline,
            "required_samples": self.required_samples,
            "read_timeout": self.read_timeout,
            "clock_skew_bound_seconds": self.clock_skew_bound_seconds,
            "clock_drift_bound_ppm": self.clock_drift_bound_ppm,
            "acquisition_budget": self.acquisition_budget,
            "overall_horizon": self.overall_horizon,
        }


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def device_slot(policy: SamplingPolicy) -> float | None:
    """Return one device's share of the overall horizon, or None for a non-numeric policy.

    The slot is the initial delay, the whole acquisition budget, and one read
    timeout as the allowance for opening the connection.
    """
    parts = (policy.initial_delay, policy.acquisition_budget, policy.read_timeout)
    if not all(_is_number(part) for part in parts):
        return None
    return policy.initial_delay + policy.acquisition_budget + policy.read_timeout


def overall_horizon_for(policy: SamplingPolicy, device_count: int) -> float:
    """Bound the whole observation as if every device used its full slot one after another."""
    slot = device_slot(policy)
    if slot is None:
        raise ValueError("the sampling policy has no numeric device slot")
    return max(device_count, 1) * slot


@dataclass
class Plan:
    run_id: str = ""
    observation_started_at: float | None = None
    devices: list[str] = field(default_factory=list)
    obligations: list[Obligation] = field(default_factory=list)
    reads: list[ReadInstance] = field(default_factory=list)
    coverage: list[dict] = field(default_factory=list)
    intents: list[AssertionSet] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)
    packs: dict[str, str] = field(default_factory=dict)
    sampling_policy: SamplingPolicy = field(default_factory=SamplingPolicy)
    preservation: dict = field(default_factory=lambda: {
        "enabled": True, "started_monotonic": None, "excluded": {},
    })

    baseline: dict | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            **({"baseline": self.baseline} if self.baseline is not None else {}),
            "run_id": self.run_id,
            "observation_started_at": self.observation_started_at,
            "devices": list(self.devices),
            "obligations": [item.to_dict() for item in self.obligations],
            "reads": [item.to_dict() for item in self.reads],
            "intents": [item.to_dict() for item in self.intents],
            "coverage": self.coverage,
            "problems": [{"code": code, "detail": sanitize_message(detail)} for code, detail in self.problems],
            "packs": dict(self.packs),
            "sampling_policy": self.sampling_policy.to_dict(),
            "preservation": self.preservation,
        }

    def digest(self) -> str:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class PlanIntegrityError(ValueError):
    """The stored plan does not match its sealed digest."""


def verify_plan(plan: dict, *, run_id: str | None = None) -> None:
    """Check the complete stored plan before trusting any of its fields."""
    if not isinstance(plan, dict):
        raise PlanIntegrityError("sealed plan integrity failed: malformed document")
    payload = {key: value for key, value in plan.items() if key != "digest"}
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if digest != plan.get("digest"):
        raise PlanIntegrityError("sealed plan integrity failed: digest mismatch")

    try:
        coverage_record.validate(plan.get("coverage"))
    except (ValueError, TypeError) as error:
        raise PlanIntegrityError("sealed plan integrity failed: invalid coverage") from error

    identity = plan.get("run_id")
    if not isinstance(identity, str) or not identity.strip():
        raise PlanIntegrityError("sealed plan integrity failed: missing run identity")
    if run_id is not None and identity != run_id:
        raise PlanIntegrityError("sealed plan integrity failed: different run identity")


def network_hosts(hostvars: dict) -> dict[str, str]:
    """Map declared network hosts to canonical platforms when one is known."""
    found: dict[str, str] = {}
    for host, variables in (hostvars or {}).items():
        platform = (variables or {}).get("converg_platform") or (variables or {}).get("ansible_network_os")
        if not platform:
            continue
        declared = str(platform).strip()
        found[str(host)] = packs.canonical(declared) or declared
    return found


def captured_task(record: dict) -> CapturedTask:
    """Normalize one persisted task record into the immutable record type."""
    return CapturedTask.from_dict(_normalize(record))


def _build_plan(
    task_records: list[dict],
    hostvars: dict,
    *,
    capture_failure: str | None = None,
    preservation_enabled: bool = True,
    sampling_policy: SamplingPolicy | None = None,
    uncaptured_playbooks: list[str] | None = None,
) -> Plan:
    """Classify a complete capture and derive everything later actions may use."""
    if type(preservation_enabled) is not bool:
        raise ValueError("preservation must be a boolean")
    plan = Plan(sampling_policy=sampling_policy or SamplingPolicy(),
                preservation={"enabled": preservation_enabled, "started_monotonic": None, "excluded": {}})
    if capture_failure:
        plan.problems.append(("INTEGRITY_FAILED", _capture_failure_detail(capture_failure)))
        return plan
    if uncaptured_playbooks:
        plan.problems.append(("CAPTURE_MISSING", (
            "these playbooks ran in this invocation before the capture opened, outside the "
            f"capture scope: {', '.join(uncaptured_playbooks)}. Their tasks were not captured "
            "and cannot be verified. Name them in the capture scope, or run them in a separate "
            "invocation.")))
        return plan
    if not task_records:
        plan.problems.append(
            (
                "CAPTURE_MISSING",
                (
                    "the capture contained no task records. Enable the capture callback, "
                    "confirm it can write its private spool, and rerun the playbook."
                ),
            )
        )
        return plan

    hosts = network_hosts(hostvars)
    tasks = [captured_task(record) for record in task_records]
    plan.preservation = preservation.transcript_context(tasks, hosts, preservation_enabled)
    applied: list[CapturedTask] = []

    for task in tasks:
        result = classify.classify(task, hosts)
        if result.klass == classify.SUPPORTED_CONFIG and bindings.declared_read(hosts[task.host], "platform.identity") is not None:
            from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import (
                target_conflict,
            )

            try:
                conflict = target_conflict(task.fields, hostvars.get(task.host, {}))
            except ValueError:
                conflict = True
            if conflict:
                result = classify.Classification(
                    classify.PLATFORM_CONFLICT,
                    "the task cluster endpoint differs from, or cannot be compared with, its declared observation endpoint",
                )
        plan.coverage.extend(classify.coverage_for(task, result))
        if result.klass == classify.SUPPORTED_CONFIG:
            applied.append(task)
        elif result.klass == classify.CHECK_MODE_CONFIG:
            plan.problems.append(("CHECK_MODE_ONLY", result.reason))
        elif (
            result.klass == classify.READ_ONLY
            or result.klass == classify.CONVERG_INTERNAL
            or result.klass == classify.STRUCTURAL
            or result.klass == classify.SKIPPED
            or result.klass == classify.OUT_OF_SCOPE
        ):
            pass
        elif result.klass == classify.AUTOMATION_FAILED:
            plan.problems.append(("AUTOMATION_FAILED", result.reason))
        elif result.klass == classify.PLATFORM_CONFLICT:
            plan.problems.append(("INTEGRITY_FAILED", result.reason))
        elif result.klass == classify.UNSUPPORTED:
            pass
        else:
            raise RuntimeError(f"unhandled task classification {result.klass!r}")

    if not applied:
        if not plan.problems:
            plan.problems.append(
                (
                    "NO_VERIFIABLE_INTENT",
                    (
                        "no supported configuration task actually applied, so converg has "
                        "nothing it can verify."
                    ),
                )
            )
        return plan

    retirement_audit = []
    try:
        plan.intents = intent_module.compile_intent(applied, retirement_audit=retirement_audit)
        plan.coverage.extend(_default_gap_coverage(plan.intents, applied))
        plan.obligations = obligations_module.derive(plan.intents)
        engine.validate_retirements(retirement_audit, plan.intents, plan.obligations, bindings.REGISTRY)
    except engine.RetirementIntegrityError as error:
        plan.problems.append(("INTEGRITY_FAILED", str(error)))
        return plan
    except intent_module.IntentConflict as error:
        plan.problems.append(("INTENT_CONFLICT", str(error)))
        return plan
    except obligations_module.ObligationDerivationError as error:
        code = ("INTEGRITY_FAILED" if isinstance(error.__cause__, ReadUnavailableError)
                or isinstance(error, obligations_module.ClaimKindError)
                else "NO_VERIFIABLE_INTENT")
        plan.problems.append((code, str(error)))
        return plan
    except obligations_module.ObligationIdCollision as error:
        plan.problems.append(("INTEGRITY_FAILED", str(error)))
        return plan
    _withdrawn_coverage(plan, applied)

    reads: dict[str, ReadInstance] = {}
    dependencies: set[tuple[str, str]] = set()
    for index, obligation in enumerate(plan.obligations):
        category = categories.get(obligation.category)
        obligation = replace(obligation, required_samples=(
            plan.sampling_policy.required_samples if obligation.kind in category.temporal_kinds else None))
        plan.obligations[index] = obligation
        platform = hosts[obligation.device]
        # Required kind reads and platform additions must all seal in declared order.
        instances = []
        identity = bindings.declared_read(platform, "platform.identity")
        if identity is not None:
            instances.append(ReadInstance.create(obligation.device, platform, identity.read_id,
                                                 identity.cell, {}, identity.command))
        kind = category.kind(obligation.kind)
        binding = bindings.get(category.name, platform)
        required = kind.reads + (binding.kind_reads.get(kind.name, ()) if binding else ())
        missing = False
        for read_id in required:
            try:
                declared = bindings.read_for(platform, read_id, obligation.cell)
            except ReadUnavailableError:
                plan.problems.append(("INTEGRITY_FAILED",
                                      (f"no declared read {read_id} for {obligation.device} on {platform} "
                                       f"in cell {obligation.cell.dimensions!r} needed by claim kind {kind.name}")))
                missing = True
                continue
            if declared.derived:
                templates = _derived_templates(plan.obligations, obligation, platform, declared)
                if not templates:
                    plan.problems.append(("INTEGRITY_FAILED", (
                        f"derived read {read_id} for {obligation.device} has no source facts in the plan: "
                        f"no other device has {obligation.category} obligations in cell "
                        f"{obligation.cell.dimensions!r}")))
                    missing = True
                    continue
                instances.extend(templates)
                dependencies.update((obligation.device, item.derivation["source"]["device"]) for item in templates)
                continue
            try:
                source_intent = next((item for item in plan.intents
                                      if item.category == obligation.category and item.subject == obligation.subject), None)
                parameters = declared.arguments(obligation.subject, source_intent)
                command = declared.command_for(parameters, obligation.cell)
            except (KeyError, ValueError) as error:
                plan.problems.append(("INTEGRITY_FAILED", str(error)))
                missing = True
                continue
            instances.append(ReadInstance.create(obligation.device, platform, declared.read_id,
                                                 obligation.cell, parameters, command))
        if missing:
            plan.obligations[index] = replace(obligation, reads=())
            continue
        for read_id in required:
            declared = bindings.read_for(platform, read_id, obligation.cell)
            for name in declared.witnesses:
                source = bindings.witness_source(platform, read_id, obligation.cell, name)
                if source is None or source.anchor_read is None:
                    continue
                if any(item.read_id == source.anchor_read for item in instances):
                    continue
                anchor = bindings.declared_read(platform, source.anchor_read)
                instances.append(ReadInstance.create(obligation.device, platform, anchor.read_id,
                                                     anchor.cell, {}, anchor.command))
        if not instances:
            plan.problems.append((
                "INTEGRITY_FAILED",
                (f"no declared read for {obligation.device} on {platform} "
                 f"in cell {obligation.cell.dimensions!r}"),
            ))
            continue
        reads.update((instance.read, instance) for instance in instances)
        plan.obligations[index] = replace(obligation, reads=tuple(instance.read for instance in instances))
    plan.reads = sorted(reads.values(), key=lambda item: item.device)
    try:
        plan.devices = dependency_order({item.device for item in plan.reads}, dependencies)
    except ValueError as error:
        plan.problems.append(("INTEGRITY_FAILED", str(error)))
        plan.devices = sorted({item.device for item in plan.reads})
    plan.packs = {device: hosts[device] for device in plan.devices}
    return plan


def _derived_templates(obligations, obligation, platform, declared) -> list[ReadInstance]:
    """One sealed template per other device whose facts in the obligation's category and cell exist.

    The template's parameters are resolved at observe from that device's anchored facts.
    """
    sources = sorted({item.device for item in obligations if item.device != obligation.device
                      and item.category == obligation.category and item.cell == obligation.cell})
    return [ReadInstance.create(obligation.device, platform, declared.read_id, obligation.cell, {}, declared.command,
                                derivation={"source": {"device": source, "category": obligation.category,
                                                       "cell": obligation.cell.to_dict()},
                                            "map": dict(declared.derived)})
            for source in sources]


def dependency_order(devices, dependencies) -> list[str]:
    """Order devices so each comes after every device its derived reads read from.

    Without dependencies this is the sorted order. A cycle cannot be observed in any order.
    """
    remaining = {device: {source for dependent, source in dependencies
                          if dependent == device and source in devices} for device in devices}
    ordered: list[str] = []
    while remaining:
        ready = sorted(device for device, sources in remaining.items() if sources <= set(ordered))
        if not ready:
            raise ValueError("derived reads form a cycle between devices " + ", ".join(sorted(remaining)))
        ordered.append(ready[0])
        del remaining[ready[0]]
    return ordered


def build_plan(task_records, hostvars, *, baseline=None, **kwargs) -> Plan:
    plan = _build_plan(task_records, hostvars, **kwargs)
    if baseline:
        plan.baseline = baseline_record.seal(baseline, plan.devices, plan.preservation["started_monotonic"])
    return plan


def seal_capture(run: spool.Run, hostvars: dict, *,
                 preservation_enabled: bool = True,
                 written: dict[str, str] | None = None) -> tuple[Plan, int]:
    """Close one capture and write its observation plan exactly once."""
    capture_failure = spool.capture_failure_reason(run)
    if capture_failure is None:
        sealed = spool.seal_run(run)
        if written is not None:
            written["seal"] = sealed.sha256
        records = spool.read_tasks(run, require_sealed=True)
    else:
        records = spool.read_tasks(run)

    documents = []
    uncaptured: list[str] = []
    try:
        run_document = spool.read_anchored(run, spool.RUN_DOCUMENT)
        scope = run_document.get("capture_scope") if isinstance(run_document, dict) else None
        if isinstance(scope, dict):
            uncaptured = [str(name) for name in scope.get("skipped_before_open") or ()]
        current = spool.require_ledger(run)
        for name in sorted(current.anchors):
            if name.startswith("baseline_"):
                document = spool.read_anchored(run, name)
                if baseline_record.document_name(document["device"]) != name:
                    raise ValueError("baseline document name differs from its device")
                if baseline_record.digest(document) != current.anchors[name].sha256:
                    raise ValueError("baseline document is not in the canonical spool encoding")
                documents.append(document)
    except (spool.SpoolError, ValueError, KeyError, TypeError) as error:
        capture_failure = str(error)
    plan = build_plan(records, hostvars, capture_failure=capture_failure,
                      preservation_enabled=preservation_enabled, baseline=documents,
                      uncaptured_playbooks=uncaptured)
    coverage_record.validate(plan.coverage)
    plan.sampling_policy = replace(
        plan.sampling_policy,
        overall_horizon=overall_horizon_for(plan.sampling_policy, len(plan.devices)),
    )
    plan.observation_started_at = time.monotonic()
    plan.run_id = run.token
    stored = spool.write_document(run, "plan", {**plan.to_dict(), "digest": plan.digest()})
    if written is not None:
        written["plan"] = stored.sha256
    return plan, len(records)


def _default_gap_coverage(intents, applied: list[CapturedTask]) -> list[dict]:
    """Name each attribute a replaced task reset that no platform default fills.

    Each entry belongs to the last replaced task that reached the subject and whose
    module resets the attribute. It names the attribute, never the subject key or a value.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters, engine

    def resets(task, name):
        narrow = getattr(adapters.for_action(task.action), "resets", None)
        return narrow is None or name in narrow

    tasks = {task.sequence: task for task in applied}
    records = []
    for item in intents:
        gaps = engine.default_gaps(categories.get(item.category), item)
        if not gaps:
            continue
        sources = [tasks[number] for number in item.sources if number in tasks]
        replaced = [task for task in sources if task.fields.get("state") == "replaced"]
        for name in gaps:
            task = ([task for task in replaced if resets(task, name)] or replaced or sources)[-1]
            action = task.action if coverage_record.spellable_action(task.action) else None
            records.append({"sequence": task.sequence, "device": task.host, "action": action,
                            "path": name if action is not None else None,
                            "disposition": "unclaimed", "reason": "no_platform_default"})
    return records


def _withdrawn_coverage(plan: Plan, applied: list[CapturedTask]) -> None:
    """Relabel each verified row whose claim the composed intent withdrew, as its adapter names it.

    An adapter hook returns (sequence, path, reason) for its task's rows. A task row then stays
    verified only while one of its leaves does. Without a hook nothing changes.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    withdrawn = {}
    for task in applied:
        hook = getattr(adapters.for_action(task.action), "withdrawn_rows", None)
        for sequence, path, reason in (hook(task, plan.intents) if hook is not None else ()):
            if sequence == task.sequence and reason in coverage_record.AVAILABILITY_REASONS:
                withdrawn[sequence, path] = reason
    for item in plan.coverage:
        if item["disposition"] == "verified" and (item["sequence"], item["path"]) in withdrawn:
            item.update(disposition="unclaimed", reason=withdrawn[item["sequence"], item["path"]])
    touched = {sequence for sequence, _path in withdrawn} - {
        item["sequence"] for item in plan.coverage if item["path"] is not None and item["disposition"] == "verified"}
    for item in plan.coverage:
        if item["path"] is None and item["disposition"] == "verified" and item["sequence"] in touched:
            item.update(disposition="unclaimed", reason="no_subject_in_scope")


def _capture_failure_detail(reason: str) -> str:
    return (
        f"converg capture failed: {str(reason).strip()}. The captured task stream may be "
        "incomplete and cannot be verified. Fix the capture error and rerun the playbook."
    )


def _normalize(record: dict) -> dict:
    """Fill fields absent from a minimal or older persisted record."""
    defaults = {
        "sequence": 0,
        "action": "",
        "host": "",
        "play": "",
        "task_name": "",
        "task_uuid": "",
        "source": "",
        "timestamp": "",
        "delegated_to": None,
        "arg_keys": (),
        "fields": {},
        "args_available": True,
        "check_mode": False,
        "loop_index": None,
        "changed": False,
        "failed": False,
        "skipped": False,
        "unreachable": False,
        "ignored": False,
    }
    merged = {**defaults, **record}
    merged["arg_keys"] = tuple(merged.get("arg_keys") or ())
    return merged
