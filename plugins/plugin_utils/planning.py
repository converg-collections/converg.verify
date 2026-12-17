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
import weakref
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
    proof,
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
    # The versioned proof section; present only when a migrated action reached composition.
    proof: dict | None = None
    unchecked: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            **({"baseline": self.baseline} if self.baseline is not None else {}),
            **({"proof": self.proof} if self.proof is not None else {}),
            **({"unchecked": sorted(self.unchecked)} if self.unchecked else {}),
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
    check_sealed(plan)

    identity = plan.get("run_id")
    if not isinstance(identity, str) or not identity.strip():
        raise PlanIntegrityError("sealed plan integrity failed: missing run identity")
    if run_id is not None and identity != run_id:
        raise PlanIntegrityError("sealed plan integrity failed: different run identity")


LEGACY_OFFLINE = ("this document has no proof section and was read without its capture, so converg cannot "
                  "vouch for any verified label in it")
PROOF_OFFLINE = ("this document was read without its capture: its proof section follows from the task records "
                 "it keeps, but nothing here shows that those are the sealed records, and a row of a task the "
                 "proof section does not resolve is not shown as verified")


class SealedCapture:
    """A receipt that a plan's source matched the sealed task stream of its run.

    Only `deciding.load_sealed` gets one, from `_issue_capture`, which issues it after
    `verify_source` found no problem and the plan passed its own check for that run. A
    reader accepts only an object of exactly this class that is itself the issued object
    in the register of issued receipts, never one found by its fields, its hash or its
    equality, so a receipt made or copied by hand, or a subclass that aliases a genuine
    one, vouches for nothing. The register keeps the checked run, its seal, the plan's
    digest and a snapshot of the plan. A reader given the receipt accepts only that plan,
    or the evidence view built from it, and keeps every stored label as it is.

    This binds the supported readers to the source check. It does not isolate code: other
    code in the same interpreter can still reach the register or the checked plan.
    """

    __slots__ = ("__weakref__",)

    @property
    def run_id(self) -> str:
        return _issued(self).run_id

    @property
    def seal(self) -> dict:
        return dict(_issued(self).seal)

    @property
    def plan_digest(self) -> str:
        return _issued(self).digest


@dataclass(frozen=True)
class _Receipt:
    """What the source check saw when it issued a receipt."""

    run_id: str
    seal: tuple[tuple[str, Any], ...]
    digest: str
    # The checked plan as canonical JSON text, so no later edit of the caller's copy reaches it.
    plan: str


# Each issued receipt maps to a weak reference to itself and its record, so a lookup can
# confirm that the entry it found belongs to that very object.
_ISSUED: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()

NOT_ISSUED = "sealed plan integrity failed: the capture receipt was not issued by the sealed source check"
ANOTHER_PLAN = "sealed plan integrity failed: the sealed capture was checked for another plan"


def _issue_capture(run_id: str, plan: Any, seal: Any, records: list) -> tuple[list[str], SealedCapture | None]:
    """Check a plan's source against the sealed stream of run `run_id`; return the problems and the receipt.

    Only `deciding.load_sealed` calls this, with the documents it read from the anchored
    spool. A receipt is issued only when the source matched and the plan passes its own
    check for this run. A plan that fails that check gets no receipt; reconcile reports
    why.
    """
    problems = verify_source(plan, seal, records)
    if problems:
        return problems, None
    try:
        verify_plan(plan, run_id=run_id)
    except PlanIntegrityError:
        return problems, None
    receipt = SealedCapture()
    record = _Receipt(run_id, (("record_count", seal["record_count"]), ("tasks_sha256", seal["tasks_sha256"])),
                      plan["digest"], _canonical(plan))
    _ISSUED[receipt] = (weakref.ref(receipt), record)
    return problems, receipt


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _issued(capture: Any) -> _Receipt:
    entry = _ISSUED.get(capture) if type(capture) is SealedCapture else None
    if entry is None or entry[0]() is not capture:
        raise PlanIntegrityError(NOT_ISSUED)
    return entry[1]


def read_plan(plan: Any, *, capture: SealedCapture | None = None) -> dict:
    """Read a stored plan: check all of it, then say which labels a reader may show.

    With a receipt, the plan must be the one it was issued for: the same run and digest.
    """
    verify_plan(plan)
    if capture is not None:
        receipt = _issued(capture)
        if plan["run_id"] != receipt.run_id or plan["digest"] != receipt.digest:
            raise PlanIntegrityError(ANOTHER_PLAN)
    return _shown(plan, plan["coverage"], anchored=capture is not None)


def reading(view: Any, *, status: str | None = None, coverage: list | None = None,
            capture: SealedCapture | None = None, run_id: str | None = None) -> dict:
    """Read the plan view an evidence file carries: check all of it, then say what it shows.

    `coverage` is the coverage a decision with `status` publishes from the view, the
    view's own when it is not given. It must be the planned coverage, or none for a
    decision that did not pass, by the evidence publication rule. With a receipt, the view
    must be the evidence view of the plan it was issued for, `run_id` when given must be
    its run, and the planned coverage is that plan's.
    """
    check_sealed(view)
    published = view.get("coverage") if coverage is None else coverage
    planned = view if capture is None else _authorized(_issued(capture), view, run_id)
    _check_published(planned, published, status)
    return _shown(view, published, anchored=capture is not None)


def _authorized(receipt: _Receipt, view: dict, run_id: str | None) -> dict:
    """The planned view of the checked plan that `view` must be; refuse any other view.

    A plan with a proof section gives evidence its proof and source, intents, obligations
    and planned envelope, coverage included, and the view must be exactly those. Evidence
    of a plan without one keeps only the intents and obligations beside the decision's
    coverage, so the planned coverage comes from the checked plan.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding

    if run_id is not None and run_id != receipt.run_id:
        raise PlanIntegrityError(ANOTHER_PLAN)
    plan = json.loads(receipt.plan)
    # Read as the evidence body is built from the plan (`deciding.build_body_and_counts`).
    planned = {"intents": plan.get("intents", []), "obligations": plan.get("obligations", [])}
    if plan.get("proof") is not None:
        expected = {"proof": plan["proof"], **planned, **{name: plan.get(name) for name in deciding.ENVELOPE}}
        if not proof.same(view, expected):
            raise PlanIntegrityError(ANOTHER_PLAN)
        return view
    if (set(view) != {"coverage", "intents", "obligations"} or not proof.same(view["intents"], planned["intents"])
            or not proof.same(view["obligations"], planned["obligations"])):
        raise PlanIntegrityError(ANOTHER_PLAN)
    return {"coverage": plan["coverage"], **planned}


def _check_published(planned: dict, coverage: Any, status: str | None) -> None:
    """The evidence publication rule: a passing decision publishes the planned coverage.

    A decision that did not pass publishes the planned coverage or none. Rows are compared
    whole, in canonical JSON and in order, so a row moved to another device or path, a
    changed label and a repeated row all differ. Without a decision status the coverage
    must be the planned coverage.
    """
    expected = planned.get("coverage")
    if status == "PASS":
        if not proof.same(coverage, expected) or planned.get("problems"):
            raise PlanIntegrityError("sealed plan integrity failed: a passing decision does not publish the planned "
                                     "coverage")
    elif (status is None or coverage) and not proof.same(coverage, expected):
        raise PlanIntegrityError("sealed plan integrity failed: the decision coverage is not the planned coverage")


def _shown(view: dict, coverage: list, *, anchored: bool) -> dict:
    """What a reader may show from a document that passed every check.

    Read with the receipt of this plan, every label stays as stored. Without it, the
    document cannot show where it came from, so its action names cannot be trusted: a
    document without a proof section shows no verified row, and a document with one shows
    as verified only the rows its proof section resolves. The stored rows are not changed.
    """
    section = view.get("proof")
    contract = "legacy" if section is None else section["version"]
    rows = [dict(row) for row in coverage]
    if anchored:
        return {"contract": contract, "anchored": True, "coverage": rows, "notice": None}
    resolved = set() if section is None else {task["sequence"] for task in section["tasks"]}
    for row in rows:
        if row["disposition"] == "verified" and row["sequence"] not in resolved:
            row.update(disposition="blocking", reason=None)
    return {"contract": contract, "anchored": False, "coverage": rows,
            "notice": LEGACY_OFFLINE if section is None else PROOF_OFFLINE}


def check_sealed(plan: Any) -> None:
    """Every check of a stored plan after its digest and before its run identity.

    The artifact check runs this on the plan view an evidence file carries, so the plan
    and the artifact are read by the same code.
    """
    if not isinstance(plan, dict):
        raise PlanIntegrityError("sealed plan integrity failed: malformed document")
    try:
        unchecked = plan.get("unchecked", [])
        if (not isinstance(unchecked, list) or not all(isinstance(name, str) for name in unchecked)
                or unchecked != sorted(set(unchecked))
                or any(not categories.get(name.partition(".")[0]).kind(name).scope_notice for name in unchecked)):
            raise ValueError("invalid unchecked claims")
        coverage_record.validate(plan.get("coverage"))
    except (ValueError, TypeError) as error:
        raise PlanIntegrityError("sealed plan integrity failed: invalid coverage") from error
    try:
        # Replays composition from the stored ledger and recomputes every leaf resolution.
        checked = proof.check_plan(plan)
        if checked is not None:
            _check_annotations(plan, *checked)
    except proof.ProofMissing as error:
        raise PlanIntegrityError(proof.PREDATES_CONTRACT) from error
    except proof.VoidedRow as error:
        raise PlanIntegrityError("sealed plan integrity failed: a voided plan publishes a verified row") from error
    except (ValueError, TypeError, KeyError, AttributeError, IndexError) as error:
        raise PlanIntegrityError("sealed plan integrity failed: invalid proof section") from error


def _check_annotations(plan: dict, traced: set[str], composed: list[AssertionSet],
                       derived: list[Obligation]) -> None:
    """Check the reads of each traced obligation by the planning rules.

    `obligations.sealed` does not set them. The same sealing step the planner used runs
    again on the sealed obligations, with each device's platform taken from its replayed
    intent and the sampling policy the plan holds. The stored obligations, the sealed
    reads they name and the platform of each read device must match what it gives. The
    plan check has already compared every other field of each obligation, so the
    obligations add only their order and their reads here. No two stored reads share an
    identity, and the device list names each device once, every device of a resealed read
    among them.
    """
    hosts = {item.subject.device: item.platform for item in composed}
    scratch = Plan(obligations=list(derived), intents=list(composed),
                   sampling_policy=SamplingPolicy(**plan["sampling_policy"]))
    reads, _dependencies = _seal_reads(scratch, hosts)
    # Compared in canonical JSON, the form the digest covers: a tuple and a list are the
    # same, and true, 1 and 1.0 differ.
    stored = [item for item in plan.get("obligations") or []
              if not isinstance(item, dict) or item.get("category") in traced]
    records = plan.get("reads")
    if not isinstance(records, list):
        raise TypeError("a stored read is not a read record: the reads are not a list")
    for item in records:
        # Every stored instance, traced or not, before any lookup: a malformed entry is
        # refused here as the artifact check and reconcile refuse it, never left out.
        try:
            if not isinstance(item, dict):
                raise TypeError("a read is not an object")
            ReadInstance.from_dict(item)
        except (TypeError, ValueError, KeyError, AttributeError) as error:
            raise ValueError("a stored read is not a read record") from error
    identities = [item.get("read") for item in records]
    if len(set(identities)) != len(identities):
        # A lookup would keep one record of a repeated identity and never check the others.
        raise ValueError("a stored read repeats the identity of another read")
    sealed = {item.get("read"): item for item in records}
    devices = plan.get("devices")
    if (not isinstance(devices, list) or any(not isinstance(device, str) or not device for device in devices)
            or len(set(devices)) != len(devices)):
        raise ValueError("the stored device list is not a list of unique device names")
    # Observation runs only on listed devices. Devices of untraced categories stay as stored.
    if any(instance.device not in devices for instance in reads.values()):
        raise ValueError("a device of a traced read is not in the stored device list")
    packs = plan.get("packs") or {}
    if (not proof.same(stored, [item.to_dict() for item in scratch.obligations])
            or any(not proof.same(sealed.get(read), instance.to_dict()) for read, instance in reads.items())
            or any(packs.get(instance.device) != hosts[instance.device] for instance in reads.values())
            or (scratch.problems and not any(item.get("code") == "INTEGRITY_FAILED"
                                             for item in plan.get("problems") or []))):
        raise ValueError("the order, the reads or a read device platform of a traced obligation differs "
                         "from the planning rules")
    _check_envelope(plan, records, devices, plan.get("packs"))


def _check_envelope(plan: dict, records: list[dict], devices: list[str], stored_packs: Any) -> None:
    """The device order, packs and sampling policy of a plan with a proof section.

    The planner lists the devices of its sealed reads in dependency order, each after the
    devices its derived templates read from, and gives each device its pack. A cycle
    leaves the sorted order and an integrity problem. The sampling policy is not checked
    here: the proof check reaches this only after `proof._derive_obligations` validated it
    with the same function observation uses.
    """
    planned = {item.get("device") for item in records}
    dependencies = {(item.get("device"), item["derivation"]["source"]["device"])
                    for item in records if isinstance(item.get("derivation"), dict)}
    try:
        order = dependency_order(planned, dependencies)
    except ValueError:
        if (devices != sorted(planned)
                or not any(item.get("code") == "INTEGRITY_FAILED" for item in plan.get("problems") or [])):
            raise ValueError("a device order with a dependency cycle is not the sorted order of a failed plan") from None
    else:
        if devices != order:
            raise ValueError("the stored devices are not the dependency order of the sealed reads")
    if (not isinstance(stored_packs, dict) or set(stored_packs) != set(devices)
            or any(stored_packs.get(item.get("device")) != item.get("platform") for item in records)):
        raise ValueError("the stored packs are not the platforms of the sealed read devices")


SOURCE_MISMATCH = "the plan's source ledger does not match the sealed capture"


def _unchecked(task):
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    project = getattr(adapters.for_action(task.action), "unchecked_kinds", None)
    return project(task.fields) if project is not None else set()


def verify_source(plan: Any, seal: Any, records: list) -> list[str]:
    """Check the plan's source ledger against the sealed task stream; return the problems.

    Which tasks must be in the ledger comes from the sealed records alone, never from
    the plan's proof, coverage, devices or packs. Each record with an intent adapter is
    classified as if its effective host declared the action's own platform, because the
    capture binds the action but not the inventory. A writer the planner left out only
    for an inventory reason therefore cannot be shown left out, and fails closed. Every
    admitted record of a migrated action, and every admitted record that writes a
    category a migrated action writes, must be kept in the source, as the sealed line.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    problems: list[str] = []

    def fail(detail: str) -> list[str]:
        problems.append(f"{SOURCE_MISMATCH}: {detail}")
        return problems

    count = seal.get("record_count") if isinstance(seal, dict) else None
    if type(count) is not int or count < 0 or not isinstance(records, list) or count > len(records):
        return fail("the seal names more task records than the capture holds")
    sealed = records[:count]
    try:
        stream = b"".join(proof.record_line(item) + b"\n" for item in sealed)
    except (TypeError, ValueError):
        return fail("a sealed task record is not canonical JSON")
    if hashlib.sha256(stream).hexdigest() != seal.get("tasks_sha256"):
        return fail("the task records are not the sealed stream")

    def compiled(task):
        trace = proof.CompositionTrace()
        intent_module.compile_intent([task], trace=trace)
        return {item["category"] for item in trace.expressions.values()}

    migrated, others = [], []
    unchecked = set()
    for item in sealed:
        try:
            task = captured_task(item)
        except (TypeError, ValueError, AttributeError):
            return fail("a sealed task record cannot be read")
        adapter = adapters.for_action(task.action)
        if adapter is None:
            continue
        hosts = {name: adapter.platform for name in (task.host, task.inventory_host) if name}
        klass = classify.classify(task, hosts).klass
        if klass == classify.AUTOMATION_FAILED:
            unchecked.update(_unchecked(task))
        if klass != classify.SUPPORTED_CONFIG:
            continue
        if not proof.is_migrated(task.action):
            others.append((task, adapter))
        elif proof.metadata_problem(task) is not None:
            fail(f"task {task.sequence} runs a migrated action without current proof metadata")
        else:
            migrated.append(task)
    if isinstance(plan, dict) and sorted(unchecked) != plan.get("unchecked", []):
        return fail("unchecked claims differ from failed tasks")
    section = plan.get("proof") if isinstance(plan, dict) else None
    stored = section if isinstance(section, dict) else {}
    traced = {item.get("category") for item in stored.get("expressions") or [] if isinstance(item, dict)}
    required = set()
    for task in migrated:
        try:
            traced |= compiled(task)
        except (intent_module.IntentCompilationError, intent_module.IntentConflict, ValueError, KeyError) as error:
            fail(f"task {task.sequence} runs a migrated action that does not compile ({type(error).__name__})")
        required.add(task.sequence)
    if traced:
        for task, adapter in others:
            try:
                if compiled(task) & traced:
                    required.add(task.sequence)
            except (intent_module.IntentCompilationError, intent_module.IntentConflict, ValueError, KeyError):
                if adapter.category.name in traced:
                    fail(f"task {task.sequence} writes a traced category and does not compile")
    if not stored:
        if required:
            fail(f"the capture holds task {min(required)} of a traced category, but the plan has no proof section")
        return problems
    source = stored.get("source")
    kept = source.get("records") if isinstance(source, dict) else None
    if not isinstance(kept, list) or not all(isinstance(item, dict) for item in kept):
        return fail("the plan has no valid source part")
    names = [item.get("sequence") for item in kept]
    for sequence in sorted(required - set(names)):
        fail(f"task {sequence} writes a traced category and is missing from the source")
    for sequence in [item for item in names if item not in required]:
        fail(f"task {sequence} is in the source but the capture does not make it a traced writer")
    if not proof.same(source.get("capture"), {"record_count": count, "tasks_sha256": seal.get("tasks_sha256")}):
        fail("the source names another capture than the seal")
    for item in kept:
        sequence = item.get("sequence")
        if type(sequence) is not int or not 1 <= sequence <= count or sealed[sequence - 1].get("sequence") != sequence:
            fail(f"source record {sequence!r} names no sealed task")
            continue
        original = sealed[sequence - 1]
        if (item.get("sha256") != hashlib.sha256(proof.record_line(original)).hexdigest()
                or not proof.same(item.get("task"), proof.projection(original))):
            fail(f"task {sequence} in the source is not the sealed record")
    return problems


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


class _Ledger:
    """What the proof finalization needs from one plan build."""

    def __init__(self) -> None:
        self.trace = proof.CompositionTrace()
        self.tasks: list[CapturedTask] = []
        self.gaps: list[tuple[int, str]] = []
        self.records: list[dict] = []
        self.ready = False


def _build_plan(task_records: list[dict], hostvars: dict, **kwargs) -> Plan:
    """Build the plan, then finalize coverage once, whichever way the build returned."""
    ledger = _Ledger()
    plan = _assemble_plan(task_records, hostvars, ledger=ledger, **kwargs)
    _finalize(plan, ledger)
    return plan


def _finalize(plan: Plan, ledger: _Ledger) -> None:
    """Resolve each candidate label of a migrated action, then void a failed plan.

    A migrated action's `verified` row from classification is only a candidate. It stays
    verified only when its leaf links to live contributions that actual rows prove. A plan
    with an integrity failure, an intent conflict or no verifiable intent publishes no
    verified row for any task; the problems keep the diagnostics.
    """
    candidate_rows = plan.coverage
    coverage_record.validate(candidate_rows)
    migrated = [task for task in ledger.tasks if proof.is_migrated(task.action)]
    if ledger.ready and migrated:
        try:
            section = proof.build_section(ledger.trace, ledger.tasks, plan.coverage, ledger.gaps,
                                          records=ledger.records)
            resolutions, problems = proof.resolve(section, plan.obligations, composed=plan.intents)
        except (proof.ProofError, ValueError, KeyError, TypeError) as error:
            plan.problems.append(("INTEGRITY_FAILED", f"the proof relation of the migrated tasks is malformed: {error}"))
        else:
            plan.proof = {**section, "resolutions": resolutions, "problems": problems}
            plan.problems.extend(("INTEGRITY_FAILED", problem) for problem in problems)
            plan.problems.extend(("INTEGRITY_FAILED", problem)
                                 for problem in proof.apply(plan.coverage, plan.proof, resolutions))
    if plan.proof is None and any(item["disposition"] == "verified" and proof.is_migrated(item["action"])
                                  for item in plan.coverage) and not proof.is_void(plan.problems):
        plan.problems.append(("INTEGRITY_FAILED", "a migrated task reached coverage without a proof relation"))
    if proof.is_void(plan.problems):
        proof.void(plan.coverage)


def _assemble_plan(
    task_records: list[dict],
    hostvars: dict,
    *,
    ledger: _Ledger,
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
    # The proof keeps each traced writer's record exactly as the capture holds it.
    ledger.records = list(task_records)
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
        if result.klass == classify.SUPPORTED_CONFIG and proof.metadata_problem(task) is not None:
            # A migrated record without current proof metadata is refused, never passed.
            plan.problems.append(("INTEGRITY_FAILED", proof.metadata_problem(task)))
        elif result.klass == classify.SUPPORTED_CONFIG:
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
            plan.unchecked.update(_unchecked(task))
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
        ledger.tasks = list(applied)
        plan.intents = intent_module.compile_intent(applied, retirement_audit=retirement_audit,
                                                    trace=ledger.trace)
        gaps = _default_gap_coverage(plan.intents, applied)
        ledger.gaps = [(item["sequence"], item["path"]) for item in gaps if item["path"] is not None]
        plan.coverage.extend(gaps)
        plan.obligations = obligations_module.sealed(plan.intents, plan.sampling_policy.required_samples)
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
    ledger.ready = True
    _withdrawn_coverage(plan, applied)

    reads, dependencies = _seal_reads(plan, hosts)
    plan.reads = sorted(reads.values(), key=lambda item: item.device)
    try:
        plan.devices = dependency_order({item.device for item in plan.reads}, dependencies)
    except ValueError as error:
        plan.problems.append(("INTEGRITY_FAILED", str(error)))
        plan.devices = sorted({item.device for item in plan.reads})
    plan.packs = {device: hosts[device] for device in plan.devices}
    return plan


def _seal_reads(plan: Plan, hosts: dict[str, str]) -> tuple[dict[str, ReadInstance], set[tuple[str, str]]]:
    """Seal the reads each obligation needs, by the planning rules.

    Problems go to the plan. An obligation with a missing read keeps no reads. The plan
    check calls this again on the obligations it seals, so a stored read is checked by the
    same rules that set it.
    """
    reads: dict[str, ReadInstance] = {}
    dependencies: set[tuple[str, str]] = set()
    for index, obligation in enumerate(plan.obligations):
        category = categories.get(obligation.category)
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
    return reads, dependencies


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
    tasks = {task.sequence: task for task in applied}
    writers = {task.sequence: (task.action, task.fields.get("state") == "replaced") for task in applied}
    records = []
    for _item, sequence, name in proof.default_gap_owners(intents, writers):
        task = tasks[sequence]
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
        if proof.is_migrated(task.action):
            continue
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
