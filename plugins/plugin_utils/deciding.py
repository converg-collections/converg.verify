# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile stored observation fragments against the sealed plan."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any, NamedTuple

from ansible_collections.converg.verify.plugins.plugin_utils import (
    baseline as baseline_record,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    facts,
    observing,
    packs,
    planning,
    preservation,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    obligations as obligations_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils.observing import (
    ObservationPlanError,
    policy_from_plan,
    start_from_plan,
)
from ansible_collections.converg.verify.plugins.plugin_utils.parts import validate_parts
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Obligation,
    Observation,
    ReadInstance,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import valid_read_timing


class Evidence(NamedTuple):
    """The anchored inputs of a run, and the sealed capture when the plan's source matched it."""

    plan: dict
    fragments: list[dict]
    problems: list[tuple[str, str]]
    capture: planning.SealedCapture | None


def load_evidence(run: spool.Run) -> tuple[dict, list[dict], list[tuple[str, str]]]:
    """The plan, fragments and problems of `load_sealed`, for a caller that shows no label."""
    plan, fragments, problems, _capture = load_sealed(run)
    return plan, fragments, problems


def load_sealed(run: spool.Run) -> Evidence:
    """Read anchored inputs once for both decide and enforce.

    The capture receipt is issued only here: when the plan's source was checked against
    the sealed task stream and matched it, and the plan passed its own check for this run.
    Readers use it to keep the stored labels of that plan and its evidence.
    """
    problems = []
    capture = None
    try:
        current = spool.require_ledger(run)
    except spool.EvidenceIntegrityError as error:
        return Evidence({}, [], [("INTEGRITY_FAILED", error.detail)], None)
    if current.censored:
        problems.append(_integrity("a converg result was censored by no_log"))
    for name in spool.unanchored_evidence(run):
        problems.append(_integrity(f"{name} is not anchored"))
    documents = {}
    names = ["run", "seal", "plan"]
    names.extend(sorted(name for name in current.anchors if name.startswith(("observations_", "baseline_"))))
    for name in names:
        try:
            documents[name] = spool.read_anchored(run, name)
        except spool.EvidenceIntegrityError as error:
            problems.append(("INTEGRITY_FAILED", error.detail))
    plan = documents.get("plan")
    if not isinstance(plan, dict):
        return Evidence({}, [], problems or [_integrity("plan is not a document")], None)
    if isinstance(documents.get("seal"), dict):
        # The sealed task stream, not the plan, says which tasks the proof must hold.
        try:
            records = spool.read_tasks(run)
        except spool.SpoolError as error:
            problems.append(("INTEGRITY_FAILED", str(error)))
        else:
            # The receipt is issued only when the source matched and the plan passes its
            # own check for this run.
            mismatched, capture = planning._issue_capture(run.token, plan, documents["seal"], records)
            problems.extend(("INTEGRITY_FAILED", detail) for detail in mismatched)
    return Evidence(plan, [documents[name] for name in names[3:] if name in documents], problems, capture)


MISMATCH = "derived read parameters differ from the facts they were derived from"


def _integrity(detail: str) -> tuple[str, str]:
    return ("INTEGRITY_FAILED", spool.EvidenceIntegrityError(detail).detail)


def build_body_and_counts(plan: dict, fragments: list[dict]) -> tuple[dict, dict[str, int]]:
    """Build the artifact body and counts determined by the retained evidence."""
    fragments, baseline = split_fragments(fragments)
    observations = [
        record
        for fragment in fragments
        if isinstance(fragment, dict)
        for record in fragment.get("observations", [])
        if isinstance(record, dict)
    ]
    # Concrete derived reads were resolved at observe; reconcile recomputed each one.
    derived = [item for fragment in fragments if isinstance(fragment, dict)
               for item in (fragment.get("reads") if isinstance(fragment.get("reads"), list) else [])]
    body = {
        "intent": plan.get("intents", []),
        "obligations": plan.get("obligations", []),
        "reads": [*plan.get("reads", []), *derived] if derived else plan.get("reads", []),
        "observations": observations,
        "required_samples": _required_samples(plan),
    }
    if plan.get("proof") is not None and _checked(plan):
        # The proof section and the planned envelope it resolves. The planned reads stay
        # apart from the concrete derived reads appended above.
        body["proof"] = plan["proof"]
        body["envelope"] = {name: plan.get(name) for name in ENVELOPE}
    if baseline:
        body["baseline"] = baseline_record.accepted(plan, baseline)
    counts = {
        "obligations": len(plan.get("obligations", [])),
        "observations": len(observations),
    }
    return body, counts


# The parts of a sealed plan the artifact keeps beside its proof section.
ENVELOPE = ("coverage", "problems", "devices", "packs", "sampling_policy", "reads")


def _checked(plan: dict) -> bool:
    """Whether the stored plan passes its own check. A plan that fails gets no proof part:
    its decision is already FAIL with empty coverage, so the evidence claims nothing."""
    try:
        planning.verify_plan(plan)
    except planning.PlanIntegrityError:
        return False
    return True


def _required_samples(plan: Mapping[str, Any]) -> int:
    """The sample count the plan sealed into its temporal claims.

    The artifact rebuilds the obligations with this count. A plan without a valid sampling
    policy already fails reconcile, so the default count stands in for it.
    """
    try:
        return policy_from_plan(plan).required_samples
    except (ObservationPlanError, TypeError, ValueError, AttributeError):
        return planning.SamplingPolicy().required_samples


# JSON reads a value nested this deep, but walking it raises RecursionError. Decide and
# enforce report it with this text, which never prints the value.
TOO_DEEP = "INTEGRITY_FAILED: a stored converg document holds a value nested too deep to walk"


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


def _validate_round_span(device, observations, reads, policy):
    # A derived template is never read itself; its concrete instances are.
    sealed = [read for read in reads if read.device == device and read.derivation is None]
    by_read = {observation.read: observation for observation in observations}
    ordered = [by_read[read.read] for read in sealed if read.read in by_read]
    for number in range(max((len(obs.rounds) for obs in ordered), default=0)):
        brackets = [obs.rounds[number].timing for obs in ordered if number < len(obs.rounds)]
        starts = [timing["read_started_monotonic"] for timing in brackets]
        ends = [timing["read_ended_monotonic"] for timing in brackets]
        if max(ends) - min(starts) > policy.read_timeout * len(sealed):
            raise ValueError(f"{device} round {number} span exceeds the read budget")
        if any(start < end for start, end in zip(starts[1:], ends)):
            raise ValueError(f"{device} round {number} reads are not sequential in sealed order")


def _validate_schedule(device: str, observations: list[Observation], started: float,
                       policy: planning.SamplingPolicy) -> None:
    """Bound each complete device round by the sealed observation schedule.

    Every lower bound comes from the sealed plan alone. The upper bound is the
    earlier of the sealed overall horizon and the device's own acquisition
    budget, counted from its first recorded read, which is the latest a genuine
    observation could have started a read.
    """
    lower = started + policy.initial_delay
    expires = started + policy.overall_horizon
    first_reads = [obs.rounds[0].timing["read_started_monotonic"] for obs in observations if obs.rounds]
    if first_reads:
        expires = min(expires, min(first_reads) + policy.acquisition_budget)
    for number in range(max((len(obs.rounds) for obs in observations), default=0)):
        brackets = [obs.rounds[number].timing for obs in observations if number < len(obs.rounds)]
        if any(timing["read_started_monotonic"] < lower
               or timing["read_started_monotonic"] >= expires for timing in brackets):
            raise ValueError(f"{device} round {number} read start violates the sealed schedule")
        lower = max(timing["read_ended_monotonic"] for timing in brackets) + policy.interval


def _recompute_derived(plan, reads, fragments, digest):
    """Recompute every derived template from the stored source fragments, in sealed device order.

    Returns each template's resolution and the concrete reads per device. The stored concrete
    reads are never trusted: they must equal this recomputation.
    """
    by_device = {}
    for fragment in split_fragments(fragments)[0]:
        if (isinstance(fragment, Mapping) and fragment.get("plan_digest") == digest
                and isinstance(fragment.get("device"), str)):
            by_device.setdefault(fragment["device"], fragment)

    def observations_for(device):
        fragment = by_device.get(device)
        if fragment is None:
            return None
        return fragment.get("observations") if isinstance(fragment.get("observations"), list) else []

    return derive_concrete(plan, reads, observations_for)


def derive_concrete(plan, reads, observations_for):
    """Resolve every derived template from its source observations, in sealed device order.

    `observations_for(device)` gives the stored observation records of one device, or None
    when the device returned none. Reconcile reads them from the fragments; the artifact
    check reads them from the evidence body.
    """
    templates = [read for read in reads if read.derivation is not None]
    if not templates:
        return {}, {}
    try:
        obligations = [Obligation(**dict(item)) for item in plan.get("obligations", [])]
    except (TypeError, ValueError, AttributeError):
        obligations = []
    resolved, extra = {}, {}

    def sources(device):
        records = observations_for(device)
        if records is None:
            return None
        found = []
        for record in records:
            try:
                observation = Observation(**dict(record))
            except (TypeError, ValueError, AttributeError):
                continue
            if observation.device == device:
                found.append(observation)
        return extra.get(device, []), found

    devices = [device for device in plan.get("devices", []) if isinstance(device, str)]
    for device in devices:
        mine = [read for read in templates if read.device == device]
        result = observing.resolve_derived(reads, obligations, mine, sources)
        resolved.update(result)
        extra[device] = observing.concrete_reads(result)
    for read in templates:
        resolved.setdefault(read.read, observing.not_observed(read))
    return resolved, extra


def split_fragments(fragments):
    return ([item for item in fragments if not isinstance(item, dict) or "platform" not in item],
            [item for item in fragments if isinstance(item, dict) and "platform" in item])


def reconcile(plan: dict, fragments: list[dict], *, run_id: str | None = None,
              problems=(), baseline=None) -> verdict.Verdict:
    """Require one fresh fragment per device, then invoke the verdict engine."""
    if not isinstance(plan, Mapping):
        return verdict.decide([], facts.FactIndex([], [], []),
                              [*problems, ("INTEGRITY_FAILED", "the sealed plan is malformed")],
                              policy=planning.SamplingPolicy())

    try:
        planning.verify_plan(plan, run_id=run_id)
    except planning.PlanIntegrityError as error:
        return verdict.decide([], facts.FactIndex([], [], []), [*problems, ("INTEGRITY_FAILED", str(error))],
                              policy=planning.SamplingPolicy())

    problems = [*problems, *_plan_problems(plan)]
    try:
        policy = policy_from_plan(plan)
        started = start_from_plan(plan)
        reads = [ReadInstance.from_dict(item) for item in plan.get("reads", [])]
        planned_packs = plan.get("packs")
        for read in reads:
            if not isinstance(planned_packs, Mapping) or read.platform != planned_packs.get(read.device):
                raise ValueError(f"read {read.read_id!r} on {read.device} differs from its planned platform")
        bindings.validate_platform_consistency(plan.get("intents", []), reads, planned_packs)
    except (ObservationPlanError, TypeError, ValueError, AttributeError) as error:
        return verdict.decide([], facts.FactIndex([], [], []),
                              [("INTEGRITY_FAILED", f"no valid sealed policy or reads: {error}")],
                              policy=planning.SamplingPolicy())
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
    resolved, derived = _recompute_derived(plan, reads, fragments, plan_digest)
    templates = {read.read: read for read in reads if read.derivation is not None}

    ordinary, embedded = split_fragments(fragments)
    for index, fragment in enumerate(ordinary):
        if not isinstance(fragment, Mapping):
            _problem(problems, f"observation fragment {index} is malformed")
            continue
        if set(fragment) - {"reads"} != {"device", "plan_digest", "observations"}:
            _problem(problems, f"observation fragment {index} has invalid top-level keys")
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

        expected_derived = [item.to_dict() for item in derived.get(device, [])]
        if fragment.get("reads", None) != (expected_derived or None):
            _problem(problems, f"{MISMATCH} on {device}")
            continue
        sealed_reads = ({item.read for item in reads if item.device == device}
                        | {item.read for item in derived.get(device, [])})
        seen_reads: set[str] = set()
        aligned_rounds = None
        device_observations = []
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
            reference = record.get("read")
            if not isinstance(reference, str) or reference not in sealed_reads:
                _problem(problems, f"observation {record_index} from {device} names an unsealed read")
                continue
            if reference in seen_reads:
                _problem(problems, f"read {reference} from {device} was observed more than once")
                continue
            seen_reads.add(reference)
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
            if reference in templates:
                # A template has no rounds; its record must equal the recomputed resolution.
                expected = observing.template_observation(templates[reference], expected_pack, resolved).to_dict()
                if dict(record) != expected:
                    _problem(problems, f"{MISMATCH} on {device}")
                    continue
                observation = Observation(**expected)
                observations.append(observation)
                device_observations.append(observation)
                continue
            try:
                for acquisition in record.get("rounds", ()):
                    if "parts" in acquisition:
                        request = next(item for item in reads if item.read == reference)
                        declared = bindings.read_for(request.platform, request.read_id, request.cell)
                        validate_parts(acquisition, declared, request.platform)
                observation = Observation(**dict(record))
                if observation.error is not None and not isinstance(observation.error, str):
                    raise ValueError("error must be a string or None")
                indices = [item.round for item in observation.rounds]
                if (any(isinstance(number, bool) or not isinstance(number, int) for number in indices)
                        or indices != list(range(len(indices)))):
                    raise ValueError("round indices must start at zero and increase by one")
                if aligned_rounds is not None and indices != aligned_rounds:
                    raise ValueError("rounds are not aligned across the device reads")
                aligned_rounds = indices
                if any(not valid_read_timing(item.timing) for item in observation.rounds):
                    raise ValueError("invalid acquisition timing")
                observations.append(observation)
                device_observations.append(observation)
            except (TypeError, ValueError, AttributeError) as error:
                _problem(problems, f"observation {record_index} from {device} is malformed: {error}")

        try:
            _validate_round_span(device, device_observations, observing.ordered_reads(reads, resolved), policy)
            _validate_schedule(device, device_observations, started, policy)
            history_pack = packs.for_platform(planned_packs.get(device)) if isinstance(planned_packs, Mapping) else None
            if history_pack is not None and history_pack.declaration.transport == "kubernetes":
                from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import (
                    validate_history,
                )

                validate_history(device_observations, reads)
        except ValueError as error:
            _problem(problems, str(error))

    for device in sorted(expected_devices - seen):
        problems.append(
            (
                "OBSERVATION_FAILED",
                f"{device} was affected by the change but returned no observations",
            )
        )

    obligations = _obligations(plan, problems)
    # The retained intents decide which claims a run must prove, whatever reads remain.
    mismatch = []
    for detail in obligations_module.sealed_differences(plan.get("obligations", []), plan.get("intents", []),
                                                        policy.required_samples):
        mismatch.append(f"the sealed obligations differ from their intents: {detail}")
        _problem(problems, mismatch[-1])
    for obligation in obligations:
        try:
            bindings.validate_kind_requirements(obligation, planned_packs.get(obligation.device), reads)
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            _problem(problems, f"platform proof contract is invalid: {error}")
    baseline = embedded if baseline is None else baseline
    baseline_inputs = []
    try:
        for document in baseline_record.accepted(plan, baseline):
            baseline_inputs.append(([ReadInstance.from_dict(item) for item in document["reads"]],
                                    [Observation(**item) for item in document["observations"]]))
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        _problem(problems, str(error))
    index = facts.FactIndex([*reads, *(item for device in sorted(derived) for item in derived[device])],
                            observations, obligations, baseline_inputs)
    decision = verdict.decide(obligations, index, problems, coverage=plan.get("coverage", []), policy=policy)
    try:
        report = preservation.evaluate(plan.get("preservation"), sorted(expected_devices),
                                       index, obligations, policy)
        decision = preservation.apply(decision, report)
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        _problem(problems, f"preservation integrity failed: {error}")
        decision = verdict.decide(obligations, index, problems, coverage=plan.get("coverage", []), policy=policy)
    if plan.get("unchecked"):
        decision = replace(decision, unchecked=tuple(plan["unchecked"]))
    # No finding over obligations that differ from their intents counts as proven.
    return verdict.unproven(decision, mismatch[0]) if mismatch else decision
