"""Read identity, temporal licences and fragment structure through reconciliation."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import bgp_detail
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    observing,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Observation,
    ReadInstance,
)
from read_fixtures import bgp_read, detail_value, record, substitute_parse, timing
from sealed_plans import ios_neighbor, relabelled_omega
from sealed_plans import sealed as sealed_obligations
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task


@pytest.fixture(autouse=True)
def _one_read(monkeypatch):
    # These tests count the reads, rounds and decodes of a one-read IOS plan.
    bgp_detail.summary_only(monkeypatch)


def value(state="Established", remote_as=65002, seconds=None):
    peer = {"state": state, "prefixes": 0 if state == "Established" else None, "remote_as": remote_as}
    if seconds is not None:
        peer["age"] = {**ios_bgp._age("00:00:20", state), "seconds": seconds}
    return {"local_as": 65001, "neighbors": {"10.100.0.2": peer}}


def inputs(*, policy=None, values=None, writer=None):
    policy = policy or planning.SamplingPolicy(initial_delay=0)
    plan = planning.build_plan([writer or bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")],
                               HOSTVARS, sampling_policy=policy, preservation_enabled=False)
    plan.run_id = "facts"
    plan.observation_started_at = 0
    interval = policy.interval if policy.interval is not None else 0
    observed = record(value(), count=0)
    observed = replace(observed, rounds=tuple(Acquisition(n, val, timing(policy.initial_delay + n * interval,
                                                                        policy.initial_delay + n * interval))
                                              for n, val in enumerate(values or [value()])))
    # Outside this module the IOS binding seals each session claim's neighbor detail read: it answers
    # every round with the complete no-timer record and the remote AS that round's summary shows.
    details = [replace(observed, read=read.read, rounds=tuple(replace(item, value=detail_value(
        read.parameters["peer"], ((item.value.get("neighbors") or {}).get(read.parameters["peer"]) or {}).get(
            "remote_as") or 65002)) for item in observed.rounds))
        for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ]
    fragment = {"device": "ios-01", "plan_digest": plan.digest(),
                "observations": [observed.to_dict(), *(item.to_dict() for item in details)]}
    return {**plan.to_dict(), "digest": plan.digest()}, fragment, plan, observed


def temporal(plan):
    return next(item for item in plan.obligations if item.required_samples is not None)


def mixed_licence_run(monkeypatch, *, break_final_streak=False, contradict_age=False):
    """Observe and reconcile two IOS neighbors; return the stop time, the observation and the result.

    The plan seals the two neighbor intents after the parser is substituted, so every claim reads
    the summary alone. The session claims are the temporal ones.
    """
    read = bgp_read()
    rounds = []

    def normalize(*args):
        number = len(rounds)
        normalized = value(remote_as=65999 if contradict_age and number == 0 else 65002, seconds=100)
        normalized["neighbors"]["10.100.0.3"] = value(
            "Idle" if break_final_streak and number == 2 else "Established"
        )["neighbors"]["10.100.0.2"]
        rounds.append(normalized)
        return normalized

    substitute_parse(monkeypatch, ios.PLATFORM.platform, normalize)
    pack = SimpleNamespace(name="converg.verify.ios", version="0.1.0", platform=ios.PLATFORM.platform)
    clock = Clock()
    policy = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=3)
    intents = [ios_neighbor(peer=f"10.100.0.{n + 2}") for n in (0, 1)]
    items = sealed_obligations(intents, policy.required_samples)
    observed, count = observing.observe_device(
        "ios-01", pack, [item.to_dict() for item in items], lambda *args: "", reads=[read],
        policy=policy, now=clock.now, sleep=clock.sleep, utcnow=lambda: "2026-09-23T00:00:00Z")
    plan = planning.Plan(run_id="mixed-licence", observation_started_at=0, devices=["ios-01"], reads=[read], obligations=items,
                         intents=intents, packs={"ios-01": ios.PLATFORM.platform}, sampling_policy=policy,
                         preservation={"enabled": False, "started_monotonic": None, "excluded": {}})
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [o.to_dict() for o in observed]}])
    assert len(rounds) == count == len(observed[0].rounds) == 3
    sessions = [item.obligation_id for item in items if item.kind == bgp.SESSION_ESTABLISHED]
    return clock.seconds, observed[0], result, sessions


def session_findings(result, sessions):
    return [item for item in result.findings if item.obligation_id in sessions]


def test_observe_stops_when_temporal_obligations_have_mixed_licences(monkeypatch):
    stopped, observed, result, sessions = mixed_licence_run(monkeypatch)
    assert stopped == 2
    assert observed.error is None
    assert result.status == "PASS" and result.codes == []
    assert [(item.obligation_id, item.status, item.evidence_basis, item.evidence_scope)
            for item in session_findings(result, sessions)] == [
        (sessions[0], "met", "age_witness", "interval"),
        (sessions[1], "met", "samples", "points"),
    ]


def test_mixed_age_licence_cannot_ignore_a_retained_wrong_as(monkeypatch):
    stopped, observed, result, sessions = mixed_licence_run(monkeypatch, contradict_age=True)
    assert stopped == 3
    assert observed.error == observing.DEADLINE_EXPIRED
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert all(item.status == "failed" for item in session_findings(result, sessions))


def test_mixed_licences_cannot_pass_when_final_round_breaks_the_streak(monkeypatch):
    stopped, observed, result, sessions = mixed_licence_run(monkeypatch, break_final_streak=True)
    assert stopped == 3
    assert observed.error == observing.DEADLINE_EXPIRED
    assert result.status == "FAIL" and result.codes == ["CONVERGENCE_TIMEOUT"]
    assert all(item.status == "failed" for item in session_findings(result, sessions))


def test_categories_decode_their_own_read_even_when_both_normalize_neighbors(monkeypatch):
    intents, reads, calls = [], [], []
    for n, name in enumerate(("left", "right")):
        declared = replace(ios_bgp.BINDING.reads[0], read_id=name + ".summary", command="show " + name)

        def decode(device, values, cell, name=name):
            calls.append((name, tuple(values)))
            return bgp.decode(device, {"bgp.summary": values[name + ".summary"]}, cell)

        category = replace(bgp.CATEGORY, name=name, decode=decode,
                           kinds=tuple(replace(kind, reads=(name + ".summary",)) for kind in bgp.KINDS),
                           omega=relabelled_omega(name, {bgp.NEIGHBOR_CONFIGURED}))
        monkeypatch.setitem(categories.REGISTRY, name, category)
        binding = replace(ios_bgp.BINDING, category=name, reads=(declared,))
        monkeypatch.setitem(bindings.REGISTRY, (name, binding.platform), binding)
        read = ReadInstance.create("ios-01", ios.PLATFORM.platform, name + ".summary", bgp.CELL, {}, declared.command)
        reads.append(read)
        intents.append(replace(ios_neighbor(remote_as=65002 + n), category=name))
    monkeypatch.setattr(bindings, "_READ_REGISTRY", bindings._build_read_registry(bindings.REGISTRY))
    # Each copy derives only its neighbor claim, on its own summary read.
    items = sealed_obligations(intents)
    real = __import__("ansible_collections.converg.verify.plugins.plugin_utils.packs", fromlist=["for_platform"])
    pack = real.for_platform(ios.PLATFORM.platform)
    for category_name in ("left", "right"):
        substitute_parse(monkeypatch, pack.platform, lambda raw, name=category_name: value(remote_as=65002 if name == "left" else 65003), category=category_name)
    pack = SimpleNamespace(name=pack.name, version=pack.version, platform=pack.platform)
    clock = Clock()
    observed, rounds = observing.observe_device("ios-01", pack, [item.to_dict() for item in items],
        lambda *args: "", reads=reads, policy=planning.SamplingPolicy(initial_delay=0),
        now=clock.now, sleep=clock.sleep, utcnow=lambda: "2026-09-23T00:00:00Z")
    assert rounds == 1 and len(observed) == 2
    calls.clear()
    plan = planning.Plan(run_id="collision", observation_started_at=0,
                         sampling_policy=planning.SamplingPolicy(initial_delay=0), devices=["ios-01"], reads=reads, obligations=items,
                         intents=intents, packs={"ios-01": ios.PLATFORM.platform},
                         preservation={"enabled": False, "started_monotonic": None, "excluded": {}})
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [o.to_dict() for o in observed]}])
    assert result.status == "PASS", result
    assert calls == [("left", ("left.summary",)), ("right", ("right.summary",))]


def test_policy_from_plan_does_not_license_default_only_witness():
    plan, fragment, _, _ = inputs(policy=planning.SamplingPolicy(interval=7), values=[value(seconds=20)])
    result = deciding.reconcile(plan, [fragment])
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert all(f.evidence_basis != "age_witness" for f in result.findings)


def test_licence_counts_only_trailing_healthy_rounds():
    _, _, plan, observed = inputs(values=[value(), value("Idle"), value(), value()])
    licence = verdict.licence_for(temporal(plan), FactIndex(plan.reads, [observed], plan.obligations),
                                  plan.sampling_policy)
    assert not licence.licensed
    assert "prove 2" in licence.failures["CONVERGENCE_TIMEOUT"]


@pytest.mark.parametrize("required", [2, 4])
def test_required_count_is_filled_from_sealed_policy(required):
    _, _, plan, _ = inputs(policy=planning.SamplingPolicy(required_samples=required))
    assert next(item for item in plan.obligations if item.kind == bgp.SESSION_ESTABLISHED).required_samples == required
    assert all(item.required_samples is None for item in plan.obligations
               if item.kind not in bgp.CATEGORY.temporal_kinds)


def test_licence_uses_obligation_count():
    _, _, plan, observed = inputs(values=[value(), value(), value()])
    item = replace(temporal(plan), required_samples=4)
    licence = verdict.licence_for(item, FactIndex(plan.reads, [observed], [item]), plan.sampling_policy)
    assert not licence.licensed
    assert "required 4" in licence.failures["CONVERGENCE_TIMEOUT"]


def test_licence_prefers_age_to_a_sufficient_streak():
    _, _, plan, observed = inputs(values=[value(seconds=100)] * 3)
    licence = verdict.licence_for(temporal(plan), FactIndex(plan.reads, [observed], plan.obligations),
                                  plan.sampling_policy)
    assert (licence.basis, licence.scope) == ("age_witness", "interval")


def test_licence_age_requires_a_witness_carrying_read():
    _, _, plan, observed = inputs(values=[value(seconds=100)] * 3)
    read = bgp_read(platform=eos.PLATFORM.platform)
    item = replace(temporal(plan), reads=(read.read,))
    observed = replace(observed, read=read.read, pack="converg.verify.eos")
    licence = verdict.licence_for(item, FactIndex([read], [observed], [item]), plan.sampling_policy)
    assert (licence.basis, licence.scope) == ("samples", "points")


@pytest.mark.parametrize("damage,detail", [("extra", "unsealed read"), ("duplicate", "more than once"),
                                          ("indices", "round indices"), ("timing", "acquisition timing"),
                                          ("error", "error must")])
def test_fragment_read_and_acquisition_rules(damage, detail):
    plan, fragment, _, _ = inputs(values=[value()] * 3)
    obs = fragment["observations"][0]
    if damage == "extra":
        fragment["observations"].append({**deepcopy(obs), "read": "f" * 16})
    elif damage == "duplicate":
        fragment["observations"].append(deepcopy(obs))
    elif damage == "indices":
        obs["rounds"][0]["round"] = 1
    elif damage == "timing":
        obs["rounds"][0]["timing"]["read_started_monotonic"] = -1
    else:
        obs["error"] = 42
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert detail in result.summary


def test_missing_read_fails_only_obligations_that_reference_it(monkeypatch):
    from support.ledger import legacy_writer
    writer = legacy_writer(monkeypatch, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    _, fragment, sealed, _ = inputs(values=[value()] * 3, writer=writer)
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "another", bgp.CELL, {}, "show another")
    # Derivation does not cover reads, so the neighbor claim keeps its sealed identity.
    index = next(number for number, item in enumerate(sealed.obligations) if item.kind == bgp.NEIGHBOR_CONFIGURED)
    item = replace(sealed.obligations[index], reads=(sealed.reads[0].read, extra.read))
    sealed.reads.append(extra)
    sealed.obligations[index] = item
    fragment["plan_digest"] = sealed.digest()
    result = deciding.reconcile({**sealed.to_dict(), "digest": sealed.digest()}, [fragment])
    assert result.codes == ["OBSERVATION_FAILED"]
    assert [f.obligation_id for f in result.findings if f.status == "failed"] == [item.obligation_id]


def test_records_for_needs_every_sealed_read():
    _, fragment, sealed, _ = inputs(values=[value()] * 3)
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "another", bgp.CELL, {}, "show another")
    item = replace(sealed.obligations[0], obligation_id="f" * 16, reads=(sealed.reads[0].read, extra.read))
    observed = [Observation(**record) for record in fragment["observations"]]
    index = FactIndex([*sealed.reads, extra], observed, [*sealed.obligations, item])
    assert index.records_for(item) == ()
    assert index.records_for(sealed.obligations[0]) == tuple(observed)


def test_fragment_rounds_align_across_present_reads():
    _, fragment, sealed, observed = inputs(values=[value()] * 3)
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "another", bgp.CELL, {}, "show another")
    sealed.reads.append(extra)
    fragment["observations"].append(replace(observed, read=extra.read, rounds=observed.rounds[:2]).to_dict())
    fragment["plan_digest"] = sealed.digest()
    result = deciding.reconcile({**sealed.to_dict(), "digest": sealed.digest()}, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "not aligned" in result.summary


def test_decode_failure_is_an_index_entry_with_original_text():
    _, _, plan, observed = inputs(values=[{"local_as": 65001}])
    index = FactIndex(plan.reads, [observed], plan.obligations)
    assert isinstance(index.history(temporal(plan))[0].error, TypeError)
    result = verdict.decide(plan.obligations, index, [], policy=plan.sampling_policy)
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert all(f.code == "INTEGRITY_FAILED" and "no neighbors mapping" in f.detail for f in result.findings)
    assert index.bracket("ios-01", observed.read) == observed.rounds[0].timing


@pytest.mark.parametrize("error_type", [TypeError, RuntimeError])
def test_decode_failure_stays_with_its_cell(monkeypatch, error_type):
    _, _, plan, observed = inputs(values=[value()] * 3)
    error = error_type("broken category decoder")

    def decode(*args):
        raise error

    monkeypatch.setitem(categories.REGISTRY, "broken", replace(bgp.CATEGORY, name="broken", decode=decode))
    broken = [replace(item, category="broken", obligation_id="broken-" + item.obligation_id)
              for item in plan.obligations]
    items = [*plan.obligations, *broken]
    index = FactIndex(plan.reads, [observed], items)
    assert index.history(broken[0])[-1].error is error
    result = verdict.decide(items, index, [], policy=plan.sampling_policy)
    assert all(item.status == "met" for item in result.findings[:len(plan.obligations)])
    assert all(item.code == "INTEGRITY_FAILED" and item.detail == str(error)
               for item in result.findings[len(plan.obligations):])


def test_one_record_holds_all_peers_and_decodes_once_per_round(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs

    tasks = [bgp_task(n, "ios-01", f"10.100.0.{n + 1}", "65002", "65001") for n in range(1, 6)]
    policy = planning.SamplingPolicy(initial_delay=0, interval=1)
    plan = planning.build_plan(tasks, HOSTVARS, sampling_policy=policy, preservation_enabled=False)
    normalized = value()
    normalized["neighbors"] = {f"10.100.0.{n + 1}": deepcopy(normalized["neighbors"]["10.100.0.2"])
                               for n in range(1, 6)}
    calls = []

    def decode(*args):
        calls.append(args)
        return bgp.decode(*args)

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, decode=decode))
    real = packs.for_platform(ios.PLATFORM.platform)
    substitute_parse(monkeypatch, real.platform, lambda *args: normalized)
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    clock = Clock()
    observed, rounds = observing.observe_device("ios-01", pack, [item.to_dict() for item in plan.obligations],
        lambda *args: "", reads=plan.reads, policy=policy, now=clock.now, sleep=clock.sleep)
    assert rounds == 3
    assert len(observed) == 1 and len(observed[0].rounds) == 3
    assert len(plan.obligations) > 5
    assert len(calls) == 3
    calls.clear()
    index = FactIndex(plan.reads, observed, plan.obligations)
    decision = verdict.decide(plan.obligations, index, [], policy=policy)
    assert decision.status == "PASS"
    assert len(calls) == 3
    assert set(observed[0].to_dict()) == {"read", "device", "pack", "pack_version", "rounds", "error"}


@pytest.mark.parametrize("failure", ["read", "deadline"])
def test_partial_round_is_dropped_for_every_read_and_every_obligation_fails(monkeypatch, failure):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs

    _, _, plan, _ = inputs()
    declared = replace(ios_bgp.BINDING.reads[0], read_id="bgp.extra", command="show extra")
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "bgp.extra", bgp.CELL, {}, declared.command)
    plan.reads.append(extra)
    real = packs.for_platform(ios.PLATFORM.platform)
    substitute_parse(monkeypatch, real.platform, lambda *args: value(),
                          reads=(*ios_bgp.BINDING.reads, declared))
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    clock, calls = Clock(), []

    def reader(command, timeout):
        calls.append(command)
        clock.sleep(1)
        if len(calls) == 4:
            if failure == "read":
                raise RuntimeError("connection reset")
            clock.sleep(10)
        return ""

    plan.sampling_policy = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=10)
    observed, rounds = observing.observe_device("ios-01", pack, [o.to_dict() for o in plan.obligations],
        reader, reads=plan.reads, policy=plan.sampling_policy, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: "2026-09-23T00:00:00Z")
    assert calls == [read.command for read in plan.reads] * 2
    assert rounds == 1 and len(observed) == 2
    assert [len(obs.rounds) for obs in observed] == [1, 1]
    assert observed[0].error == observed[1].error
    assert [(obs.rounds[0].timing["read_started_monotonic"],
             obs.rounds[0].timing["read_ended_monotonic"]) for obs in observed] == [(0, 1), (1, 2)]
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [o.to_dict() for o in observed]}])
    expected = "OBSERVATION_FAILED" if failure == "read" else "CONVERGENCE_TIMEOUT"
    assert result.codes == [expected]
    for finding, obligation in zip(result.findings, plan.obligations):
        if failure == "deadline" and obligation.required_samples is None:
            assert finding.status == "met" and finding.evidence_scope == "point"
        else:
            assert finding.code == expected


def test_sealed_skew_controls_both_licence_and_preservation():
    from test_deciding import seal
    from test_preservation import integrated

    _, plan, fragment = integrated(seconds=25)
    plan["sampling_policy"]["clock_skew_bound_seconds"] = 2
    seal(plan)
    fragment["plan_digest"] = plan["digest"]
    result = deciding.reconcile(plan, [fragment])
    finding = result.preservation["findings"][0]
    assert finding["status"] == "HEALTHY_AT_READ" and finding["evidence_scope"] == "point"
    assert finding["evidence"]["age_bounds_seconds"] == [20, 30]
    assert finding["evidence"]["clock_skew_bound_seconds"] == 2
    plan, fragment, _, _ = inputs(policy=planning.SamplingPolicy(clock_skew_bound_seconds=3),
                                 values=[value(seconds=20)])
    result = deciding.reconcile(plan, [fragment])
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_artifact_observation_read_must_be_listed_for_its_device():
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    from test_artifact import a_body

    body = a_body()
    body["reads"] = body["reads"][1:]
    # Isolate observation membership from obligation membership and mandatory proof.
    body["obligations"] = []
    with pytest.raises(artifact.ArtifactError, match="observations.*read is not listed"):
        artifact._validate_body(body)


def test_foreign_device_read_cannot_prove_a_local_obligation():
    _, _, plan, _ = inputs()
    foreign = bgp_read("ios-02")
    item = replace(plan.obligations[0], reads=(foreign.read,))
    observed = record(value(seconds=100), device="ios-02")
    index = FactIndex([foreign], [observed], [item])
    # A group may read from several devices, but no decoded record may claim a device none of
    # its reads came from: the foreign read never becomes local evidence.
    assert index.history(item) and all(entry.family is None for entry in index.history(item))
    result = verdict.decide([item], index, [], policy=plan.sampling_policy)
    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]


def test_preservation_uses_each_categorys_indexed_neighbors(monkeypatch, synthetic_negative_witness):
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation
    from test_preservation import observation

    intents, reads, observed, decoded = [], [], [], []
    for n, name in enumerate(("left", "right")):
        declared = replace(ios_bgp.BINDING.reads[0], read_id=name + ".summary", command="show " + name)

        def decode(device, values, cell, name=name):
            decoded.append((name, tuple(values)))
            return bgp.decode(device, {"bgp.summary": values[name + ".summary"]}, cell)

        category = replace(bgp.CATEGORY, name=name, decode=decode,
                           kinds=tuple(replace(kind, reads=(name + ".summary",)) for kind in bgp.KINDS),
                           omega=relabelled_omega(name, {bgp.NEIGHBOR_CONFIGURED}),
                           preservation=replace(bgp.CATEGORY.preservation, describe=(
                               lambda cell, count, name=name:
                               name + ": " + bgp.CATEGORY.preservation.scope(cell, count))))
        monkeypatch.setitem(categories.REGISTRY, name, category)
        binding = replace(ios_bgp.BINDING, category=name, reads=(declared,))
        monkeypatch.setitem(bindings.REGISTRY, (name, binding.platform), binding)
        read = ReadInstance.create("ios-01", ios.PLATFORM.platform, name + ".summary", bgp.CELL, {}, declared.command)
        reads.append(read)
        intents.append(replace(ios_neighbor(remote_as=65002 + n), category=name))
        source = observation("Established" if n == 0 else "Idle", 100 if n == 0 else 5).to_dict()
        normalized = source["rounds"][0]["value"]
        neighbor = normalized["neighbors"].pop("10.100.0.3")
        normalized["neighbors"][f"10.100.0.{n + 3}"] = neighbor
        normalized["neighbors"].update(value(remote_as=65002 + n)["neighbors"])
        observed.append(record(normalized, read=read, count=1, bracket=timing(30 + 2 * n, 32 + 2 * n)))
    # Each copy derives only its neighbor claim, on its own summary read.
    items = [replace(item, reads=(read.read,)) for item, read in zip(obligations.sealed(intents, 3), reads, strict=True)]
    plan = planning.Plan(run_id="preservation-collision", observation_started_at=0, devices=["ios-01"], reads=reads,
                         obligations=items, intents=intents, packs={"ios-01": ios.PLATFORM.platform}, preservation={
                             "enabled": True, "started_monotonic": 10,
                             "excluded": {"ios-01": ["10.100.0.2"]},
                             "subjects": [items[0].subject.to_dict()]})
    constructed, consumed = [], []
    real_index, real_evaluate, real_decide = deciding.facts.FactIndex, preservation.evaluate, verdict.decide

    def build_index(*args):
        index = real_index(*args)
        constructed.append(index)
        return index

    def evaluate(context, devices, index, obligations, policy):
        consumed.append(index)
        return real_evaluate(context, devices, index, obligations, policy)

    def decide(obligations, index, *args, **kwargs):
        consumed.append(index)
        return real_decide(obligations, index, *args, **kwargs)

    monkeypatch.setattr(deciding.facts, "FactIndex", build_index)
    monkeypatch.setattr(preservation, "evaluate", evaluate)
    monkeypatch.setattr(verdict, "decide", decide)
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [o.to_dict() for o in observed]}])
    assert result.codes == ["PRESERVATION_REFUTED"], result
    assert all(item.status == "met" for item in result.findings)
    assert [(item["category"], item["peer"], item["status"], item["evidence"]["state"],
             item["evidence"]["age"]["seconds"]) for item in result.preservation["findings"]] == [
        ("left", "10.100.0.3", "PRESERVED", "Established", 100),
        ("right", "10.100.0.4", "REFUTED", "Idle", 5),
    ]
    assert decoded == [("left", ("left.summary",)), ("right", ("right.summary",))]
    assert len(constructed) == 1
    assert len(consumed) == 2 and all(index is constructed[0] for index in consumed)


@pytest.mark.parametrize("error_type,reason", [
    (TypeError, "unread_cell"), (ValueError, "no_certified_age_witness"),
    (RuntimeError, None), (KeyError, None), (AttributeError, None),
])
def test_preservation_maps_stored_decode_errors_without_redecoding(monkeypatch, error_type, reason):
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation
    from test_preservation import context, integrated, observation

    _, _, plan, _ = inputs()
    error = error_type("broken preservation decoder")
    calls = []

    def decode(*args):
        calls.append(args)
        raise error

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, decode=decode))
    index = FactIndex(plan.reads, [observation()], plan.obligations)
    assert index.history(plan.obligations[0])[-1].error is error
    if reason is not None:
        result = preservation.evaluate(context(), ["ios-01"], index, plan.obligations, plan.sampling_policy)
        assert len(result["findings"]) == 1
        assert result["findings"][0]["status"] == "UNKNOWN"
        assert result["findings"][0]["exclusion_reason"] == reason
        assert bool(result["cells"]) == (error_type is ValueError)
        preservation.validate_result(result, "PASS", [])
    else:
        with pytest.raises(ValueError, match="broken preservation decoder") as caught:
            preservation.evaluate(context(), ["ios-01"], index, plan.obligations, plan.sampling_policy)
        assert caught.value.__cause__ is error
    assert len(calls) == 1
    result, _, _ = integrated()
    assert result.status == "FAIL" and result.codes[0] == "INTEGRITY_FAILED"
    if reason is None:
        assert "preservation integrity failed" in result.summary


def test_preservation_read_uses_sealed_platform_instead_of_record_pack():
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation
    from test_preservation import context, obligation, observation

    read = bgp_read(platform=eos.PLATFORM.platform)
    item = replace(obligation(), reads=(read.read,))
    observed = replace(observation(), read=read.read)
    index = FactIndex([read], [observed], [item])
    assert index.read_for(item, read.read) == bindings.read_for(read.platform, read.read_id, read.cell)
    result = preservation.evaluate(context(), ["ios-01"], index, [item], planning.SamplingPolicy())
    assert result["findings"][0]["status"] == "HEALTHY_AT_READ"
    assert result["findings"][0]["evidence"]["age_bounds_seconds"] is None
    assert "uncertified basis" in result["findings"][0]["detail"]
    assert index.witness_source(item, 'age').basis == 'eos_epoch'
