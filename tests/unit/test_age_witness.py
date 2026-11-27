"""Fixture certification is distinct from synthetic adversarial parser inputs."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    age,
    artifact,
    bindings,
    categories,
    engine,
    obligations,
    observing,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp as bgp_category
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PACK as EOS
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PACK as IOS
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, Observation
from ios_proof import complete_summary_proof
from read_fixtures import bgp_read, decide_observations, index_for, record, substitute_parse
from sealed_plans import neighbor_body
from support.ledger import anchor_run
from test_observing import Clock

FIXTURES = Path(__file__).parent / "fixtures"
ITEM = Obligation("a" * 16, "ios-01", "bgp.session.established", "10.100.0.2",
                  {"remote_as": 65002}, 3, cell=bgp_category.CELL, category=bgp_category.CATEGORY.name, reads=(bgp_read().read,))
POLICY = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=120)



def raw():
    return (FIXTURES / "ios_bgp_summary_established.txt").read_text()


def value():
    return bindings.normalize(IOS.platform, "bgp.summary", raw())


def run(reader=None, *, policy=POLICY, pack=IOS, items=None):
    clock = Clock()
    calls = []

    def counted(command, timeout):
        calls.append(command)
        return raw() if reader is None else reader(clock)

    records, count = observing.observe_device(
        "ios-01", pack, [{**item, "reads": [bgp_read("ios-01", pack.platform).read],
                        "required_samples": policy.required_samples if item.get("required_samples") is not None else None}
                       for item in (items or [ITEM.to_dict()])], counted, reads=[bgp_read("ios-01", pack.platform)], policy=policy,
        now=clock.now, sleep=clock.sleep,
    )
    return records, count, calls, clock


def test_committed_ios_fixture_supplies_a_state_conditioned_witness():
    witness = value()["neighbors"][ITEM.peer]["age"]
    assert witness == {
        "seconds": 117, "semantics": "established_duration", "granularity_seconds": 1,
        "certified": True, "basis": "ios_duration", "transition_epoch": None,
    }
    idle = bindings.normalize(IOS.platform, "bgp.summary", (FIXTURES / "ios_bgp_summary_idle.txt").read_text())
    assert idle["neighbors"][ITEM.peer]["age"]["semantics"] == "never_established"
    assert idle["neighbors"][ITEM.peer]["age"]["seconds"] is None


def test_one_read_replaces_three_and_records_interval_evidence(tmp_path):
    records, count, calls, clock = run()
    assert len(calls) == count == 1
    assert clock.seconds == 0
    _item, _detail_read, detail = complete_summary_proof(ITEM, records[0])
    records = [*records, detail]
    body, item = neighbor_body(records)
    decision = decide_observations([item], records, [])
    assert decision.status == "PASS"
    assert decision.findings[0].evidence_basis == "age_witness"
    assert decision.findings[0].evidence_scope == "interval"
    written = artifact.write(tmp_path, "age-test", decision, body, {})
    persisted = json.loads(written.path.read_text())
    assert persisted["findings"][0]["evidence_scope"] == "interval"
    assert "device_time" not in persisted["observations"][0]["rounds"][0]["timing"]


@pytest.mark.parametrize("seconds,accepted", [(15, False), (16, False), (17, False), (18, True)])
def test_granularity_and_twice_skew_are_subtracted(seconds, accepted):
    observed = value()
    observed["neighbors"][ITEM.peer]["age"]["seconds"] = seconds
    assert licensed_age(ITEM, observed, 5) is accepted


@pytest.mark.parametrize("rendering", ["00:00:01", "never", "bad", "7d00h", "1w2d", "1y3w"])
def test_unavailable_short_or_uncertified_age_uses_three_samples(rendering):
    # These replacements are synthetic robustness inputs, never certification fixtures.
    records, count, calls, clock = run(lambda clock: raw().replace("00:01:57", rendering))
    assert len(calls) == count == 3
    assert clock.seconds == 10
    decision = decide_observations([ITEM], records, [])
    assert decision.status == "PASS"
    assert decision.findings[0].evidence_basis == "samples"
    assert decision.findings[0].evidence_scope == "points"


@pytest.mark.parametrize("rendering,seconds,grain", [
    ("1w2d", 777600, 86400), ("1y3w", 33350400, 604800),
])
def test_week_and_year_unit_arithmetic_is_never_certification(rendering, seconds, grain):
    parsed = ios_bgp._age(rendering, "Established")
    assert parsed["seconds"] == seconds
    assert parsed["granularity_seconds"] == grain
    assert parsed["certified"] is False


@pytest.mark.parametrize("rendering", ["24:00:00", "00:60:00", "00:00:60", "1:02:03",
                                        "1d24h", "1w7d", "1y99w", "2h", "1.2d", "-1"])
def test_invalid_or_unknown_renderings_have_no_age(rendering):
    parsed = ios_bgp._age(rendering, "Established")
    assert parsed["seconds"] is None
    assert parsed["certified"] is False


def test_active_duration_does_not_witness_established():
    text = raw()
    lines = text.splitlines()
    row = next(line for line in lines if line.startswith(ITEM.peer))
    blocked = text.replace(row, row.rsplit("0", 1)[0] + "Active")
    blocked = blocked.replace("00:01:57", "00:04:33")
    observed = bindings.normalize(IOS.platform, "bgp.summary", blocked)
    peer = observed["neighbors"][ITEM.peer]
    assert peer["age"]["seconds"] == 273
    assert peer["age"]["semantics"] == "since_last_established"
    assert peer["age"]["certified"] is False
    assert not licensed_age(ITEM, observed, 5)
    records, _, calls, _ = run(lambda clock: blocked, policy=planning.SamplingPolicy(
        initial_delay=0, interval=5, deadline=15))
    assert len(calls) == 3
    assert decide_observations([ITEM], records, []).status == "FAIL"


def test_eos_epoch_has_no_controller_clock_age():
    text = (FIXTURES / "eos_bgp_summary_established.json").read_text()
    observed = bindings.normalize(EOS.platform, "bgp.summary", text)
    peer = observed["neighbors"]["10.100.0.1"]
    assert peer["age"]["transition_epoch"] == 1789589180.540305
    assert peer["age"]["seconds"] is None
    assert peer["age"]["certified"] is False
    assert peer["age"]["basis"] == "eos_epoch"
    item = {**ITEM.to_dict(), "peer": "10.100.0.1", "expected": {"remote_as": 65001}}
    records, count, calls, _ = run(lambda clock: text, pack=EOS, items=[item])
    assert len(calls) == count == 3
    assert "device_time" not in records[0].rounds[-1].timing
    from test_device_clock import eos_run
    result = eos_run(shutdown=False)[3]
    evidence = result.preservation['findings'][0]['evidence']
    assert evidence['age']['seconds'] == pytest.approx(11892.382253131866)
    assert evidence['anchor']['read_id'] == 'platform.clock'
    assert 'controller_offset_seconds' not in evidence['age']


@pytest.mark.parametrize("field,bad", [
    ("certified", False), ("certified", 1), ("semantics", "since_last_established"),
    ("basis", "eos_epoch"), ("granularity_seconds", 0), ("granularity_seconds", True),
    ("seconds", None), ("seconds", True), ("seconds", float("nan")),
    ("seconds", float("inf")), ("seconds", -1), ("seconds", 86400),
])
def test_verdict_rechecks_age_guards(field, bad):
    records, _, _, _ = run()
    data = records[0].to_dict()
    for value in [acquisition["value"] for acquisition in data["rounds"]]:
        value["neighbors"][ITEM.peer]["age"][field] = bad
    result = decide_observations([ITEM], [Observation(**data)], [])
    assert result.status == "FAIL"


@pytest.mark.parametrize("field,bad", [
    ("clock_skew_bound_seconds", 0), ("clock_skew_bound_seconds", float("nan")),
    ("clock_skew_bound_seconds", True), ("interval", None),
    ("interval", float("inf")), ("interval", -1),
])
def test_verdict_rechecks_witness_context(field, bad):
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_fact_index import inputs
    from test_fact_index import value as fact_value
    policy = replace(POLICY, **{field: bad})
    plan, fragment, _, _ = inputs(policy=policy, values=[fact_value(seconds=20)])
    assert deciding.reconcile(plan, [fragment]).status == "FAIL"


def test_one_peer_witness_does_not_cover_another_peer():
    second = {**ITEM.to_dict(), "obligation_id": "b" * 16, "peer": "10.100.0.3"}
    records, _, calls, _ = run(items=[ITEM.to_dict(), second], policy=planning.SamplingPolicy(
        initial_delay=0, interval=5, deadline=15))
    assert len(calls) == 3
    assert decide_observations([ITEM, Obligation(**second)], records, []).status == "FAIL"


def test_wrong_remote_as_cannot_use_age():
    records, count, calls, _ = run(lambda clock: raw().replace("65002", "65999"),
                                  policy=planning.SamplingPolicy(
                                      initial_delay=0, interval=5, deadline=15))
    assert count == 3
    assert len(calls) == 3
    assert decide_observations([ITEM], records, []).status == "FAIL"


def test_age_read_completed_after_deadline_does_not_count():
    def late(clock):
        clock.sleep(121)
        return raw()
    records, count, calls, _ = run(late)
    assert len(calls) == 1
    assert count == 0
    assert records[0].rounds == ()
    assert decide_observations([ITEM], records, []).codes == ["CONVERGENCE_TIMEOUT"]


def test_admin_state_is_not_licensed_by_established_partition_timer():
    item = Obligation(**{**ITEM.to_dict(), "kind": "bgp.session.admin_down"})
    observed = value()
    observed["neighbors"][ITEM.peer].update(state="Idle (Admin)", prefixes=None)
    assert not licensed_age(item, observed, 5)


def test_policy_target_uses_all_required_intervals():
    # An 18-second age covers a three-interval target, but not four intervals.
    records, count, calls, _ = run(lambda clock: raw().replace("00:01:57", "00:00:18"),
                                  policy=planning.SamplingPolicy(
                                      initial_delay=0, interval=5, required_samples=4))
    assert len(calls) == count == 4
    item = Obligation(**{**ITEM.to_dict(), "required_samples": 4})
    assert decide_observations([item], records, [], policy=planning.SamplingPolicy(required_samples=4)).findings[0].evidence_basis == "samples"


def test_licensed_duration_itself_requires_established_state():
    data = value()
    peer = data["neighbors"][ITEM.peer]
    peer["state"], peer["prefixes"] = "Idle", None
    fact = bgp_category.decode("ios-01", {"bgp.summary": data}).records[0]
    assert engine.witness_bounds(ios_bgp.AGE, fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


def test_age_acceptance_requires_full_obligation_predicate():
    from read_fixtures import timing

    observed = value()
    observed["neighbors"][ITEM.peer]["remote_as"] = 65999
    # The final bracket extends past the witness interval's right endpoint.
    # Only the final predicate check can reject this wrong AS for age licensing.
    bound, index = index_for([ITEM], [record(observed, count=1, bracket=timing(10, 11))])
    assert verdict.licence_for(bound[0], index, POLICY).basis != "age_witness"


@pytest.mark.parametrize("required", [None, True, 0, -1, 1.5])
def test_age_requires_a_valid_sample_requirement(required):
    item = Obligation(**{**ITEM.to_dict(), "required_samples": required})
    assert not licensed_age(item, value(), 5)


@pytest.mark.parametrize("location,field,bad", [
    ("age", "basis", "not_a_clock"), ("age", "semantics", "not_a_semantic"),
    ("age", "certified", 1), ("age", "seconds", float("inf")),
    ("age", "secret", "password"), ("observation", "interval_seconds", True),
    ("observation", "evidence_basis", "unknown"), ("observation", "secret", "password"),
])
def test_artifact_rejects_invalid_age_or_evidence_fields(location, field, bad):
    records, _, _, _ = run()
    data = records[0].to_dict()
    target = data["rounds"][0]["value"]["neighbors"][ITEM.peer]["age"] if location == "age" else data
    target[field] = bad
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_observation(data, 0, {("ios-01", bgp_read().read): ios_bgp.BINDING.reads[0]})


def test_artifact_rejects_samples_labeled_as_an_interval():
    from dataclasses import replace

    records, _, _, _ = run(lambda clock: raw().replace("00:01:57", "unknown"))
    decision = decide_observations([ITEM], records, [])
    changed = replace(decision, findings=[replace(decision.findings[0], evidence_scope="interval")])
    with pytest.raises(artifact.ArtifactError, match="evidence basis or scope"):
        artifact._validate_decision(changed)
    accepted = replace(decision, findings=[replace(decision.findings[0],
                        evidence_basis="record_age", evidence_scope="interval")])
    artifact._validate_decision(accepted)


def test_age_does_not_license_configuration_continuity():
    item = Obligation(**{**ITEM.to_dict(), "kind": "bgp.neighbor.configured"})
    assert not licensed_age(item, value(), 5)


def test_boolean_age_is_not_a_licensed_interval():
    data = value()
    data["neighbors"][ITEM.peer]["age"]["seconds"] = True
    fact = bgp_category.decode("ios-01", {"bgp.summary": data}).records[0]
    assert engine.witness_bounds(ios_bgp.AGE, fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


def test_measured_read_counts_with_and_without_age(monkeypatch):
    from types import SimpleNamespace

    results = {}
    for pack, peer, remote_as, filename in (
        (IOS, ITEM.peer, 65002, "ios_bgp_summary_established.txt"),
        (EOS, "10.100.0.1", 65001, "eos_bgp_summary_established.json"),
    ):
        text = (FIXTURES / filename).read_text()
        item = {**ITEM.to_dict(), "peer": peer, "expected": {"remote_as": remote_as},
                "reads": [bgp_read("ios-01", pack.platform).read]}

        original_parse = bindings.declared_read(pack.platform, "bgp.summary").parse

        def parse_without_age(raw_text, parse=original_parse):
            normalized = parse(raw_text)
            for neighbor in normalized["neighbors"].values():
                neighbor.pop("age")
            return normalized

        with monkeypatch.context() as baseline_patch:
            substitute_parse(baseline_patch, pack.platform, parse_without_age)
            baseline = SimpleNamespace(name=pack.name, version=pack.version, platform=pack.platform)
            before, _, calls_before, clock_before = run(lambda clock, text=text: text, pack=baseline, items=[item])
        after, _, calls_after, clock_after = run(lambda clock, text=text: text, pack=pack, items=[item])
        assert decide_observations([Obligation(**item)], before, []).status == "PASS"
        assert decide_observations([Obligation(**item)], after, []).status == "PASS"
        results[pack.platform] = (len(calls_before), len(calls_after),
                                  clock_before.seconds, clock_after.seconds)
    assert results == {
        "cisco.ios.ios": (3, 1, 10, 0),
        "arista.eos.eos": (3, 3, 10, 10),
    }
    print(results)


def test_invalid_matching_brackets_cannot_license_age():
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_fact_index import inputs
    from test_fact_index import value as fact_value
    plan, fragment, _, _ = inputs(values=[fact_value(seconds=100)])
    fragment["observations"][0]["rounds"][0]["timing"] = {}
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "acquisition timing" in result.summary


@pytest.mark.parametrize("epoch", [None, True, -1, "1789589180", float("inf"), float("nan")])
def test_eos_invalid_epochs_stay_unknown(epoch):
    result = age.eos_age(epoch, "Established")
    assert result["transition_epoch"] is None
    assert result["seconds"] is None
    assert result["certified"] is False


def test_missing_age_cannot_license_an_interval():
    data = value()
    data["neighbors"][ITEM.peer].pop("age")
    fact = bgp_category.decode("ios-01", {"bgp.summary": data}).records[0]
    assert engine.witness_bounds(ios_bgp.AGE, fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


@pytest.mark.parametrize("policy", [None, {}, {"interval": 5}, {**POLICY.to_dict(), "interval": True}])
def test_age_requires_a_complete_sealed_policy(policy):
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_deciding import seal

    records, _, _, _ = run()
    plan = seal({
        "coverage": [], "run_id": "age-test", "observation_started_at": 0, "devices": ["ios-01"], "packs": {"ios-01": IOS.platform},
        "reads": [bgp_read().to_dict()],
        "obligations": [replace(ITEM, rows=bgp.rows_for(ITEM)).to_dict()], "intents": [], "problems": [],
        "sampling_policy": policy,
    })
    fragment = {"device": "ios-01", "plan_digest": plan["digest"],
                "observations": [records[0].to_dict()]}
    result = deciding.reconcile(plan, [fragment])
    assert result.status == "FAIL"
    assert "INTEGRITY_FAILED" in result.codes
    # The plan must be refused for its policy, not for some other integrity problem.
    assert any("no valid sealed policy" in detail for _, detail in result.problems)


def test_a_sealed_nondefault_policy_is_what_the_observation_must_match():
    """Reconcile compares an observation to the plan's own policy, not to the defaults.

    A run that seals a non-default interval must still reconcile. If the comparison
    silently used the built-in defaults, a sealed policy could be ignored and an
    observation taken under different timing rules would still be accepted.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_deciding import seal

    policy = planning.SamplingPolicy(initial_delay=0, interval=7, deadline=120)
    assert policy.interval != planning.SamplingPolicy().interval
    records, _, _, _ = run(policy=policy)
    _item, _detail_read, detail = complete_summary_proof(ITEM, records[0])
    records = [*records, detail]
    body, _session = neighbor_body(records, policy.required_samples)
    plan = seal({
        "coverage": [], "run_id": "age-test", "observation_started_at": 0, "devices": ["ios-01"], "packs": {"ios-01": IOS.platform},
        "reads": body["reads"], "obligations": body["obligations"], "intents": body["intent"], "problems": [],
        "preservation": {"enabled": False, "started_monotonic": None, "excluded": {}},
        "sampling_policy": policy.to_dict(),
    })
    fragment = {"device": "ios-01", "plan_digest": plan["digest"],
                "observations": [record.to_dict() for record in records]}
    result = deciding.reconcile(plan, [fragment])
    assert result.status == "PASS", result.problems


@pytest.mark.parametrize("keep_witness", [False, True])
def test_a_temporal_row_without_an_interval_ceiling_cannot_use_an_age_witness(monkeypatch, keep_witness):
    """No category may license an interval from a row that does not carry one.

    Nothing shipped reaches this today. The only samples-temporal kind is
    administrative shutdown, whose fact is never Established, so the health check
    refuses it first. The clause still has to hold for the next category that
    declares a samples row, which is why it is here rather than assumed.
    """
    from dataclasses import replace

    assert licensed_age(ITEM, value(), 5)

    def weakened(obligation):
        return tuple(
            replace(row, ceiling="points", witness=row.witness if keep_witness else None) if row.temporal != "point" else row
            for row in bgp_category.rows_for(obligation)
        )

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp_category.CATEGORY, rows=weakened))
    assert not licensed_age(ITEM, value(), 5)


def licensed_age(item, value, interval):
    bound, index = index_for([item], [record(value, count=1)])
    return verdict.licence_for(bound[0], index, planning.SamplingPolicy(interval=interval)).basis == "age_witness"


@pytest.mark.parametrize("field,value", [
    ("obligation_id", "a" * 16), ("value", {}), ("read_timing", {}),
    ("sample_values", []), ("sample_timings", []), ("samples", 3),
    ("evidence_basis", "age_witness"), ("interval_seconds", 0),
    ("stability_target_seconds", 0), ("clock_skew_bound_seconds", 0),
])
def test_observation_refuses_removed_fields(field, value):
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_fact_index import inputs
    from test_fact_index import value as fact_value
    plan, fragment, _, _ = inputs(values=[fact_value(seconds=100)])
    data = fragment["observations"][0]
    data[field] = value
    with pytest.raises(TypeError):
        Observation(**data)
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"


@pytest.mark.parametrize("days", range(1, 7))
@pytest.mark.parametrize("hours", [0, 1, 2, 23])
def test_established_day_hour_age_is_certified(days, hours):
    # Synthetic boundary inputs exercise the rule certified by the real captures.
    parsed = ios_bgp._age(f"{days}d{hours:02}h", "Established")
    assert parsed == {
        "seconds": days * 86400 + hours * 3600, "granularity_seconds": 3600,
        "semantics": "established_duration", "certified": True,
        "basis": "ios_duration", "transition_epoch": None,
    }


@pytest.mark.parametrize("days", [0, 7, 8, 99])
def test_day_hour_age_outside_certified_day_range(days):
    parsed = ios_bgp._age(f"{days}d00h", "Established")
    assert parsed["certified"] is False
    assert parsed["seconds"] == (days * 86400 if days else None)


@pytest.mark.parametrize("state", ["Idle", "Idle (Admin)", "Active", "Connect", "unknown"])
def test_non_established_day_hour_age_is_uncertified(state):
    parsed = ios_bgp._age("1d00h", state)
    assert parsed["seconds"] == 86400
    assert parsed["granularity_seconds"] == 3600
    assert parsed["semantics"] == "since_last_established"
    assert parsed["certified"] is False


def test_committed_ios_day_fixture_supplies_certified_age():
    parsed = bindings.normalize(IOS.platform,
        "bgp.summary", (FIXTURES / "ios_bgp_summary_established_1d.txt").read_text())
    assert parsed["neighbors"]["10.100.255.2"] == {
        "state": "Established", "raw_state": "0", "remote_as": 65002, "prefixes": 0,
        "age": {
            "seconds": 86400, "granularity_seconds": 3600,
            "semantics": "established_duration", "certified": True,
            "basis": "ios_duration", "transition_epoch": None,
        },
    }


@pytest.mark.parametrize("grain,seconds,expected", [
    (1, 0, (-3, 3)), (1, 86399, (86396, 86402)),
    (3600, 86400, (82798, 90002)), (3600, 90000, (86398, 93602)),
    (3600, 601200, (597598, 604802)),
    (3600, 0, None), (3600, 82800, None), (3600, 604800, None),
    (3600, 608400, None), (3600, 86401, None), (3600, 90000.5, None),
    (1, 86400, None), (1, 604800, None),
    (0, 117, None), (2, 117, None), (86400, 86400, None),
    (604800, 604800, None),
])
@pytest.mark.parametrize("skew", [1, 2.5])
def test_witness_bounds_admits_only_certified_grain_range_pairings(grain, seconds, expected, skew):
    from types import SimpleNamespace

    # Bypass ios_age and decode: only witness_bounds can reject these forged ages.
    fact = SimpleNamespace(values={
        "state": "Established", "age": {
            "certified": True, "semantics": "established_duration", "basis": "ios_duration",
            "granularity_seconds": grain, "seconds": seconds,
        },
    })
    if expected is not None:
        expected = (expected[0] - 2 * (skew - 1), expected[1] + 2 * (skew - 1))
    assert engine.witness_bounds(ios_bgp.AGE, fact, skew) == expected


def test_day_capture_preservation_through_real_actions(tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.action import decide, enforce, observe
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_deciding import action

    # Supply a sealed process obligation so the captured peer is outside intent.
    # This isolates the action chain from neighbor-only intake and its exclusions.
    # Only the transport and ActionBase setup are substituted; all proof code runs.
    spool.close_run()
    spool.clear_capture_failure()
    stored = spool.open_run(base_dir=tmp_path / "spool")
    try:
        spool.seal_run(stored)
        started = time.monotonic()
        item = Obligation(
            "a" * 16, "ios-01", bgp_category.PROCESS_PRESENT, "", {"local_as": 65001},
            cell=bgp_category.CELL, category=bgp_category.CATEGORY.name,
            reads=(bgp_read().read,),
        )
        item = replace(item, rows=bgp_category.rows_for(item))
        # No intent derives a process claim alone yet: a bgp intent that derives one also
        # derives claims about a neighbor. This stand-in plays the missing intent, so both
        # decision boundaries derive exactly this claim and compare the sealed plan with it.
        monkeypatch.setattr(obligations, "derive", lambda intents: [item])
        plan = planning.Plan(
            run_id=stored.token, observation_started_at=started,
            devices=["ios-01"], packs={"ios-01": IOS.platform},
            obligations=[item], reads=[bgp_read()], sampling_policy=POLICY,
            preservation={"enabled": True, "started_monotonic": started - 10, "excluded": {}},
        )
        spool.write_document(stored, "plan", {**plan.to_dict(), "digest": plan.digest()})
        text = (FIXTURES / "ios_bgp_summary_established_1d.txt").read_text()
        calls = []

        class CapturedConnection:
            def __init__(self, socket_path):
                assert socket_path == "capture-replay"

            def get(self, command):
                calls.append(command)
                return text

        monkeypatch.setattr(observe, "Connection", CapturedConnection)
        reader = action(observe, monkeypatch)
        reader._task.delegate_to = "ios-01"
        reader._connection = SimpleNamespace(socket_path="capture-replay")
        anchor_run(stored)
        assert reader.run()["converg_rounds"] == 1
        assert calls == ["show bgp ipv4 unicast summary"]
        anchor_run(stored)
        result = action(decide, monkeypatch).run()["converg_result"]
        assert result["status"] == "PASS"
        finding, = result["preservation"]["findings"]
        assert finding["peer"] == "10.100.255.2"
        assert finding["status"] == "PRESERVED"
        assert finding["healthy_at_start"] == "PROVEN"
        assert finding["evidence"]["age_bounds_seconds"] == [82798, 90002]
        assert result["preservation"]["counts"]["preserved"] == 1
        anchor_run(stored)
        assert action(enforce, monkeypatch).run()["converg_status"] == "PASS"
        artifact_path = stored.path / "artifacts" / result["artifact"]["filename"]
        evidence = json.loads(artifact_path.read_text())
        assert evidence["preservation"] == result["preservation"]
        assert evidence["observations"][0]["rounds"][0]["value"]["neighbors"]["10.100.255.2"]["age"] == {
            "seconds": 86400, "granularity_seconds": 3600, "certified": True,
            "semantics": "established_duration", "basis": "ios_duration", "transition_epoch": None,
        }
        print(f"{stored.path}: PASS through observe/decide/enforce, one captured read, "
              "PRESERVED 10.100.255.2")
    finally:
        spool.close_run()
