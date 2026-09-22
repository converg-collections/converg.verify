"""Fixture certification is distinct from synthetic adversarial parser inputs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    age,
    artifact,
    categories,
    observing,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp as bgp_category
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PACK as EOS
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PACK as IOS
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, Observation
from test_observing import Clock

FIXTURES = Path(__file__).parent / "fixtures"
ITEM = Obligation("a" * 16, "ios-01", "bgp.session.established", "10.100.0.2",
                  {"remote_as": 65002}, 3, cell=bgp_category.CELL, category=bgp_category.CATEGORY.name)
POLICY = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=120)


def raw():
    return (FIXTURES / "ios_bgp_summary_established.txt").read_text()


def value():
    return IOS.normalize("bgp_summary", raw())


def run(reader=None, *, policy=POLICY, pack=IOS, items=None):
    clock = Clock()
    calls = []

    def counted(command, timeout):
        calls.append(command)
        return raw() if reader is None else reader(clock)

    records, count = observing.observe_device(
        "ios-01", pack, items or [ITEM.to_dict()], counted, policy=policy,
        now=clock.now, sleep=clock.sleep,
    )
    return records, count, calls, clock


def test_committed_ios_fixture_supplies_a_state_conditioned_witness():
    witness = value()["neighbors"][ITEM.peer]["age"]
    assert witness == {
        "seconds": 117, "semantics": "established_duration", "granularity_seconds": 1,
        "certified": True, "basis": "ios_duration", "transition_epoch": None,
    }
    idle = IOS.normalize("bgp_summary", (FIXTURES / "ios_bgp_summary_idle.txt").read_text())
    assert idle["neighbors"][ITEM.peer]["age"]["semantics"] == "never_established"
    assert idle["neighbors"][ITEM.peer]["age"]["seconds"] is None


def test_one_read_replaces_three_and_records_interval_evidence(tmp_path):
    records, count, calls, clock = run()
    assert len(calls) == count == 1
    assert clock.seconds == 0
    assert records[0].evidence_basis == "age_witness"
    assert records[0].interval_seconds == 5
    assert records[0].clock_skew_bound_seconds == age.CLOCK_SKEW_BOUND_SECONDS
    decision = verdict.decide([ITEM], records, [])
    assert decision.status == "PASS"
    assert decision.findings[0].evidence_basis == "age_witness"
    assert decision.findings[0].evidence_scope == "interval"
    written = artifact.write(tmp_path, "age-test", decision, {
        "intent": [], "obligations": [ITEM.to_dict()],
        "observations": [r.to_dict() for r in records],
    }, {})
    persisted = json.loads(written.path.read_text())
    assert persisted["findings"][0]["evidence_scope"] == "interval"
    assert persisted["observations"][0]["read_timing"]["device_time"] is None


@pytest.mark.parametrize("seconds,accepted", [(15, False), (16, False), (17, False), (18, True)])
def test_granularity_and_twice_skew_are_subtracted(seconds, accepted):
    observed = value()
    observed["neighbors"][ITEM.peer]["age"]["seconds"] = seconds
    assert verdict.age_satisfies(ITEM, observed, 5) is accepted


@pytest.mark.parametrize("rendering", ["00:00:01", "never", "bad", "1d02h", "1w2d", "1y3w"])
def test_unavailable_short_or_uncertified_age_uses_three_samples(rendering):
    # These replacements are synthetic robustness inputs, never certification fixtures.
    records, count, calls, clock = run(lambda clock: raw().replace("00:01:57", rendering))
    assert len(calls) == count == 3
    assert clock.seconds == 10
    assert records[0].evidence_basis == "samples"
    decision = verdict.decide([ITEM], records, [])
    assert decision.status == "PASS"
    assert decision.findings[0].evidence_basis == "samples"
    assert decision.findings[0].evidence_scope == "points"


@pytest.mark.parametrize("rendering,seconds,grain", [
    ("1d02h", 93600, 3600), ("1w2d", 777600, 86400), ("1y3w", 33350400, 604800),
])
def test_coarse_unit_arithmetic_is_never_certification(rendering, seconds, grain):
    parsed = age.ios_age(rendering, "Established")
    assert parsed["seconds"] == seconds
    assert parsed["granularity_seconds"] == grain
    assert parsed["certified"] is False


@pytest.mark.parametrize("rendering", ["24:00:00", "00:60:00", "00:00:60", "1:02:03",
                                        "1d24h", "1w7d", "1y99w", "2h", "1.2d", "-1"])
def test_invalid_or_unknown_renderings_have_no_age(rendering):
    parsed = age.ios_age(rendering, "Established")
    assert parsed["seconds"] is None
    assert parsed["certified"] is False


def test_active_duration_does_not_witness_established():
    text = raw()
    lines = text.splitlines()
    row = next(line for line in lines if line.startswith(ITEM.peer))
    blocked = text.replace(row, row.rsplit("0", 1)[0] + "Active")
    blocked = blocked.replace("00:01:57", "00:04:33")
    observed = IOS.normalize("bgp_summary", blocked)
    peer = observed["neighbors"][ITEM.peer]
    assert peer["age"]["seconds"] == 273
    assert peer["age"]["semantics"] == "since_last_established"
    assert peer["age"]["certified"] is False
    assert not verdict.age_satisfies(ITEM, observed, 5)
    records, _, calls, _ = run(lambda clock: blocked, policy=planning.SamplingPolicy(
        initial_delay=0, interval=5, deadline=15))
    assert len(calls) == 3
    assert verdict.decide([ITEM], records, []).status == "FAIL"


def test_eos_epoch_has_no_controller_clock_age():
    text = (FIXTURES / "eos_bgp_summary_established.json").read_text()
    observed = EOS.normalize("bgp_summary", text)
    peer = observed["neighbors"]["10.100.0.1"]
    assert peer["age"]["transition_epoch"] == 1789589180.540305
    assert peer["age"]["seconds"] is None
    assert peer["age"]["certified"] is False
    assert peer["age"]["basis"] == "eos_epoch_without_clock"
    item = {**ITEM.to_dict(), "peer": "10.100.0.1", "expected": {"remote_as": 65001}}
    records, count, calls, _ = run(lambda clock: text, pack=EOS, items=[item])
    assert len(calls) == count == 3
    assert records[0].evidence_basis == "samples"
    assert records[0].read_timing["device_time"] is None


@pytest.mark.parametrize("field,bad", [
    ("certified", False), ("certified", 1), ("semantics", "since_last_established"),
    ("basis", "eos_epoch_without_clock"), ("granularity_seconds", 0), ("granularity_seconds", True),
    ("seconds", None), ("seconds", True), ("seconds", float("nan")),
    ("seconds", float("inf")), ("seconds", -1), ("seconds", 86400),
])
def test_verdict_rechecks_age_guards(field, bad):
    records, _, _, _ = run()
    data = records[0].to_dict()
    for value in [data["value"], *data["sample_values"]]:
        value["neighbors"][ITEM.peer]["age"][field] = bad
    result = verdict.decide([ITEM], [Observation(**data)], [])
    assert result.status == "FAIL"


@pytest.mark.parametrize("field,bad", [
    ("clock_skew_bound_seconds", 0), ("clock_skew_bound_seconds", float("nan")),
    ("clock_skew_bound_seconds", True), ("interval_seconds", None),
    ("interval_seconds", float("inf")), ("interval_seconds", -1),
    ("evidence_basis", "unknown"), ("read_timing", {}), ("sample_timings", []),
])
def test_verdict_rechecks_witness_context(field, bad):
    records, _, _, _ = run()
    data = records[0].to_dict()
    data[field] = bad
    assert verdict.decide([ITEM], [Observation(**data)], []).status == "FAIL"


def test_one_peer_witness_does_not_cover_another_peer():
    second = {**ITEM.to_dict(), "obligation_id": "b" * 16, "peer": "10.100.0.3"}
    records, _, calls, _ = run(items=[ITEM.to_dict(), second], policy=planning.SamplingPolicy(
        initial_delay=0, interval=5, deadline=15))
    assert len(calls) == 3
    assert verdict.decide([ITEM, Obligation(**second)], records, []).status == "FAIL"


def test_wrong_remote_as_cannot_use_age():
    records, count, calls, _ = run(lambda clock: raw().replace("65002", "65999"),
                                  policy=planning.SamplingPolicy(
                                      initial_delay=0, interval=5, deadline=15))
    assert count == 0
    assert len(calls) == 3
    assert verdict.decide([ITEM], records, []).status == "FAIL"


def test_age_read_completed_after_deadline_does_not_count():
    def late(clock):
        clock.sleep(121)
        return raw()
    records, count, calls, _ = run(late)
    assert len(calls) == 1
    assert count == 0
    assert records[0].sample_values == ()
    assert verdict.decide([ITEM], records, []).codes == ["CONVERGENCE_TIMEOUT"]


def test_admin_state_is_not_licensed_by_established_partition_timer():
    item = Obligation(**{**ITEM.to_dict(), "kind": "bgp.session.admin_down"})
    observed = value()
    observed["neighbors"][ITEM.peer].update(state="Idle (Admin)", prefixes=None)
    assert not verdict.age_satisfies(item, observed, 5)


def test_policy_target_uses_all_required_intervals():
    # An 18-second age covers a three-interval target, but not four intervals.
    records, count, calls, _ = run(lambda clock: raw().replace("00:01:57", "00:00:18"),
                                  policy=planning.SamplingPolicy(
                                      initial_delay=0, interval=5, required_samples=4))
    assert len(calls) == count == 4
    assert records[0].stability_target_seconds == 20
    assert records[0].evidence_basis == "samples"


def test_licensed_duration_itself_requires_established_state():
    data = value()
    peer = data["neighbors"][ITEM.peer]
    peer["state"], peer["prefixes"] = "Idle", None
    fact = bgp_category.decode("ios-01", data).records[0]
    assert bgp_category.witness_bounds(fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


def test_age_acceptance_requires_full_obligation_predicate():
    observed = value()
    observed["neighbors"][ITEM.peer]["remote_as"] = 65999
    assert not verdict.age_satisfies(ITEM, observed, 5)


@pytest.mark.parametrize("required", [None, True, 0, -1, 1.5])
def test_age_requires_a_valid_sample_requirement(required):
    item = Obligation(**{**ITEM.to_dict(), "required_samples": required})
    assert not verdict.age_satisfies(item, value(), 5)


def test_age_label_cannot_replace_a_sample_history():
    records, _, _, _ = run()
    data = records[0].to_dict()
    data["evidence_basis"] = "samples"
    assert verdict.decide([ITEM], [Observation(**data)], []).status == "FAIL"


@pytest.mark.parametrize("change", ["last_value", "missing_value", "timing_count", "last_timing"])
def test_age_witness_must_match_retained_read(change):
    records, _, _, _ = run()
    data = records[0].to_dict()
    if change == "last_value":
        data["sample_values"][-1]["neighbors"][ITEM.peer]["age"]["seconds"] = 18
    elif change == "missing_value":
        data["sample_values"] = []
    elif change == "timing_count":
        data["sample_timings"] *= 2
    else:
        data["sample_timings"][-1]["read_ended_monotonic"] = 1
    assert verdict.decide([ITEM], [Observation(**data)], []).status == "FAIL"


def test_unknown_basis_cannot_use_three_samples():
    records, _, _, _ = run(lambda clock: raw().replace("00:01:57", "unknown"))
    data = records[0].to_dict()
    data["evidence_basis"] = "unknown"
    decision = verdict.decide([ITEM], [Observation(**data)], [])
    assert decision.status == "FAIL"
    assert decision.findings[0].detail == "the stability evidence basis is invalid"


@pytest.mark.parametrize("field", ["interval_seconds", "stability_target_seconds"])
def test_witness_target_is_bound_to_the_sealed_plan(field):
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_deciding import seal

    records, count, _, _ = run()
    plan = seal({
        "coverage": [], "run_id": "age-test", "devices": ["ios-01"], "packs": {"ios-01": IOS.platform},
        "obligations": [ITEM.to_dict()], "intents": [], "problems": [],
        "sampling_policy": POLICY.to_dict(),
        "preservation": {"enabled": False, "started_monotonic": None, "excluded": {}},
    })
    data = records[0].to_dict()
    fragment = {"device": "ios-01", "plan_digest": plan["digest"],
                "samples": count, "observations": [data]}
    assert deciding.reconcile(plan, [fragment]).status == "PASS"
    data[field] = 0
    decision = deciding.reconcile(plan, [fragment])
    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


@pytest.mark.parametrize("location,field,bad", [
    ("age", "basis", "not_a_clock"), ("age", "semantics", "not_a_semantic"),
    ("age", "certified", 1), ("age", "seconds", float("inf")),
    ("age", "secret", "password"), ("observation", "interval_seconds", True),
    ("observation", "evidence_basis", "unknown"), ("observation", "secret", "password"),
])
def test_artifact_rejects_invalid_age_or_evidence_fields(location, field, bad):
    records, _, _, _ = run()
    data = records[0].to_dict()
    target = data["value"]["neighbors"][ITEM.peer]["age"] if location == "age" else data
    target[field] = bad
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_observation(data, 0)


def test_artifact_rejects_samples_labeled_as_an_interval():
    from dataclasses import replace

    records, _, _, _ = run(lambda clock: raw().replace("00:01:57", "unknown"))
    decision = verdict.decide([ITEM], records, [])
    changed = replace(decision, findings=[replace(decision.findings[0], evidence_scope="interval")])
    with pytest.raises(artifact.ArtifactError, match="evidence basis or scope"):
        artifact._validate_decision(changed)


def test_age_does_not_license_configuration_continuity():
    item = Obligation(**{**ITEM.to_dict(), "kind": "bgp.neighbor.configured"})
    assert not verdict.age_satisfies(item, value(), 5)


def test_boolean_age_is_not_a_licensed_interval():
    data = value()
    data["neighbors"][ITEM.peer]["age"]["seconds"] = True
    fact = bgp_category.decode("ios-01", data).records[0]
    assert bgp_category.witness_bounds(fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


def test_measured_read_counts_with_and_without_age():
    from types import SimpleNamespace

    results = {}
    for pack, peer, remote_as, filename in (
        (IOS, ITEM.peer, 65002, "ios_bgp_summary_established.txt"),
        (EOS, "10.100.0.1", 65001, "eos_bgp_summary_established.json"),
    ):
        text = (FIXTURES / filename).read_text()
        item = {**ITEM.to_dict(), "peer": peer, "expected": {"remote_as": remote_as}}

        def normalize_without_age(read_id, raw_text, pack=pack):
            normalized = pack.normalize(read_id, raw_text)
            for neighbor in normalized["neighbors"].values():
                neighbor.pop("age")
            return normalized

        baseline = SimpleNamespace(name=pack.name, version=pack.version,
                                   normalize=normalize_without_age, plan_reads=pack.plan_reads)
        before, _, calls_before, clock_before = run(lambda clock, text=text: text, pack=baseline, items=[item])
        after, _, calls_after, clock_after = run(lambda clock, text=text: text, pack=pack, items=[item])
        assert verdict.decide([Obligation(**item)], before, []).status == "PASS"
        assert verdict.decide([Obligation(**item)], after, []).status == "PASS"
        results[pack.platform] = (len(calls_before), len(calls_after),
                                  clock_before.seconds, clock_after.seconds)
    assert results == {
        "cisco.ios.ios": (3, 1, 10, 0),
        "arista.eos.eos": (3, 3, 10, 10),
    }
    print(results)


def test_invalid_matching_brackets_cannot_license_age():
    records, _, _, _ = run()
    data = records[0].to_dict()
    data["read_timing"] = {}
    data["sample_timings"] = [{}]
    assert verdict.decide([ITEM], [Observation(**data)], []).status == "FAIL"


@pytest.mark.parametrize("epoch", [None, True, -1, "1789589180", float("inf"), float("nan")])
def test_eos_invalid_epochs_stay_unknown(epoch):
    result = age.eos_age(epoch, "Established")
    assert result["transition_epoch"] is None
    assert result["seconds"] is None
    assert result["certified"] is False


def test_missing_age_cannot_license_an_interval():
    data = value()
    data["neighbors"][ITEM.peer].pop("age")
    fact = bgp_category.decode("ios-01", data).records[0]
    assert bgp_category.witness_bounds(fact, age.CLOCK_SKEW_BOUND_SECONDS) is None


@pytest.mark.parametrize("target", [None, True, -1, float("nan"), float("inf")])
def test_invalid_target_cannot_license_age(target):
    records, _, _, _ = run()
    data = records[0].to_dict()
    data["stability_target_seconds"] = target
    assert verdict.decide([ITEM], [Observation(**data)], []).status == "FAIL"


@pytest.mark.parametrize("policy", [None, {}, {"interval": 5}, {**POLICY.to_dict(), "interval": True}])
def test_age_requires_a_complete_sealed_policy(policy):
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_deciding import seal

    records, count, _, _ = run()
    plan = seal({
        "coverage": [], "run_id": "age-test", "devices": ["ios-01"], "packs": {"ios-01": IOS.platform},
        "obligations": [ITEM.to_dict()], "intents": [], "problems": [],
        "sampling_policy": policy,
    })
    fragment = {"device": "ios-01", "plan_digest": plan["digest"],
                "samples": count, "observations": [records[0].to_dict()]}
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
    records, count, _, _ = run(policy=policy)
    assert records[0].interval_seconds == 7
    plan = seal({
        "coverage": [], "run_id": "age-test", "devices": ["ios-01"], "packs": {"ios-01": IOS.platform},
        "obligations": [ITEM.to_dict()], "intents": [], "problems": [],
        "preservation": {"enabled": False, "started_monotonic": None, "excluded": {}},
        "sampling_policy": policy.to_dict(),
    })
    fragment = {"device": "ios-01", "plan_digest": plan["digest"],
                "samples": count, "observations": [records[0].to_dict()]}
    result = deciding.reconcile(plan, [fragment])
    assert result.status == "PASS", result.problems


def test_a_temporal_row_without_an_interval_ceiling_cannot_use_an_age_witness(monkeypatch):
    """No category may license an interval from a row that does not carry one.

    Nothing shipped reaches this today. The only samples-temporal kind is
    administrative shutdown, whose fact is never Established, so the health check
    refuses it first. The clause still has to hold for the next category that
    declares a samples row, which is why it is here rather than assumed.
    """
    from dataclasses import replace

    assert verdict.age_satisfies(ITEM, value(), 5)

    def weakened(obligation):
        return tuple(
            replace(row, ceiling="points", witness=None) if row.temporal != "point" else row
            for row in bgp_category.rows_for(obligation)
        )

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp_category.CATEGORY, rows=weakened))
    assert not verdict.age_satisfies(ITEM, value(), 5)
