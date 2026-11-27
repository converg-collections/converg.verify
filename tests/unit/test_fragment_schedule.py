"""Sealed scheduling bounds and preservation checks must fail independently."""
from copy import deepcopy
from itertools import product

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    deciding,
    engine,
    observing,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from read_fixtures import bgp_read, substitute_parse, timing
from test_deciding import action, decided_run, enforce_action, seal
from test_preservation import context, integrated, obligation, observation

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


@pytest.fixture(autouse=True)
def reset_spool():
    spool.close_run()
    yield
    spool.close_run()


def scheduled():
    _, plan, fragment = integrated("Idle", 5)
    plan["observation_started_at"] = 10
    # The budget is counted from the first read, so round 0 starts on time at 15
    # and the device's reads must start before 15 + 35 = 50, as they did with the
    # 40 second deadline from seal.
    plan["sampling_policy"].update(initial_delay=5, interval=5, deadline=40, acquisition_budget=35)
    seal(plan)
    fragment["plan_digest"] = plan["digest"]
    for number, acquisition in enumerate(fragment["observations"][0]["rounds"]):
        acquisition["timing"] = timing(15 if number == 0 else 16 + 7 * number, 18 + 7 * number)
    assert deciding.reconcile(plan, [fragment]).codes == ["PRESERVATION_REFUTED"]
    return plan, fragment


def test_fragment_timing_schedule_bound_after_change_start():
    plan, fragment = scheduled()
    # A valid preservation window. Only the sealed initial delay can reject it.
    fragment["observations"][0]["rounds"][0]["timing"] = timing(14, 14.5)
    result = deciding.reconcile(plan, [fragment])
    assert result.status == "FAIL" and result.codes[0] == "INTEGRITY_FAILED"
    assert "ios-01 round 0" in result.summary
    assert "sealed schedule" in result.summary


@pytest.mark.parametrize("number,start,end", [(1, 22, 23), (2, 50, 50), (2, 50, 51), (2, 51, 52)])
def test_each_round_respects_previous_end_and_exclusive_deadline(number, start, end):
    plan, fragment = scheduled()
    fragment["observations"][0]["rounds"][number]["timing"] = timing(start, end)
    # Keep within-round order valid so only the intended schedule boundary fails.
    # At (50, 50), BOTH reads start exactly at expiry: a later read must not mask
    # a broken >= comparison by independently starting strictly after expiry.
    fragment["observations"][1]["rounds"][number]["timing"] = timing(end, end)
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert f"ios-01 round {number} read start violates the sealed schedule" in result.summary


def test_schedule_uses_previous_round_end_across_all_device_reads():
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance

    plan, fragment = scheduled()
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "extra", bgp.CELL, {}, "show extra")
    plan["reads"].append(extra.to_dict())
    seal(plan)
    fragment["plan_digest"] = plan["digest"]
    other = deepcopy(fragment["observations"][0])
    other["read"] = extra.read
    other["rounds"][0]["timing"] = timing(18, 20)
    other["rounds"][1]["timing"] = timing(25, 25)
    other["rounds"][2]["timing"] = timing(32, 32)
    fragment["observations"].append(other)
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "ios-01 round 1" in result.summary


def test_preservation_start_after_read_is_integrity_error():
    from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy

    item, obs = obligation(), observation()
    index = FactIndex([bgp_read()], [obs], [item])
    with pytest.raises(ValueError, match="change start.*after.*read"):
        preservation.evaluate({**context(), "started_monotonic": 31}, ["ios-01"],
                              index, [item], SamplingPolicy())


@pytest.mark.parametrize("start,end", [(9, 9.5), (10.5, 11)])
def test_edited_timing_is_refused_by_real_decide_and_enforce(tmp_path, monkeypatch, start, end):
    plan, fragment = scheduled()
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    genuine = spool.read_document(run, "verdict")
    assert genuine["failure_codes"] == ["PRESERVATION_REFUTED"]
    plan_before = spool.read_document(run, "plan")
    name = observing.observation_document_name("ios-01")
    stored = spool.read_document(run, name)
    values = [deepcopy(r["value"]) for r in stored["observations"][0]["rounds"]]
    stored["observations"][0]["rounds"][-1]["timing"] = timing(start, end)
    assert [r["value"] for r in stored["observations"][0]["rounds"]] == values
    spool.close_run()
    (tmp_path / "second").mkdir()
    run = decided_run(tmp_path / "second", monkeypatch, plan_before, [stored])
    result = spool.read_document(run, "verdict")
    assert result["status"] == "FAIL"
    assert result["failure_codes"][0] == "INTEGRITY_FAILED"
    ignored = {"run_id", "digest"}
    assert {k: v for k, v in spool.read_document(run, "plan").items() if k not in ignored} == {
        k: v for k, v in plan_before.items() if k not in ignored}
    with pytest.raises(AnsibleError, match="INTEGRITY_FAILED"):
        action(enforce_action, monkeypatch, args={"mode": "enforce"}).run()


def test_lengthening_final_window_never_strengthens_preservation():
    seen = set()
    grid = (0, 1, 3, 5, 10, 17, 20, 25, 100)
    source = bindings.witness_source(ios.PLATFORM.platform, "bgp.summary", bgp.CELL, "age")
    for state, seconds in product(("Idle", "Established"), grid):
        obs = observation(state, seconds)
        fact = bgp.decode("ios-01", {"bgp.summary": obs.rounds[0].value}, bgp.CELL).records[0]
        for shortest, longest in product(grid, repeat=2):
            if shortest > longest:
                continue
            before, _ = engine.preservation_outcome(bgp.CATEGORY.preservation, source, fact, 1, shortest, longest)
            seen.add(before)
            for start_delta, end_delta in product((0, 1, 5, 30), repeat=2):
                if shortest + start_delta > longest + end_delta:
                    continue
                after, _ = engine.preservation_outcome(
                    bgp.CATEGORY.preservation, source, fact, 1, shortest + start_delta, longest + end_delta)
                if before == "REFUTED":
                    assert after == "REFUTED"
                if before == "UNKNOWN":
                    assert after != "PRESERVED"
    assert {"PRESERVED", "UNKNOWN", "REFUTED", "REESTABLISHED"} <= seen


def test_initial_delay_longer_than_the_deadline_is_refused():
    from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy

    with pytest.raises(observing.ObservationPlanError, match="acquisition_budget"):
        observing.observe_device("ios-01", None, [], lambda *args: "", reads=[],
                                 policy=SamplingPolicy(initial_delay=20, interval=1, deadline=10), started_at=0)


# A device queued past seal plus its deadline now gets its own budget from its
# first read at 9, so it reads twice before 9 + 5 = 14 instead of not at all.
@pytest.mark.parametrize("queued,delay,interval,expected_rounds", [(9, 5, 1, 2),
                                                                  (0, 2, 9, 1), (0, 2, 1, 3)])
def test_capped_sleeps_do_not_create_early_rounds(monkeypatch, queued, delay, interval, expected_rounds):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils.planning import (
        Plan,
        SamplingPolicy,
    )
    from sealed_plans import ios_neighbor, sealed
    from test_fact_index import value
    from test_observing import Clock

    clock = Clock()
    clock.seconds = queued
    policy = SamplingPolicy(initial_delay=delay, interval=interval, deadline=10)
    read = bgp_read()
    substitute_parse(monkeypatch, ios.PLATFORM.platform, lambda *args: value())
    # Sealed after the parser is substituted, so every claim reads the summary alone.
    intents = [ios_neighbor()]
    items = sealed(intents, policy.required_samples)
    pack = SimpleNamespace(name="converg.verify.ios", version="0.1.0", platform=ios.PLATFORM.platform)

    def reader(*args):
        clock.sleep(1)
        return ""

    observed, count = observing.observe_device("ios-01", pack, [item.to_dict() for item in items], reader,
        reads=[read], policy=policy, started_at=0, now=clock.now, sleep=clock.sleep)
    assert count == expected_rounds
    plan = Plan(run_id="capped", observation_started_at=0, devices=["ios-01"], reads=[read],
                obligations=items, intents=intents, packs={"ios-01": ios.PLATFORM.platform}, sampling_policy=policy,
                preservation={"enabled": False, "started_monotonic": None, "excluded": {}})
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [obs.to_dict() for obs in observed]}])
    assert "INTEGRITY_FAILED" not in result.codes
    assert result.status == ("PASS" if count == 3 else "FAIL")
