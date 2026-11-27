"""Each device's acquisition budget starts at its own first read.

The sealed start S still anchors the initial delay, the stability deadline and
the overall horizon. A device read late, behind other devices, gets its own
budget from its first read F and expires at min(S + overall_horizon,
F + acquisition_budget). Reconcile re-derives the same bound from the stored
fragment and keeps every lower bound exactly as it was.
"""
from __future__ import annotations

import json
import math
import multiprocessing
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    HORIZON_EXPIRED,
)
from read_fixtures import bgp_read, substitute_parse, timing
from sealed_plans import ios_neighbor, sealed_reads
from sealed_plans import sealed as sealed_obligations
from test_deciding import action, decided_run, enforce_action
from test_evidence_hardening import temporal
from test_fact_index import value
from test_observing import Clock

PACK = SimpleNamespace(name="converg.verify.ios", version="0.1.0", platform=ios.PLATFORM.platform)


@pytest.fixture(autouse=True)
def reset_spool():
    spool.close_run()
    yield
    spool.close_run()


def policy(**overrides) -> planning.SamplingPolicy:
    """Delay 5, interval 5, deadline 20, so the budget is 15 and the slot is 50."""
    base = {"initial_delay": 5, "interval": 5, "deadline": 20, "read_timeout": 30}
    return planning.SamplingPolicy(**{**base, **overrides})


def observe(monkeypatch, sealed, *, queued=0.0, state="Established", read_seconds=0.0):
    """Observe one device on a fake clock that starts `queued` seconds after S = 0."""
    substitute_parse(monkeypatch, ios.PLATFORM.platform, lambda *args: value(state))
    clock = Clock()
    clock.seconds = queued
    starts = []

    def reader(command, timeout):
        starts.append(clock.seconds)
        clock.sleep(read_seconds)
        return ""

    observed, count = observing.observe_device(
        "ios-01", PACK, [temporal().to_dict()], reader, reads=[bgp_read()], policy=sealed,
        started_at=0, now=clock.now, sleep=clock.sleep)
    return observed, count, starts, clock


def sealed_plan(sealed: planning.SamplingPolicy) -> dict:
    """Seal the IOS neighbor intent. After `observe`, its claims read the summary alone."""
    intents = [ios_neighbor()]
    plan = planning.Plan(
        run_id="device-schedule", observation_started_at=0, devices=["ios-01"], reads=sealed_reads(intents),
        obligations=sealed_obligations(intents, sealed.required_samples), intents=intents,
        packs={"ios-01": ios.PLATFORM.platform}, sampling_policy=sealed,
        preservation={"enabled": False, "started_monotonic": None, "excluded": {}})
    return {**plan.to_dict(), "digest": plan.digest()}


def fragment_for(plan: dict, observed) -> dict:
    return {"device": "ios-01", "plan_digest": plan["digest"],
            "observations": [item.to_dict() for item in observed]}


def reconcile(sealed, observed):
    plan = sealed_plan(sealed)
    return deciding.reconcile(plan, [fragment_for(plan, observed)])


def starts_of(fragment: dict) -> list[float]:
    return [r["timing"]["read_started_monotonic"] for r in fragment["observations"][0]["rounds"]]


def set_rounds(fragment: dict, brackets: list[tuple[float, float]]) -> dict:
    """Replace a fragment's round timing, keeping the device values it recorded."""
    edited = deepcopy(fragment)
    rounds = edited["observations"][0]["rounds"]
    template = rounds[0]
    edited["observations"][0]["rounds"] = [
        {**deepcopy(template), "round": number, "timing": timing(start, end)}
        for number, (start, end) in enumerate(brackets)]
    return edited


# --- observe -----------------------------------------------------------------


def test_late_device_settles_on_its_own_budget(monkeypatch):
    sealed = policy(deadline=120, overall_horizon=600)
    observed, count, starts, _ = observe(monkeypatch, sealed, queued=200)
    # No second initial delay: the first read is at 200, not 205.
    assert starts == [200, 205, 210]
    assert count == 3
    assert observed[0].error is None
    assert reconcile(sealed, observed).status == "PASS"


def test_late_device_read_at_s_plus_100_passes_with_its_own_budget(monkeypatch):
    # Default budget 115 and a two-device horizon of 300. Under the old rule the
    # device had only until S + 120, so it could not have taken three samples.
    sealed = replace(planning.SamplingPolicy(), overall_horizon=planning.overall_horizon_for(
        planning.SamplingPolicy(), 2))
    assert sealed.acquisition_budget == 115
    assert sealed.overall_horizon == 300
    observed, count, starts, _ = observe(monkeypatch, sealed, queued=100, read_seconds=6)
    assert starts == [100, 111, 122]
    assert starts[-1] > sealed.deadline
    assert count == 3 and observed[0].error is None
    assert reconcile(sealed, observed).status == "PASS"


def test_on_time_device_expires_at_its_budget_exclusive(monkeypatch):
    sealed = policy(overall_horizon=600)
    observed, count, starts, clock = observe(monkeypatch, sealed, state="Idle")
    # S + initial_delay = 5 is the first read. Budget 15 ends at 20, the old
    # S + deadline. A read that would start exactly at 20 is not sent.
    assert starts == [5, 10, 15]
    assert count == 3
    assert clock.seconds == 20
    assert observed[0].error == DEADLINE_EXPIRED


def test_on_time_device_still_waits_for_the_initial_delay(monkeypatch):
    _, _, starts, _ = observe(monkeypatch, policy(overall_horizon=600), queued=2)
    assert starts[0] == 5


def test_late_device_that_never_settles_is_a_convergence_timeout(monkeypatch):
    sealed = policy(overall_horizon=600)
    observed, _, starts, clock = observe(monkeypatch, sealed, queued=100, state="Idle")
    assert starts == [100, 105, 110]
    assert clock.seconds == 115
    assert observed[0].error == DEADLINE_EXPIRED
    result = reconcile(sealed, observed)
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert "INTEGRITY_FAILED" not in result.codes


def test_horizon_cut_is_an_observation_failure_never_a_convergence_timeout(monkeypatch):
    # Budget 115 from 100 would end at 215, but the sealed horizon ends at 150.
    sealed = planning.SamplingPolicy(initial_delay=5, interval=5, deadline=120)
    assert sealed.overall_horizon == 150
    observed, _, starts, clock = observe(monkeypatch, sealed, queued=100, state="Idle")
    assert starts == [100 + 5 * n for n in range(10)]
    assert clock.seconds == 150
    assert observed[0].error == HORIZON_EXPIRED
    assert observed[0].error != DEADLINE_EXPIRED
    result = reconcile(sealed, observed)
    assert result.status == "FAIL"
    assert "OBSERVATION_FAILED" in result.codes
    assert "CONVERGENCE_TIMEOUT" not in result.codes
    assert "INTEGRITY_FAILED" not in result.codes
    assert HORIZON_EXPIRED in result.summary


def test_budget_ending_exactly_at_the_horizon_is_the_networks_timeout(monkeypatch):
    sealed = policy(overall_horizon=115)
    observed, _, _, clock = observe(monkeypatch, sealed, queued=100, state="Idle")
    assert clock.seconds == 115
    assert observed[0].error == DEADLINE_EXPIRED


@pytest.mark.parametrize("queued,overrides", [
    (150, {}),
    (400, {}),
    # A zero budget ending exactly at the horizon still never read the device.
    (0, {"initial_delay": 0, "deadline": 0, "acquisition_budget": 0, "overall_horizon": 0}),
])
def test_device_started_after_the_horizon_is_never_read(monkeypatch, queued, overrides):
    sealed = planning.SamplingPolicy(**{"initial_delay": 5, "interval": 5, "deadline": 120, **overrides})
    observed, count, starts, clock = observe(monkeypatch, sealed, queued=queued)
    assert starts == []
    assert count == 0
    assert clock.seconds == queued
    assert observed[0].error == HORIZON_EXPIRED
    assert observed[0].rounds == ()
    assert reconcile(sealed, observed).codes == ["OBSERVATION_FAILED"]


def test_initial_wait_is_capped_by_the_horizon(monkeypatch):
    sealed = policy(initial_delay=30, deadline=10, acquisition_budget=0, overall_horizon=10)
    observed, _, starts, clock = observe(monkeypatch, sealed, queued=0)
    assert starts == []
    assert clock.seconds == 10
    assert observed[0].error == HORIZON_EXPIRED


# --- reconcile ---------------------------------------------------------------


def late_fragment(monkeypatch, sealed, queued):
    observed, _, _, _ = observe(monkeypatch, sealed, queued=queued, state="Idle")
    plan = sealed_plan(sealed)
    return plan, fragment_for(plan, observed)


def test_reconcile_accepts_a_late_device_read_at_s_plus_300(monkeypatch):
    sealed = policy(overall_horizon=600)
    plan, fragment = late_fragment(monkeypatch, sealed, 300)
    assert starts_of(fragment) == [300, 305, 310]
    result = deciding.reconcile(plan, [fragment])
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_reconcile_refuses_a_round_at_the_devices_own_budget(monkeypatch):
    sealed = policy(overall_horizon=600)
    plan, fragment = late_fragment(monkeypatch, sealed, 300)
    # F = 300 and the budget is 15, so a round may start before 315 and not at it.
    inside = set_rounds(fragment, [(300, 300), (305, 305), (314.5, 314.5)])
    assert "INTEGRITY_FAILED" not in deciding.reconcile(plan, [inside]).codes
    at_budget = set_rounds(fragment, [(300, 300), (305, 305), (315, 315)])
    result = deciding.reconcile(plan, [at_budget])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "ios-01 round 2" in result.summary


def test_reconcile_budget_is_counted_from_the_earliest_first_read(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance

    sealed = policy(overall_horizon=600)
    plan, fragment = late_fragment(monkeypatch, sealed, 300)
    extra = ReadInstance.create("ios-01", ios.PLATFORM.platform, "extra", bgp.CELL, {}, "show extra")
    plan["reads"].append(extra.to_dict())
    from test_deciding import seal

    seal(plan)
    fragment["plan_digest"] = plan["digest"]
    other = deepcopy(fragment["observations"][0])
    other["read"] = extra.read
    fragment["observations"].append(other)
    # The first read of round 0 is at 300, the second read of round 0 at 309. The
    # budget runs from 300, so a round starting at 316 is refused although it is
    # inside 309 + 15.
    fragment["observations"][0]["rounds"][0]["timing"] = timing(300, 300)
    other["rounds"][0]["timing"] = timing(309, 309)
    fragment["observations"][0]["rounds"][1]["timing"] = timing(314, 314)
    other["rounds"][1]["timing"] = timing(314, 314)
    fragment["observations"][0]["rounds"][2]["timing"] = timing(319, 319)
    other["rounds"][2]["timing"] = timing(319, 319)
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "ios-01 round 2" in result.summary


def test_reconcile_refuses_a_round_at_the_sealed_horizon_inside_the_budget(monkeypatch):
    sealed = planning.SamplingPolicy(initial_delay=5, interval=5, deadline=120)
    plan, fragment = late_fragment(monkeypatch, sealed, 100)
    # F = 100 so the budget would allow 215, but the horizon is S + 150.
    inside = set_rounds(fragment, [(100, 100), (105, 105), (149.5, 149.5)])
    assert "INTEGRITY_FAILED" not in deciding.reconcile(plan, [inside]).codes
    at_horizon = set_rounds(fragment, [(100, 100), (105, 105), (150, 150)])
    result = deciding.reconcile(plan, [at_horizon])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "ios-01 round 2" in result.summary


def test_late_first_read_does_not_loosen_any_lower_bound(monkeypatch):
    sealed = policy(overall_horizon=600)
    plan, fragment = late_fragment(monkeypatch, sealed, 300)
    # Round 1 before round 0's end plus the interval.
    early = set_rounds(fragment, [(300, 302), (306, 306), (311, 311)])
    result = deciding.reconcile(plan, [early])
    assert result.codes[0] == "INTEGRITY_FAILED" and "ios-01 round 1" in result.summary
    # Round 0 before S + initial_delay, even though a late F would allow a budget.
    before_delay = set_rounds(fragment, [(4, 4), (9, 9), (14, 14)])
    result = deciding.reconcile(plan, [before_delay])
    assert result.codes[0] == "INTEGRITY_FAILED" and "ios-01 round 0" in result.summary


def test_enforce_recomputes_a_late_device_pass(tmp_path, monkeypatch):
    sealed = policy(deadline=120, overall_horizon=600)
    observed, _, starts, _ = observe(monkeypatch, sealed, queued=200)
    assert starts[0] == 200
    plan = sealed_plan(sealed)
    run = decided_run(tmp_path, monkeypatch, plan, [fragment_for(plan, observed)])
    assert spool.read_document(run, "verdict")["status"] == "PASS"
    result = action(enforce_action, monkeypatch, args={"mode": "enforce"}).run()
    assert result.get("failed") is not True


def test_enforce_refuses_a_stored_round_moved_past_the_budget(tmp_path, monkeypatch):
    sealed = policy(deadline=120, overall_horizon=600)
    observed, _, _, _ = observe(monkeypatch, sealed, queued=200)
    plan = sealed_plan(sealed)
    genuine = fragment_for(plan, observed)
    run = decided_run(tmp_path, monkeypatch, plan, [genuine])
    assert spool.read_document(run, "verdict")["status"] == "PASS"
    # A round started after F + budget = 315 cannot come from a genuine run.
    edited = set_rounds(genuine, [(200, 200), (205, 205), (315, 315)])
    spool.close_run()
    (tmp_path / "second").mkdir()
    run = decided_run(tmp_path / "second", monkeypatch, plan, [edited])
    assert spool.read_document(run, "verdict")["failure_codes"][0] == "INTEGRITY_FAILED"
    with pytest.raises(AnsibleError, match="INTEGRITY_FAILED"):
        action(enforce_action, monkeypatch, args={"mode": "enforce"}).run()


# --- policy ------------------------------------------------------------------


def test_default_policy_keeps_the_deadline_for_an_on_time_device():
    default = planning.SamplingPolicy()
    assert default.acquisition_budget == default.deadline - default.initial_delay == 115
    assert default.overall_horizon == 150
    assert planning.overall_horizon_for(default, 0) == 150
    assert planning.overall_horizon_for(default, 50) == 50 * 150


def plan_with_policy(data):
    return {"sampling_policy": data}


@pytest.mark.parametrize("key", ["acquisition_budget", "overall_horizon"])
def test_policy_keys_are_closed(key):
    data = planning.SamplingPolicy().to_dict()
    assert observing.policy_from_plan(plan_with_policy(data)) == planning.SamplingPolicy()
    missing = {k: v for k, v in data.items() if k != key}
    with pytest.raises(observing.ObservationPlanError, match="incomplete"):
        observing.policy_from_plan(plan_with_policy(missing))
    with pytest.raises(observing.ObservationPlanError, match="incomplete"):
        observing.policy_from_plan(plan_with_policy({**data, "extra": 1}))


@pytest.mark.parametrize("key", ["acquisition_budget", "overall_horizon"])
@pytest.mark.parametrize("bad", [True, "115", None, math.nan, math.inf, -1])
def test_policy_rejects_bad_new_numbers(key, bad):
    data = {**planning.SamplingPolicy().to_dict(), key: bad}
    with pytest.raises(observing.ObservationPlanError, match=key):
        observing.policy_from_plan(plan_with_policy(data))


def test_policy_rejects_a_budget_shorter_than_the_deadline_after_the_delay():
    data = {**planning.SamplingPolicy().to_dict(), "acquisition_budget": 114.5}
    with pytest.raises(observing.ObservationPlanError, match="acquisition_budget must be at least"):
        observing.policy_from_plan(plan_with_policy(data))
    data["acquisition_budget"] = 115
    observing.policy_from_plan(plan_with_policy(data))


def test_policy_rejects_a_horizon_shorter_than_the_deadline():
    data = {**planning.SamplingPolicy().to_dict(), "overall_horizon": 119.5}
    with pytest.raises(observing.ObservationPlanError, match="overall_horizon must be at least"):
        observing.policy_from_plan(plan_with_policy(data))
    data["overall_horizon"] = 120
    observing.policy_from_plan(plan_with_policy(data))


def test_reconcile_refuses_a_plan_whose_budget_is_too_short(monkeypatch):
    sealed = policy(overall_horizon=600)
    observed, _, _, _ = observe(monkeypatch, sealed)
    plan = sealed_plan(sealed)
    plan["sampling_policy"]["acquisition_budget"] = 10
    from test_deciding import seal

    seal(plan)
    result = deciding.reconcile(plan, [fragment_for(plan, observed)])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert any("acquisition_budget must be at least" in detail for _, detail in result.problems)


# --- seal --------------------------------------------------------------------


def test_seal_sets_the_overall_horizon_from_the_device_count(tmp_path):
    from test_seal_logic import HOSTVARS, bgp_task

    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    spool.append_task(run, bgp_task(2, "eos-01", "10.100.0.1", "65001", "65002"))
    planning.seal_capture(run, HOSTVARS)
    stored = spool.read_document(run, "plan")
    assert stored["devices"] == ["eos-01", "ios-01"]
    assert stored["sampling_policy"]["overall_horizon"] == 2 * (5 + 115 + 30) == 300
    assert stored["sampling_policy"]["acquisition_budget"] == 115
    planning.verify_plan(stored, run_id=run.token)
    stored["sampling_policy"]["overall_horizon"] = 600
    with pytest.raises(planning.PlanIntegrityError, match="digest mismatch"):
        planning.verify_plan(stored, run_id=run.token)


def test_seal_of_a_plan_without_devices_keeps_one_slot(tmp_path):
    from test_seal_logic import HOSTVARS

    run = spool.open_run(base_dir=tmp_path)
    plan, _ = planning.seal_capture(run, HOSTVARS)
    assert plan.devices == []
    assert spool.read_document(run, "plan")["sampling_policy"]["overall_horizon"] == 150


# --- spool -------------------------------------------------------------------


def test_write_once_holds_when_the_existence_check_is_passed(tmp_path, monkeypatch):
    """Two writers can both pass the existence check. Only the first may land."""
    run = spool.open_run(base_dir=tmp_path)
    monkeypatch.setattr(spool.os.path, "lexists", lambda path: False)
    spool.write_document(run, "observations_a", {"writer": "first"})
    with pytest.raises(spool.SpoolError, match="already written"):
        spool.write_document(run, "observations_a", {"writer": "second"})
    assert json.loads((run.path / "observations_a.json").read_text()) == {"writer": "first"}
    assert [path.name for path in run.path.iterdir() if path.name.endswith(".tmp")] == []


def _race(path, token, name, barrier, results):
    run = spool.Run(token=token, path=path)
    barrier.wait()
    try:
        spool.write_document(run, name, {"writer": multiprocessing.current_process().name})
        results.put(multiprocessing.current_process().name)
    except spool.SpoolError:
        results.put(None)


def test_two_processes_racing_for_one_name_leave_one_writer(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    context = multiprocessing.get_context("fork")
    for attempt in range(5):
        name = f"observations_{attempt:032x}"
        barrier = context.Barrier(2)
        results = context.Queue()
        workers = [context.Process(target=_race, name=f"writer-{n}",
                                   args=(run.path, run.token, name, barrier, results)) for n in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        outcomes = [results.get(timeout=5) for _ in workers]
        winners = [item for item in outcomes if item is not None]
        assert len(winners) == 1
        stored = json.loads((run.path / f"{name}.json").read_text())
        assert stored == {"writer": winners[0]}
