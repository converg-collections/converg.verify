"""Synthetic witnesses test logic, not device certification."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    age,
    artifact,
    deciding,
    engine,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, Observation
from read_fixtures import bgp_read, preservation_evaluate, record
from support.ledger import anchor_run
from test_deciding import fragment, neighbor_plan, seal, shared_plan
from test_seal_logic import HOSTVARS, bgp_task

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


def context():
    return {"enabled": True, "started_monotonic": 10.0,
            "excluded": {"ios-01": ["10.100.0.2"]}}


def observation(state="Established", seconds=100):
    timing = {"read_started_at": "2026-09-19T00:00:30Z",
              "read_ended_at": "2026-09-19T00:00:32Z",
              "read_started_monotonic": 30.0, "read_ended_monotonic": 32.0}
    neighbor = {"state": state, "remote_as": 65003,
                "prefixes": 0 if state == "Established" else None,
                "age": {**ios_bgp._age("00:01:40", state), "seconds": seconds,
                        "certified": True}}
    value = {"local_as": 65001, "neighbors": {"10.100.0.3": neighbor}}
    return record(value, count=1, bracket=timing)


def obligation(device="ios-01", obligation_id="aaaaaaaaaaaaaaaa"):
    return Obligation(obligation_id, device, bgp.SESSION_ESTABLISHED, "10.100.0.2",
                      cell=bgp.CELL, category=bgp.CATEGORY.name, reads=(bgp_read(device).read,))


def report(obs=None, ctx=None, *, policy=None):
    return preservation_evaluate(context() if ctx is None else ctx, ["ios-01"],
                                 [observation() if obs is None else obs], [obligation()], policy=policy)


def finding(obs=None):
    return report(obs)["findings"][0]


@pytest.mark.parametrize("state,seconds,status", [
    ("Established", 100, "PRESERVED"), ("Established", 25, "HEALTHY_AT_READ"), ("Established", 26, "PRESERVED"),
    ("Established", 24, "HEALTHY_AT_READ"), ("Established", 5, "REESTABLISHED"),
    ("Idle", 100, "PRESERVED"), ("Idle", 5, "REFUTED"),
    ("Idle", 18, "UNKNOWN"), ("Idle", 17, "UNKNOWN"),
])
def test_decision_rows_and_uncertainty(state, seconds, status):
    item = finding(observation(state, seconds))
    assert item["status"] == status
    assert item["claim_class"] == "preservation"
    if state == "Established" and status == "HEALTHY_AT_READ":
        assert "at the final read" in item["detail"]
        assert "overlaps the change boundary" in item["detail"]
        assert item["evidence_scope"] == "point"
    if state == "Idle" and status == "REFUTED":
        assert item["healthy_at_start"] == "UNKNOWN"
        assert "transition to unhealthy or a peer recreation or reboot" in item["detail"]
        assert "Whether it was healthy at the start is unknown." in item["detail"]
    if state == "Idle" and status == "PRESERVED":
        assert "vacuously" in item["detail"]
        assert item["healthy_at_start"] == "REFUTED"


@pytest.mark.parametrize("field,value", [
    ("certified", False), ("certified", 1), ("semantics", "never_established"),
    ("basis", "eos_epoch"), ("granularity_seconds", 2),
    ("granularity_seconds", True), ("seconds", True), ("seconds", float("inf")),
    ("seconds", -1), ("seconds", 86400),
])
def test_uncertified_or_invalid_witness_is_unknown(field, value):
    obs = observation().to_dict()
    obs["rounds"][-1]["value"]["neighbors"]["10.100.0.3"]["age"][field] = value
    assert bounds( obs["rounds"][-1]["value"]["neighbors"]["10.100.0.3"], 1) is None
    item = finding(Observation(**obs))
    assert item["status"] == ("UNKNOWN" if field == "semantics" else "HEALTHY_AT_READ")
    assert item["evidence"]["age_bounds_seconds"] is None


def test_real_reader_certification_is_not_upgraded():
    for witness in (ios_bgp._age("00:00:05", "Idle"), age.eos_age(100, "Established")):
        obs = observation().to_dict()
        obs["rounds"][-1]["value"]["neighbors"]["10.100.0.3"]["age"] = witness
        item = finding(Observation(**obs))
        assert item["status"] == "HEALTHY_AT_READ" and item["evidence_scope"] == "point"
        assert item["evidence"]["age_bounds_seconds"] is None


@pytest.mark.parametrize("change", ["error", "timing", "rounds"])
def test_missing_or_unbound_evidence_is_unknown(change):
    obs = observation()
    if change == "error":
        obs = replace(obs, error="read failed")
    elif change == "timing":
        stored = obs.to_dict()
        stored["rounds"][0]["timing"] = {}
        obs = Observation(**stored)
    else:
        obs = replace(obs, rounds=())
    item = finding(obs)
    assert item["status"] == "UNKNOWN"
    assert item["exclusion_reason"] == ("missing_read_timing" if change == "timing" else "unread_cell")


@pytest.mark.parametrize("skew", [0, float("inf")])
def test_invalid_sealed_skew_cannot_license_preservation(skew):
    policy = planning.SamplingPolicy(clock_skew_bound_seconds=skew)
    assert report(policy=policy)["findings"][0]["status"] == "HEALTHY_AT_READ"
    assert bounds(
        observation().rounds[-1].value["neighbors"]["10.100.0.3"], skew) is None


@pytest.mark.parametrize("start", [None, True, float("inf"), -1])
def test_missing_or_late_start_cannot_prove(start):
    ctx = {**context(), "started_monotonic": start}
    assert report(ctx=ctx)["findings"][0]["status"] == "UNKNOWN"


def test_population_is_all_read_peers_except_all_named_peers():
    obs = observation().to_dict()
    neighbors = obs["rounds"][-1]["value"]["neighbors"]
    neighbors["10.100.0.2"] = deepcopy(neighbors["10.100.0.3"])
    neighbors["10.100.0.4"] = deepcopy(neighbors["10.100.0.3"])
    result = report(Observation(**obs))
    assert [f["peer"] for f in result["findings"]] == ["10.100.0.3", "10.100.0.4"]
    assert result["counts"] == {"healthy_at_read": 0, "preserved": 2, "unknown": 0, "refuted": 0, "reestablished": 0}
    assert result["cells"] == [{"device": "ios-01", "vrf": "default", "afi": "ipv4",
                                 "safi": "unicast", "population": "present_at_read"}]
    assert {h["reason"] for h in result["open"]} == {
        "deleted_out_of_band", "unread_cells", "untouched_devices"}
    assert "converg.verify.baseline" in result["open"][0]["closing_evidence"]


def test_no_read_or_empty_read_cannot_hide_domain():
    result = preservation_evaluate(context(), ["ios-01"], [], [obligation()])
    assert result["counts"]["unknown"] == 1
    obs = observation().to_dict()
    obs["rounds"][-1]["value"]["neighbors"] = {}
    result = report(Observation(**obs))
    assert result["counts"] == {"healthy_at_read": 0, "preserved": 0, "unknown": 0, "refuted": 0, "reestablished": 0}
    assert len(result["open"]) == 3


def test_duplicate_device_reads_fail_integrity():
    decision, plan, fragment = integrated()
    assert decision.status == "PASS"
    fragment["observations"].append(deepcopy(fragment["observations"][0]))
    result = deciding.reconcile(plan, [fragment])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "more than once" in result.summary


def test_transcript_uses_earliest_start_and_names_unchanged_tasks():
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
             bgp_task(2, "ios-01", "10.100.0.3", "65003", "65001")]
    for task, start in zip(tasks, [10, 5]):
        task.update(start_status="paired", started_monotonic=start,
                    ended_monotonic=20, changed=False)
    plan = planning.build_plan(tasks, HOSTVARS)
    assert plan.preservation == {"enabled": True, "started_monotonic": 5,
                                 "excluded": {"ios-01": ["10.100.0.2", "10.100.0.3"]},
                                 "subjects": [{"device": "ios-01", "cell": bgp.CELL.to_dict(),
                                               "key": peer}
                                              for peer in ("10.100.0.2", "10.100.0.3")]}
    tasks[0]["start_status"] = "missing"
    assert planning.build_plan(tasks, HOSTVARS).preservation["started_monotonic"] is None


def integrated(state="Established", seconds=100, enabled=True, *, extra_records=()):
    # Seal now, so a test that patches the categories reconciles the plan seal gives under its patch.
    plan = seal({**neighbor_plan(*extra_records), "preservation": {**context(), "enabled": enabled}})
    frag = fragment(digest=plan["digest"])
    extra = observation(state, seconds).to_dict()
    original = frag["observations"][0]
    extra["rounds"][0]["value"]["neighbors"].update(original["rounds"][0]["value"]["neighbors"])
    extra["rounds"] = [{**deepcopy(extra["rounds"][0]), "round": n} for n in range(3)]
    for number, acquisition in enumerate(extra["rounds"]):
        acquisition["timing"].update(read_started_monotonic=16 + 7 * number,
                                      read_ended_monotonic=18 + 7 * number)
    detail = frag["observations"][1]
    for acquisition, summary in zip(detail["rounds"], extra["rounds"], strict=True):
        acquisition["timing"] = {
            **summary["timing"],
            "read_started_monotonic": summary["timing"]["read_ended_monotonic"],
        }
    # Without a sealed detail read, the summary alone answers the claims.
    sealed = {read["read"] for read in plan["reads"]}
    frag["observations"] = [extra, *([detail] if detail["read"] in sealed else [])]
    return deciding.reconcile(plan, [frag]), plan, frag


@pytest.mark.parametrize("state,seconds,status", [
    ("Established", 100, "PASS"), ("Established", 5, "PASS"), ("Idle", 5, "FAIL"),
])
def test_reconciliation_gate_and_artifact(state, seconds, status, tmp_path):
    decision, plan, frag = integrated(state, seconds)
    assert decision.status == status
    # The process, neighbor and session claims of the one neighbor.
    assert len(decision.findings) == 3
    assert all(finding.status == "met" for finding in decision.findings)
    assert ("PRESERVATION_REFUTED" in decision.codes) == (status == "FAIL")
    assert "preservation" in decision.summary.lower()
    body, _ = deciding.build_body_and_counts(plan, [frag])
    written = artifact.write(tmp_path, "test", decision, body, {})
    public = artifact.public_result("test", decision, written,
                                    {"tasks": 1, "obligations": 1, "observations": 1})
    assert public["preservation"] == decision.preservation
    assert public["preservation"]["policy"] == "preservation_unknown_nonblocking"
    assert public["counts"]["obligations"] == 1
    import json
    assert json.loads(written.path.read_text())["preservation"] == public["preservation"]


def test_explicit_switch_disables_preservation():
    decision, _, _ = integrated("Idle", 5, enabled=False)
    assert decision.status == "PASS"
    assert decision.preservation["enabled"] is False
    assert decision.preservation["findings"] == []
    assert "disabled" in decision.summary


def test_missing_policy_is_not_silently_disabled():
    plan = shared_plan()
    plan.pop("preservation")
    seal(plan)
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_gate_accepts_scoped_pass_only_with_policy_evidence(tmp_path, monkeypatch):
    import json

    from ansible.errors import AnsibleError
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_deciding import action, decided_run, enforce_action

    _, plan, frag = integrated(seconds=5)
    run = decided_run(tmp_path, monkeypatch, plan, [frag])
    assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
    record = spool.read_document(run, "verdict")
    record.pop("preservation")
    (run.path / "verdict.json").write_text(json.dumps(record))
    anchor_run(run)
    with pytest.raises(AnsibleError, match="scope differs from preservation evidence"):
        action(enforce_action, monkeypatch).run()
    assert run.token


def test_artifact_rejects_disguised_unknown(tmp_path):
    decision, plan, frag = integrated(seconds=5)
    disguised = replace(decision)
    object.__setattr__(disguised, "summary", "all sessions preserved")
    with pytest.raises(artifact.ArtifactError):
        artifact.write(tmp_path, "test", disguised,
                       deciding.build_body_and_counts(plan, [frag])[0], {})


def test_equal_but_invalid_brackets_cannot_prove():
    obs = observation().to_dict()
    obs["rounds"][-1]["timing"]["read_ended_at"] = "not a UTC timestamp"
    assert finding(Observation(**obs))["status"] == "UNKNOWN"


def test_unknown_normalized_state_is_not_unhealthy_evidence():
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    obs = observation("Idle", 5).to_dict()
    obs["rounds"][-1]["value"]["neighbors"]["10.100.0.3"]["state"] = "Unknown"
    assert finding(Observation(**obs))["status"] == "UNKNOWN"
    # UNKNOWN alone cannot say which check refused the state: all of them fail closed
    # to it. Name them one at a time. The witness takes a raw mapping, so a state
    # outside the certified partition reaches it carrying an otherwise valid age.
    borrowed = {"state": "Unknown", "remote_as": 65003, "prefixes": None,
                "age": {**ios_bgp._age("00:01:40", "Idle"), "seconds": 100, "certified": True}}
    assert bounds( borrowed, 1) is None
    with pytest.raises(ValueError, match="invalid state"):
        bgp.decode("ios-01", {"bgp.summary": obs["rounds"][-1]["value"]})


@pytest.mark.parametrize("updates", [
    {"started_monotonic": None}, {"started_monotonic": float("inf")},
    {"ended_monotonic": None}, {"ended_monotonic": 2},
    {"start_status": "invalid_order"},
])
def test_transcript_invalid_timing_is_unknown(updates):
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    task.update(start_status="paired", started_monotonic=5, ended_monotonic=20)
    task.update(updates)
    assert planning.build_plan([task], HOSTVARS).preservation["started_monotonic"] is None


def test_failed_and_unsupported_tasks_widen_start_and_keep_names():
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
             bgp_task(2, "ios-01", "10.100.0.3", "65003", "65001")]
    for task in tasks:
        task.update(start_status="paired", started_monotonic=10, ended_monotonic=20)
    tasks[1].update(failed=True, started_monotonic=1)
    plan = planning.build_plan(tasks, HOSTVARS)
    assert plan.preservation["started_monotonic"] == 1
    assert plan.preservation["excluded"]["ios-01"] == ["10.100.0.2", "10.100.0.3"]
    tasks[1].update(failed=False, action="ansible.builtin.shell")
    assert planning.build_plan(tasks, HOSTVARS).preservation["started_monotonic"] == 1


def test_start_is_global_across_touched_devices():
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
             bgp_task(2, "eos-01", "10.100.0.3", "65003", "65002")]
    for task, start in zip(tasks, [10, 1]):
        task.update(start_status="paired", started_monotonic=start, ended_monotonic=20)
    plan = planning.build_plan(tasks, HOSTVARS)
    assert plan.preservation["started_monotonic"] == 1
    assert plan.preservation["excluded"]["eos-01"] == ["10.100.0.3"]


@pytest.mark.parametrize("key,value", [("enabled", "false"), ("excluded", []),
                                        ("extra", "shrunk radius")])
def test_invalid_context_fails_integrity(key, value):
    ctx = context()
    ctx[key] = value
    with pytest.raises(ValueError, match="context"):
        report(ctx=ctx)


@pytest.mark.parametrize("mode", ["policy", "counts", "holes", "class", "status", "detail"])
def test_public_policy_cannot_disguise_missing_evidence(mode):
    result = report()
    if mode == "policy":
        result["policy"] = "anything"
    elif mode == "counts":
        result["counts"]["unknown"] = 8
    elif mode == "holes":
        result["open"] = []
    elif mode == "class":
        result["findings"][0]["claim_class"] = "intent"
    elif mode == "status":
        result["findings"][0]["status"] = "PASS"
    else:
        result["findings"][0]["detail"] = ""
    with pytest.raises(ValueError):
        preservation.validate_result(result, "PASS", [])


def test_refuted_result_cannot_open_gate_or_lose_failure_code():
    result = report(observation("Idle", 5))
    with pytest.raises(ValueError):
        preservation.validate_result(result, "PASS", [])
    with pytest.raises(ValueError):
        preservation.validate_result(result, "PASS", ["PRESERVATION_REFUTED"])
    with pytest.raises(ValueError):
        preservation.validate_result(result, "FAIL", [])


def test_disabled_preservation_cannot_carry_findings():
    result = report(ctx={**context(), "enabled": False})
    result["findings"] = report()["findings"]
    result["counts"] = report()["counts"]
    with pytest.raises(ValueError):
        preservation.validate_result(result, "PASS", [])


def test_policy_and_transcript_are_digest_bound():
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    plan = planning.build_plan([task], HOSTVARS)
    plan.run_id = "test"
    assert plan.to_dict()["preservation"] == plan.preservation
    for key, value in (("enabled", False), ("started_monotonic", 999),
                       ("excluded", {"ios-01": ["10.100.0.9"]})):
        stored = {**plan.to_dict(), "digest": plan.digest()}
        stored["preservation"] = {**stored["preservation"], key: value}
        with pytest.raises(planning.PlanIntegrityError):
            planning.verify_plan(stored)


def test_single_switch_is_default_on_and_sealed(tmp_path, monkeypatch):
    from pathlib import Path

    import yaml
    from ansible_collections.converg.verify.plugins.action import seal as seal_action
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_deciding import action
    root = Path(__file__).resolve().parents[2]
    assert yaml.safe_load((root / "roles/run/defaults/main.yml").read_text())["converg_preservation"]
    assert planning.build_plan([], {}).preservation["enabled"] is True
    run = spool.open_run(base_dir=tmp_path / "spool")
    action(seal_action, monkeypatch, args={"preservation": False}).run(task_vars={"hostvars": {}})
    assert spool.read_document(run, "plan")["preservation"]["enabled"] is False
    spool.close_run()


@pytest.mark.parametrize("value", ["false", 0, None])
def test_switch_rejects_nonbooleans(value, monkeypatch):
    from ansible.errors import AnsibleError
    from ansible_collections.converg.verify.plugins.action import seal as seal_action
    from test_deciding import action
    with pytest.raises(ValueError, match="boolean"):
        planning.build_plan([], {}, preservation_enabled=value)
    with pytest.raises(AnsibleError, match="boolean"):
        action(seal_action, monkeypatch, args={"preservation": value}).run()


def test_refuted_preservation_blocks_actual_enforce(tmp_path, monkeypatch):
    from ansible.errors import AnsibleError
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_deciding import action, enforce_action, stored_run
    decision, _, _ = integrated("Idle", 5)
    stored_run(tmp_path, {"status": decision.status, "summary": decision.summary,
                          "failure_codes": decision.codes, "preservation": decision.preservation,
                          "scope": decision.scope})
    try:
        with pytest.raises(AnsibleError, match="PRESERVATION_REFUTED.*") as raised:
            action(enforce_action, monkeypatch).run()
        assert "ios-01 neighbor 10.100.0.3" in str(raised.value)
        assert "Whether it was healthy at the start is unknown." in str(raised.value)
    finally:
        spool.close_run()


def test_failed_read_is_not_listed_as_covered_cell():
    obs = Observation(**{**observation().to_dict(), "error": "read failed"})
    result = report(obs)
    assert result["cells"] == []
    assert result["counts"]["unknown"] == 1


def test_malformed_transcript_peer_is_not_published():
    task = bgp_task(1, "ios-01", "password=secret", "65002", "65001")
    plan = planning.build_plan([task], HOSTVARS)
    assert plan.problems
    assert plan.preservation["excluded"] == {}


def test_artifact_validates_excluded_keys(tmp_path):
    decision, plan, frag = integrated()
    decision.preservation["context"]["excluded"]["ios-01"].append("password=secret")
    with pytest.raises(artifact.ArtifactError, match="key domain"):
        artifact.write(tmp_path, "test", decision,
                       deciding.build_body_and_counts(plan, [frag])[0], {})


def test_every_touched_device_has_its_own_population():
    first = observation()
    second = Observation(**{**first.to_dict(), "device": "ios-02",
                            "read": bgp_read("ios-02").read})
    result = preservation_evaluate(context(), ["ios-01", "ios-02"], [first, second],
                                   [obligation(), obligation("ios-02", "bbbbbbbbbbbbbbbb")])
    assert {item["device"] for item in result["findings"]} == {"ios-01", "ios-02"}
    assert result["counts"]["preserved"] == 2


def test_all_unknown_fleet_is_scoped_with_reasons():
    obs = observation(state="Idle", seconds=24)
    result = preservation_evaluate(context(), ["ios-01", "ios-02"], [obs],
                                   [obligation(), obligation("ios-02", "bbbbbbbbbbbbbbbb")])
    assert result["counts"] == {"healthy_at_read": 0, "preserved": 0, "unknown": 2, "refuted": 0, "reestablished": 0}
    decision = preservation.apply(verdict.Verdict("PASS", "8 obligations met"), result)
    assert decision.status == "PASS"
    assert "2 not proven (cell not read, timing uncertainty)" in decision.summary
    assert all(item["detail"] for item in decision.preservation["findings"])


@pytest.mark.parametrize("part", ["cell", "finding", "evidence", "age", "open", "cell_scope"])
def test_preservation_artifact_rejects_extra_data_and_scope(tmp_path, part):
    decision, plan, frag = integrated()
    result = decision.preservation
    if part == "cell_scope":
        result["cells"][0]["vrf"] = "all"
    else:
        target = {"cell": result["cells"][0], "finding": result["findings"][0],
                  "evidence": result["findings"][0]["evidence"],
                  "age": result["findings"][0]["evidence"]["age"],
                  "open": result["open"][0]}[part]
        target["raw"] = "unclaimed data"
    with pytest.raises(artifact.ArtifactError):
        artifact.write(tmp_path, "test", decision,
                       deciding.build_body_and_counts(plan, [frag])[0], {})


def bounds(values, skew):
    return engine.witness_bounds(ios_bgp.AGE, SimpleNamespace(values=values), skew)
