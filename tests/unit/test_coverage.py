"""Coverage is sealed before reads and cannot change in response to outcomes."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    deciding,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, Observation
from read_fixtures import bgp_read, decide_observations, detail_read
from test_deciding import fragment, shared_plan
from test_seal_logic import HOSTVARS, bgp_task


def session_claim():
    """The session claim of the shared plan; the other claims do not read the session state."""
    return next(Obligation(**item) for item in shared_plan()["obligations"] if item["kind"] == bgp.SESSION_ESTABLISHED)


@pytest.fixture(autouse=True)
def reset_capture():
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize("failure", ["missing", "Idle", "read_error"])
def test_refuted_obligation_never_becomes_unclaimed(failure):
    good = session_claim()
    bad = replace(good, rows=(), obligation_id="bbbbbbbbbbbbbbbb", device="ios-02",
                  reads=(bgp_read("ios-02").read, detail_read("ios-02").read))
    observations = [Observation(**item) for item in fragment()["observations"]]
    if failure != "missing":
        records = fragment(device="ios-02", state="Idle")["observations"]
        if failure == "read_error":
            records[0]["error"] = "read failed"
        observations.extend(Observation(**item) for item in records)
    decision = decide_observations([good, bad], observations, [])
    assert decision.status == "FAIL"
    assert decision.codes == (["CONVERGENCE_TIMEOUT"] if failure == "Idle"
                              else ["OBSERVATION_FAILED"])
    assert decision.scope["intent"]["obligations"] == [good.obligation_id, bad.obligation_id]
    assert decision.scope["unclaimed"] == []


def test_description_retains_claims_and_names_each_unclaimed_leaf():
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    adapter = adapters.for_action(task["action"])
    task["fields"] = adapter.extract({"state": "merged", "config": {
        "as_number": "65001", "router_id": "SECRET-ROUTER-ID",
        "neighbors": [{"neighbor_address": "10.100.0.2", "remote_as": "65002",
                       "description": "SECRET-DESCRIPTION", "update_source": "SECRET-SOURCE"}],
    }})
    plan = planning.build_plan([task], HOSTVARS, preservation_enabled=False)
    assert len(plan.obligations) == 3
    assert plan.problems == []
    records = plan.to_dict()["coverage"]
    assert records[0]["disposition"] == "verified"
    leaves = {r["path"]: r for r in records if r["path"] is not None}
    assert leaves["config.neighbors[0].remote_as"]["disposition"] == "verified"
    for path in ("config.router_id", "config.neighbors[0].description",
                 "config.neighbors[0].update_source"):
        assert leaves[path]["disposition"] == "unclaimed"
        assert leaves[path]["reason"] == "no_admission_for_leaf"
    assert "SECRET" not in str(plan.to_dict())


def test_unclaimed_tasks_are_visible_but_do_not_block_claims():
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")]
    tasks += [{"sequence": i, "action": action, "host": "ios-01"} for i, action in
              enumerate(["cisco.ios.ios_config", "ansible.builtin.set_fact"], 2)]
    plan = planning.build_plan(tasks, HOSTVARS)
    assert not plan.problems
    assert len(plan.obligations) == 3
    assert [r["reason"] for r in plan.coverage if r["disposition"] == "unclaimed"] == [
        "no_adapter_for_action", "no_adapter_for_action"]


def test_unknown_platform_debug_is_irrelevant_and_configuration_unclaimed():
    plan = planning.build_plan([
        {"sequence": 1, "action": "ansible.builtin.debug", "host": "odd"},
        {"sequence": 2, "action": "vendor.os.config", "host": "odd"},
    ], {"odd": {"ansible_network_os": "oddos"}})
    assert [r["disposition"] for r in plan.coverage] == ["irrelevant", "unclaimed"]
    assert plan.coverage[1]["reason"] == "no_pack_for_platform"
    plan.run_id = "test"
    plan.observation_started_at = 0
    decision = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [])
    assert decision.status == "FAIL"
    assert decision.codes == ["NO_VERIFIABLE_INTENT"]


def test_coverage_is_part_of_plan_digest():
    plan = planning.Plan(run_id="test")
    stored = {**plan.to_dict(), "digest": plan.digest()}
    assert "coverage" in stored
    stored["coverage"] = [{"action": "forged"}]
    with pytest.raises(planning.PlanIntegrityError, match="digest mismatch"):
        planning.verify_plan(stored)


def test_decision_carries_sealed_coverage_without_reclassification():
    plan = shared_plan()
    unclaimed = [{"sequence": 2, "device": "ios-01", "action": "cisco.ios.ios_config", "path": None,
                         "disposition": "unclaimed", "reason": "no_adapter_for_action"}]
    from test_deciding import seal
    plan["coverage"].extend(unclaimed)
    seal(plan)
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert decision.status == "PASS"
    assert decision.scope["unclaimed"] == unclaimed
    assert "1 unclaimed task" in decision.summary


def unclaimed_record(**updates):
    return {"sequence": 2, "device": "ios-01", "action": "cisco.ios.ios_config", "path": None,
            "disposition": "unclaimed", "reason": "no_adapter_for_action", **updates}


@pytest.mark.parametrize("reason", ["refuted", "state_mismatch", "observation_failed", "", None])
def test_unclaimed_reason_is_closed(reason):
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage
    with pytest.raises(ValueError, match="evidence availability"):
        coverage.validate([unclaimed_record(reason=reason)])


@pytest.mark.parametrize("updates", [
    {"value": "SECRET"}, {"sequence": True}, {"sequence": -1}, {"action": "bad action"},
    {"path": "config.secret=VALUE"}, {"disposition": "refuted"}, {"device": None},
    {"device": 12}, {"action": None, "path": "config.as_number"},
])
def test_coverage_schema_rejects_values_and_invalid_identity(updates):
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage
    with pytest.raises(ValueError, match="value-free"):
        coverage.validate([unclaimed_record(**updates)])


def test_coverage_requires_list():
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage
    with pytest.raises(TypeError, match="list"):
        coverage.validate({})


def test_claimed_coverage_cannot_carry_exclusion():
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage
    with pytest.raises(ValueError, match="only unclaimed"):
        coverage.validate([unclaimed_record(disposition="verified")])


@pytest.mark.parametrize("change", ["drop", "relabel", "scope", "mutate_input"])
def test_decision_boundary_rejects_outcome_selected_scope(monkeypatch, change):
    original = verdict._decide

    def forget(*args, **kwargs):
        if change == "mutate_input":
            args[3].append(unclaimed_record())
        decision = original(*args, **kwargs)
        if change == "mutate_input":
            return decision
        if change == "drop":
            return replace(decision, status="PASS", findings=decision.findings[:-1], codes=[])
        if change == "relabel":
            return replace(decision, coverage=[unclaimed_record()])
        decision.scope["unclaimed"] = [unclaimed_record()]
        return decision

    good = session_claim()
    bad = replace(good, rows=(), obligation_id="bbbbbbbbbbbbbbbb", device="ios-02",
                  reads=(bgp_read("ios-02").read, detail_read("ios-02").read))
    observations = [Observation(**item) for item in fragment()["observations"]]
    assert decide_observations([good], observations, []).status == "PASS"
    monkeypatch.setattr(verdict, "_decide", forget)
    decision = decide_observations([good, bad], observations, [])
    assert decision.status == "FAIL"
    assert decision.codes == ["INTEGRITY_FAILED"]
    assert decision.scope["intent"]["obligations"] == [good.obligation_id, bad.obligation_id]
    assert decision.scope["unclaimed"] == []


def test_empty_scope_cannot_pass_even_with_unclaimed_tasks():
    decision = decide_observations([], [], [], coverage=[unclaimed_record()])
    assert decision.status == "FAIL"
    assert decision.codes == ["NO_VERIFIABLE_INTENT"]
    assert decision.scope["unclaimed"] == [unclaimed_record()]


@pytest.mark.parametrize("flags,code", [({"failed": True}, "AUTOMATION_FAILED"),
                                       ({"unreachable": True}, "AUTOMATION_FAILED"),
                                       ({"check_mode": True}, "CHECK_MODE_ONLY")])
@pytest.mark.parametrize("platform", ["ios", "oddos"])
def test_execution_failure_blocks_before_availability(flags, code, platform):
    task = {"sequence": 2, "action": "vendor.os.config", "host": "odd", **flags}
    plan = planning.build_plan([task], {"odd": {"ansible_network_os": platform}})
    assert plan.coverage[0]["disposition"] == "blocking"
    assert plan.problems[0][0] == code


def test_unsupported_state_cannot_be_partially_admitted():
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    task["fields"]["state"] = "deleted"
    plan = planning.build_plan([task], HOSTVARS)
    assert not plan.obligations
    assert all(item["reason"] == "unsupported_state" for item in plan.coverage)


def test_two_neighbors_have_distinct_leaf_dispositions():
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    adapter = adapters.for_action(task["action"])
    task["fields"] = adapter.extract({"state": "merged", "config": {
        "as_number": "65001", "neighbors": [
            {"neighbor_address": peer, "remote_as": "65002", "description": "SECRET"}
            for peer in ["10.100.0.2", "10.100.0.3"]]}})
    plan = planning.build_plan([task], HOSTVARS)
    assert len(plan.obligations) == 5
    assert [r["path"] for r in plan.coverage if r["disposition"] == "unclaimed"] == [
        "config.neighbors[0].description", "config.neighbors[1].description"]


def test_unclaimed_scope_is_required_and_shown():
    decision = decide_observations([], [], [], coverage=[unclaimed_record()])
    scope = deepcopy(decision.scope)
    scope.pop("unclaimed")
    with pytest.raises(ValueError, match="scope"):
        verdict.validate_scope(scope, decision.summary, None, "FAIL")
    decision.scope["unclaimed"][0]["disposition"] = "verified"
    decision.scope["unclaimed"][0]["reason"] = None
    with pytest.raises(ValueError, match="claimed record"):
        verdict.validate_scope(decision.scope, decision.summary, None, "FAIL")


def test_artifact_and_public_result_retain_coverage(tmp_path):
    import json

    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    from test_deciding import seal
    plan = shared_plan()
    plan["coverage"].append(unclaimed_record())
    seal(plan)
    frag = fragment(digest=plan["digest"])
    decision = deciding.reconcile(plan, [frag])
    body, _ = deciding.build_body_and_counts(plan, [frag])
    written = artifact.write(tmp_path, "coverage", decision, body, {})
    public = artifact.public_result("coverage", decision, written,
                                    {"tasks": 2, "obligations": 1, "observations": 1})
    evidence = json.loads(written.path.read_text())
    assert evidence["coverage"] == plan["coverage"]
    assert public["scope"]["unclaimed"] == evidence["result"]["scope"]["unclaimed"] == [unclaimed_record()]
    decision.scope["unclaimed"] = []
    object.__setattr__(decision, "summary", "test; scope: " + verdict.scope_text(decision.scope))
    with pytest.raises(artifact.ArtifactError, match="scope differs"):
        artifact.write(tmp_path, "forged", decision, body, {})


def test_plan_reader_rejects_invalid_coverage_even_with_matching_digest():
    from test_deciding import seal
    plan = shared_plan()
    plan["coverage"] = [unclaimed_record(reason="refuted")]
    seal(plan)
    with pytest.raises(planning.PlanIntegrityError, match="invalid coverage"):
        planning.verify_plan(plan)


def test_plan_requires_coverage_even_when_resigned():
    from test_deciding import seal
    plan = shared_plan()
    plan.pop("coverage", None)
    seal(plan)
    with pytest.raises(planning.PlanIntegrityError, match="invalid coverage"):
        planning.verify_plan(plan)


def test_observe_rejects_changed_coverage_before_device_read(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from ansible.errors import AnsibleError
    from ansible.plugins.action import ActionBase
    from ansible_collections.converg.verify.plugins.action import observe
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    plan = planning.Plan(run_id=run.token)
    stored = {**plan.to_dict(), "digest": plan.digest()}
    stored["coverage"] = [unclaimed_record()]
    spool.write_document(run, "plan", stored)
    from support.ledger import anchor_run
    anchor_run(run)
    monkeypatch.setattr(ActionBase, "run", lambda *args, **kwargs: {})
    plugin = object.__new__(observe.ActionModule)
    plugin._task = SimpleNamespace(args={}, delegate_to="ios-01")
    plugin._connection = SimpleNamespace(socket_path="unused")
    try:
        with pytest.raises(AnsibleError, match="digest mismatch"):
            plugin.run(task_vars={})
    finally:
        spool.close_run()


@pytest.mark.parametrize("action,key", [("cisco.ios.ios_bgp_global", "neighbors"),
                                      ("arista.eos.eos_bgp_global", "neighbor")])
def test_capture_to_evidence_never_persists_unclaimed_values(tmp_path, monkeypatch, action, key):
    import json
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.callback.capture import CallbackModule
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact, spool
    from test_capture import make_result
    from test_deciding import seal
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path / "spool"))
    spool.close_run()
    spool.clear_capture_failure()
    callback = CallbackModule()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))
    # A canary planted in every unclaimed leaf, including a password field. Deliberately not
    # shaped like a credential: secret scanners flag such literals forever and the test only
    # needs a value distinctive enough to find if it ever escaped.
    secret = "canary-value-that-must-never-be-captured"
    callback.v2_runner_on_ok(make_result(action, "ios-01", {"state": "merged", "config": {
        "as_number": "65001", "router_id": secret,
        key: [{"neighbor_address": "10.100.0.2", "remote_as": "65002", "description": secret,
               "password_options": {"pass_key": secret}, "timers": {"keepalive": secret}}],
    }}))
    try:
        run = spool.require_run()
        assert secret not in json.dumps(spool.read_tasks(run))
        platform = "ios" if key == "neighbors" else "eos"
        plan, _ = planning.seal_capture(run, {"ios-01": {"ansible_network_os": platform}},
                                        preservation_enabled=False)
        stored = spool.read_document(run, "plan")
        planning.verify_plan(stored)
        assert len(plan.obligations) == 3
        # A real refutation and read failure must preserve the same sealed coverage.
        decision = deciding.reconcile(stored, [], run_id=run.token)
        assert decision.status == "FAIL"
        assert decision.coverage == stored["coverage"]
        written = artifact.write(tmp_path / "evidence", run.token, decision,
                                 deciding.build_body_and_counts(stored, [])[0], {})
        public = artifact.public_result(run.token, decision, written,
                                        {"tasks": 1, "obligations": 4, "observations": 0})
        assert secret not in json.dumps(public)
        for path in tmp_path.rglob("*"):
            if path.is_file():
                assert secret not in path.read_text()
        # Simulate a caller editing the copy after sealing; readers still use the stored record.
        plan.coverage.clear()
        assert spool.read_document(run, "plan")["coverage"] == decision.coverage
        damaged = deepcopy(stored)
        damaged["coverage"][0]["reason"] = "refuted"
        seal(damaged)
        assert deciding.reconcile(damaged, []).codes[0] == "INTEGRITY_FAILED"
    finally:
        spool.close_run()
        spool.clear_capture_failure()


def test_artifact_revalidates_mutated_coverage(tmp_path):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    decision = decide_observations([], [], [], coverage=[unclaimed_record()])
    decision.coverage.append(unclaimed_record(disposition="irrelevant", reason=None, value="SECRET"))
    with pytest.raises(artifact.ArtifactError, match="value-free"):
        artifact.write(tmp_path, "invalid", decision,
                       {"intent": [], "obligations": [], "observations": [], "reads": [],
                        "required_samples": 3}, {})


def test_public_result_revalidates_coverage_changed_after_writing(tmp_path):
    # Writing also checks the coverage as the planned coverage the evidence carries. The
    # public projection reads only the decision, so its own check must refuse the change.
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    decision = decide_observations([], [], [], coverage=[unclaimed_record()])
    written = artifact.write(tmp_path, "coverage", decision,
                             {"intent": [], "obligations": [], "observations": [], "reads": [],
                              "required_samples": 3}, {})
    decision.coverage.append(unclaimed_record(disposition="irrelevant", reason=None, value="SECRET"))
    with pytest.raises(artifact.ArtifactError, match="value-free"):
        artifact.public_result("coverage", decision, written, {"tasks": 1, "obligations": 0, "observations": 0})


def test_scope_reader_revalidates_availability_reasons():
    decision = decide_observations([], [], [], coverage=[unclaimed_record()])
    decision.scope["unclaimed"][0]["reason"] = "refuted"
    with pytest.raises(ValueError, match="evidence availability"):
        verdict.validate_scope(decision.scope, decision.summary, None, "FAIL")


def test_unsupported_class_is_nonblocking():
    from ansible_collections.converg.verify.plugins.plugin_utils import classify
    assert classify.BLOCKING_CLASSES == {classify.AUTOMATION_FAILED, classify.CHECK_MODE_CONFIG,
                                        classify.PLATFORM_CONFLICT}


def test_summary_counts_unclaimed_leaves():
    decision = decide_observations([], [], [], coverage=[
        unclaimed_record(path="config.router_id", reason="no_admission_for_leaf")])
    assert "0 unclaimed tasks, 1 unclaimed leaf" in decision.summary


def test_verdict_constructor_rejects_outcome_as_availability():
    with pytest.raises(ValueError, match="evidence availability"):
        verdict.Verdict(status="FAIL", summary="test",
                        coverage=[unclaimed_record(reason="refuted")])


def test_invalid_coverage_is_rejected_before_evaluation(monkeypatch):
    calls = []
    original = verdict._decide

    def evaluate(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(verdict, "_decide", evaluate)
    item = session_claim()
    decision = decide_observations([item], [], [], coverage=[unclaimed_record(reason="refuted")])
    assert calls == []
    assert decision.status == "FAIL"
    assert decision.codes == ["INTEGRITY_FAILED"]
    assert decision.scope["intent"]["obligations"] == [item.obligation_id]
    assert decision.scope["unclaimed"] == []


def test_invalid_coverage_failure_does_not_republish_untrusted_records():
    item = session_claim()
    decision = decide_observations([item], [], [], coverage=[unclaimed_record(reason="refuted")])
    assert decision.status == "FAIL"
    assert decision.coverage == []
    assert decision.scope["intent"]["obligations"] == [item.obligation_id]


@pytest.mark.parametrize("failure", ["missing", "Idle"])
def test_evaluator_cannot_shrink_its_obligation_input(monkeypatch, failure):
    original = verdict._decide

    def forget_last(obligations, index, *args, **kwargs):
        obligations.pop()
        return original(obligations, index, *args, **kwargs)

    good = session_claim()
    bad = replace(good, rows=(), obligation_id="bbbbbbbbbbbbbbbb", device="ios-02",
                  reads=(bgp_read("ios-02").read, detail_read("ios-02").read))
    items = [good, bad]
    observations = [Observation(**item) for item in fragment()["observations"]]
    assert decide_observations([good], observations, []).status == "PASS"
    if failure == "Idle":
        observations.extend(Observation(**item) for item in
                            fragment(device="ios-02", state="Idle")["observations"])
    monkeypatch.setattr(verdict, "_decide", forget_last)
    decision = decide_observations(items, observations, [])
    assert decision.status == "FAIL"
    assert decision.codes == ["INTEGRITY_FAILED"]
    assert decision.scope["intent"]["obligations"] == [good.obligation_id, bad.obligation_id]
    assert items == [good, bad]


def test_the_reference_names_every_closed_availability_reason():
    from pathlib import Path

    from ansible_collections.converg.verify.plugins.plugin_utils import coverage

    reference = Path(__file__).parents[2] / "docs/design/reference/scoped-pass-coverage.md"
    text = " ".join(reference.read_text().split())
    assert [reason for reason in sorted(coverage.AVAILABILITY_REASONS) if f"`{reason}`" not in text] == []
