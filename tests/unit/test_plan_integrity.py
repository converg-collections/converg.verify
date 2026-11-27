from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import observe
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    deciding,
    planning,
    spool,
)
from read_fixtures import decide_observations, detail_record, record
from support.ledger import anchor_run


def document():
    plan = planning.Plan(run_id="test", devices=["ios-01"])
    return {**plan.to_dict(), "digest": plan.digest()}


@pytest.mark.parametrize("field,value", [
    ("obligations", []),
    ("sampling_policy", {"required_samples": 1, "deadline": 0}),
    ("problems", []),
])
def test_changed_plan_fails_integrity(field, value):
    plan = planning.Plan(problems=[("AUTOMATION_FAILED", "unsupported task")])
    stored = {**plan.to_dict(), "digest": plan.digest()}
    if field == "obligations":
        stored["obligations"] = [{"kind": "bgp.session.established"}]
        import json
        from hashlib import sha256
        stored["digest"] = sha256(json.dumps(
            {k: v for k, v in stored.items() if k != "digest"},
            sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
    stored[field] = value
    result = deciding.reconcile(stored, [])
    assert result.status == "FAIL"
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "digest mismatch" in result.summary


def test_untampered_plan_verifies():
    planning.verify_plan(document())


def test_observe_rejects_changed_plan_before_reading(monkeypatch, tmp_path):
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    stored = deepcopy(document())
    stored["sampling_policy"]["required_samples"] = 1
    stored["sampling_policy"]["deadline"] = 0
    spool.write_document(run, "plan", stored)
    anchor_run(run)
    monkeypatch.setattr(ActionBase, "run", lambda *a, **kw: {})
    plugin = object.__new__(observe.ActionModule)
    plugin._task = SimpleNamespace(args={}, delegate_to="ios-01")
    plugin._connection = SimpleNamespace(socket_path="unused")
    try:
        with pytest.raises(AnsibleError, match="integrity failed: digest mismatch"):
            plugin.run(task_vars={})
    finally:
        spool.close_run()


def test_plan_problems_are_part_of_the_digest():
    plan = planning.Plan(problems=[("AUTOMATION_FAILED", "task one")])
    original = plan.digest()
    assert plan.to_dict()["problems"] == [{"code": "AUTOMATION_FAILED", "detail": "task one"}]
    plan.problems[0] = ("AUTOMATION_FAILED", "task two")
    assert plan.digest() != original
    plan.problems.clear()
    assert plan.digest() != original


@pytest.mark.parametrize("stored", [None, [], "not a plan", {"devices": []}])
def test_malformed_or_unsigned_plan_is_an_integrity_error(stored):
    with pytest.raises(planning.PlanIntegrityError, match="integrity failed"):
        planning.verify_plan(stored)


def test_stored_plan_tampering_cannot_turn_idle_failure_into_pass(tmp_path, monkeypatch):
    import hashlib
    import json
    from pathlib import Path

    from ansible_collections.converg.verify.plugins.action import decide
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters, packs
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Obligation,
        Observation,
    )

    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(base_dir=tmp_path / "spool")
    adapter = adapters.for_action("cisco.ios.ios_bgp_global")
    fields = adapter.extract({"state": "merged", "config": {
        "as_number": "65001", "neighbors": [
            {"neighbor_address": "10.100.0.2", "remote_as": "65002"},
        ],
    }})
    spool.append_task(run, {"sequence": 1, "host": "ios-01", "action": adapter.action,
                            "fields": fields})
    try:
        plan, _ = planning.seal_capture(run, {"ios-01": {"ansible_network_os": "ios"}})
        pack = packs.for_platform("cisco.ios.ios")
        value = bindings.normalize(pack.platform, "bgp.summary", (
            Path(__file__).parent / "fixtures" / "ios_bgp_summary_idle.txt"
        ).read_text())
        from read_fixtures import timing
        started = plan.observation_started_at + plan.sampling_policy.initial_delay
        # The session claim's neighbor detail read shows no timer, so the summary decides the claim.
        observations = [record(value, count=1, bracket=timing(started, started)).to_dict(),
                        detail_record(count=1, bracket=timing(started, started)).to_dict()]
        fragment = {"device": "ios-01", "plan_digest": plan.digest(),
                    "observations": observations}
        stored = spool.read_document(run, "plan")
        original = deciding.reconcile(stored, [fragment])
        assert original.codes == ["CONVERGENCE_TIMEOUT"]
        planning.verify_plan(stored)
        print(f"untampered: digest matches; {original.status} {original.codes[0]}")
        stored["obligations"] = [item for item in stored["obligations"] if item["kind"] not in {
            "bgp.session.established", "bgp.neighbor.configured",
        }]
        stored["sampling_policy"].update(required_samples=1, deadline=0)
        fragment["observations"] = observations
        # These weakened obligations alone accept Idle, so integrity must stop the decision.
        weakened = decide_observations([Obligation(**item) for item in stored["obligations"]],
                                  [Observation(**item) for item in fragment["observations"]], [])
        assert weakened.status == "PASS"
        (run.path / "plan.json").write_text(json.dumps(stored))
        recomputed = hashlib.sha256(json.dumps(
            {k: v for k, v in stored.items() if k != "digest"},
            sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        assert recomputed != stored["digest"] == plan.digest()
        from ansible_collections.converg.verify.plugins.plugin_utils import observing
        spool.write_document(run, observing.observation_document_name("ios-01"), fragment)
        monkeypatch.setattr(ActionBase, "run", lambda *a, **kw: {})
        plugin = object.__new__(decide.ActionModule)
        plugin._task = SimpleNamespace(args={"artifact_dir": str(tmp_path / "evidence")})
        anchor_run(run)
        result = plugin.run(task_vars={})["converg_result"]
        assert result["status"] == "FAIL"
        assert result["failure_codes"][0] == "INTEGRITY_FAILED"
        assert "digest mismatch" in result["summary"]
        assert list((tmp_path / "evidence").glob("*.json"))
        print(f"tampered: stored {stored['digest'][:8]}, recomputed {recomputed[:8]}")
        print(result["summary"])
    finally:
        spool.close_run()


def test_identical_plans_from_different_runs_reject_replayed_fragments():
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Obligation,
        ReadInstance,
    )
    from test_deciding import fragment, shared_plan

    shared = shared_plan()
    first = planning.Plan(reads=[ReadInstance.from_dict(r) for r in shared["reads"]], run_id="first", observation_started_at=0, devices=shared["devices"], packs=shared["packs"],
                          obligations=[Obligation(**item) for item in shared["obligations"]],
                          intents=[AssertionSet.from_dict(item, categories.get(item["category"])) for item in shared["intents"]])
    from dataclasses import replace
    second = replace(first, run_id="second")
    evidence = fragment(digest=first.digest())
    old = {**first.to_dict(), "digest": first.digest()}
    current = {**second.to_dict(), "digest": second.digest()}
    assert deciding.reconcile(old, [evidence], run_id="first").status == "PASS"
    assert first.digest() != second.digest()
    replayed = deciding.reconcile(current, [evidence], run_id="second")
    assert replayed.status == "FAIL"
    assert replayed.codes[0] == "INTEGRITY_FAILED"
    assert "different sealed plan" in replayed.summary


def test_copied_plan_cannot_be_used_in_another_run():
    stored = document()
    with pytest.raises(planning.PlanIntegrityError, match="different run identity"):
        planning.verify_plan(stored, run_id="another")


@pytest.mark.parametrize("identity", [None, "", " ", 123])
def test_sealed_plan_requires_run_identity(identity):
    plan = planning.Plan(run_id=identity)
    with pytest.raises(planning.PlanIntegrityError, match="missing run identity"):
        planning.verify_plan({**plan.to_dict(), "digest": plan.digest()})
