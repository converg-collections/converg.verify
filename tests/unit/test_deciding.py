from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import enforce as enforce_action
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
from read_fixtures import bgp_read, decide_observations, detail_read, detail_record, record, timing
from support.ledger import anchor_run

OBLIGATION_ID = "aaaaaaaaaaaaaaaa"
PLAN = {
    "run_id": "test",
    "observation_started_at": 0,
    "coverage": [],
    "preservation": {"enabled": False, "started_monotonic": None, "excluded": {}},
    "digest": "d1",
    "devices": ["ios-01"],
    "reads": [bgp_read().to_dict(), detail_read().to_dict()],
    "obligations": [
        {
            "obligation_id": OBLIGATION_ID,
            "device": "ios-01",
            "kind": "bgp.session.established",
            "category": bgp.CATEGORY.name,
            "cell": bgp.CELL.to_dict(),
            "peer": "10.100.0.2",
            "expected": {"remote_as": 65002, "graceful_timer": "none"},
            "required_samples": 3,
            "reads": [bgp_read().read, detail_read().read],
        },
    ],
    "intents": [],
    "sampling_policy": SamplingPolicy().to_dict(),
    "problems": [],
    "packs": {"ios-01": "cisco.ios.ios"},
}


def seal(plan):
    plan["digest"] = hashlib.sha256(json.dumps(
        {k: v for k, v in plan.items() if k != "digest"},
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    return plan


from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

for item in PLAN['obligations']:
    item['rows'] = [row.to_dict() for row in bgp.rows_for(Obligation(**item))]
seal(PLAN)


def fragment(
    *, device="ios-01", observation_device=None, read=None,
    state="Established", digest=PLAN["digest"], samples=3,
):
    value = {"local_as": 65001, "neighbors": {"10.100.0.2": {
        "state": state, "remote_as": 65002, "prefixes": 2 if state == "Established" else None}}}
    observation = record(value, device=observation_device or device, count=max(1, samples)).to_dict()
    for number, acquisition in enumerate(observation["rounds"]):
        acquisition["timing"] = timing(5 + 5 * number, 5 + 5 * number)
    if read is not None:
        observation["read"] = read
    detail = detail_record(device=observation_device or device, count=max(1, samples)).to_dict()
    for number, acquisition in enumerate(detail["rounds"]):
        acquisition["timing"] = timing(5 + 5 * number, 5 + 5 * number)
    return {"device": device, "plan_digest": digest, "observations": [observation, detail]}


@pytest.fixture(autouse=True)
def _reset_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def action(module, monkeypatch, *, args=None):
    monkeypatch.setattr(ActionBase, "run", lambda self, *pos, **kw: {})
    instance = object.__new__(module.ActionModule)
    instance._task = SimpleNamespace(args=args or {})
    return instance


def sealed_plan(run, public_verdict):
    """Seal a plan whose obligations cover exactly the verdict's declared domains."""
    intent = ((public_verdict or {}).get("scope") or {}).get("intent", {})
    domains = intent.get("domains", [])
    # Carry the verdict's own identifiers, so the plan is the truthful one the verdict
    # came from rather than a differently named plan that happens to have the same shape.
    identifiers = list(intent.get("obligations", []))
    obligations, taken = [], 0
    for domain in domains:
        for _ in range(domain["obligations"]):
            identifier = (identifiers[taken] if taken < len(identifiers)
                          else f"{taken:016x}")
            taken += 1
            obligations.append({"obligation_id": identifier, "device": "ios-01", "kind": "k",
                                "peer": "10.0.0.1", "cell": domain["cell"],
                                "category": domain["category"]})
    devices = sorted({"ios-01", *intent.get("devices", [])})
    plan = {"run_id": run.token, "obligations": obligations, "coverage": [],
            "intents": [], "devices": devices, "problems": [], "packs": {}}
    payload = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**plan, "digest": hashlib.sha256(payload).hexdigest()}


def stored_run(tmp_path, public_verdict=None, plan_from=None):
    """Store a verdict beside a sealed plan.

    `plan_from` seals the plan from a different verdict than the one stored, so a
    test can tamper with the stored verdict and leave the sealed plan truthful.
    """
    run = spool.open_run(base_dir=tmp_path / "spool")
    if public_verdict is not None:
        public_verdict = deepcopy(public_verdict)
        directory = run.path / "artifacts"
        directory.mkdir()
        filename = f"converg-{run.token}.json"
        (directory / filename).write_text("{}")
        public_verdict["artifact"] = {"filename": filename,
                                      "body_sha256": hashlib.sha256(b"{}").hexdigest()}
        spool.seal_run(run)
        spool.write_document(run, "verdict", {**public_verdict, "run_id": run.token})
        spool.write_document(run, "plan", sealed_plan(run, plan_from or public_verdict))
        anchor_run(run)
    return run


def decided_run(tmp_path, monkeypatch, plan=None, fragments=None):
    """Store genuine evidence and publish its verdict through the decide action."""
    run = spool.open_run(base_dir=tmp_path / "spool")
    spool.seal_run(run)
    plan = seal({**deepcopy(PLAN if plan is None else plan), "run_id": run.token})
    spool.write_document(run, "plan", plan)
    for item in deepcopy([fragment()] if fragments is None else fragments):
        item["plan_digest"] = plan["digest"]
        spool.write_document(run, observing.observation_document_name(item["device"]), item)
    anchor_run(run)
    action(decide_action, monkeypatch).run()
    anchor_run(run)
    return run


def failed_public_verdict() -> dict:
    decision = decide_observations([], [], [("CONVERGENCE_TIMEOUT", "the session did not converge")])
    return {
        "schema_version": "converg.v1",
        "run_id": "0123456789abcdef0123456789abcdef",
        "status": "FAIL",
        "summary": decision.summary,
        "scope": decision.scope,
        "failure_codes": ["CONVERGENCE_TIMEOUT"],
        "counts": {"tasks": 1, "obligations": 1, "observations": 1},
        "affected_devices": ["ios-01"],
        "vendors": ["cisco.ios.ios"],
        "artifact": {
            "filename": "converg-result.json",
            "body_sha256": "0" * 64,
        },
    }


def test_body_builder_preserves_dict_filters_and_record_order():
    from collections import UserDict

    first, second = fragment()["observations"][0], fragment(state="Idle")["observations"][0]
    fragments = [None, UserDict({"observations": [second]}), {},
                 {"observations": [None, first, UserDict(second), "invalid"]},
                 {"observations": [second, {}]}]
    body, counts = deciding.build_body_and_counts(PLAN, fragments)
    assert body == {"reads": PLAN["reads"], "intent": PLAN["intents"], "obligations": PLAN["obligations"],
                    "observations": [first, second, {}]}
    assert counts == {"obligations": 1, "observations": 3}
    assert deciding.build_body_and_counts({}, []) == (
        {"intent": [], "obligations": [], "observations": [], "reads": []},
        {"obligations": 0, "observations": 0},
    )


def test_a_converged_run_passes():
    decision = deciding.reconcile(PLAN, [fragment()])

    assert decision.status == "PASS"


def test_a_down_session_fails_with_a_timeout():
    decision = deciding.reconcile(PLAN, [fragment(state="Idle", samples=0)])

    assert decision.status == "FAIL"
    assert "CONVERGENCE_TIMEOUT" in decision.codes


def test_a_missing_device_fragment_fails_and_names_the_device():
    decision = deciding.reconcile(PLAN, [])

    assert decision.status == "FAIL"
    assert "OBSERVATION_FAILED" in decision.codes
    assert "ios-01" in decision.summary


def test_a_stale_fragment_from_a_different_plan_is_an_integrity_failure():
    decision = deciding.reconcile(PLAN, [fragment(digest="another")])

    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_a_duplicate_fragment_for_one_device_is_an_integrity_failure():
    decision = deciding.reconcile(PLAN, [fragment(), fragment()])

    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_a_stray_fragment_for_a_device_outside_the_plan_is_an_integrity_failure():
    decision = deciding.reconcile(PLAN, [fragment(), fragment(device="ios-99")])

    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_an_observation_for_a_read_outside_the_plan_is_an_integrity_failure():
    decision = deciding.reconcile(
        PLAN,
        [fragment(read="bbbbbbbbbbbbbbbb")],
    )

    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_an_observation_cannot_be_substituted_between_device_fragments():
    plan = deepcopy(PLAN)
    plan["devices"] = ["eos-01", "ios-01"]
    seal(plan)
    decision = deciding.reconcile(
        plan,
        [
            fragment(device="ios-01", observation_device="eos-01"),
            {"device": "eos-01", "plan_digest": plan["digest"], "observations": []},
        ],
    )

    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes


def test_plan_problems_are_carried_into_the_decision():
    plan = deepcopy(PLAN)
    plan["problems"] = [{"code": "CHECK_MODE_ONLY", "detail": "check mode on ios-01"}]

    seal(plan)
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])

    assert decision.status == "FAIL"
    assert "CHECK_MODE_ONLY" in decision.codes


def test_decide_publishes_a_complete_fail_result_without_failing_the_task(
    tmp_path,
    monkeypatch,
):
    run = spool.open_run(base_dir=tmp_path / "spool")
    spool.seal_run(run)
    plan = seal({**deepcopy(PLAN), "run_id": run.token})
    spool.write_document(run, "plan", plan)
    spool.write_document(
        run,
        observing.observation_document_name("ios-01"),
        fragment(state="Idle", samples=0, digest=plan["digest"]),
    )
    plugin = action(
        decide_action,
        monkeypatch,
        args={"artifact_dir": str(tmp_path / "artifacts")},
    )

    anchor_run(run)
    result = plugin.run(task_vars={"converg_result": {"status": "PASS"}})

    assert result.get("failed") is not True
    assert result["converg_result"]["status"] == "FAIL"
    assert result["converg_result"]["failure_codes"] == ["CONVERGENCE_TIMEOUT"]
    assert result["converg_result"]["counts"] == {
        "tasks": 0,
        "obligations": 1,
        "observations": 2,
    }
    assert result["converg_result"]["artifact"]["filename"]
    assert result["converg_result"]["artifact"]["body_sha256"]
    assert spool.read_document(run, "verdict") == result["converg_result"]

    anchor_run(run, evidence_path=result["converg_evidence_path"])
    gate = action(enforce_action, monkeypatch)
    with pytest.raises(AnsibleError, match="CONVERGENCE_TIMEOUT"):
        gate.run(task_vars={"converg_result": {"status": "PASS"}})


def test_a_playbook_variable_named_like_the_result_cannot_forge_a_pass(
    tmp_path,
    monkeypatch,
):
    stored_run(tmp_path, failed_public_verdict())
    plugin = action(enforce_action, monkeypatch)

    with pytest.raises(AnsibleError, match="did not pass"):
        plugin.run(
            task_vars={
                "converg_result": {"status": "PASS"},
                "converg_status": "PASS",
            }
        )


def test_a_registered_result_claiming_pass_cannot_forge_a_pass(tmp_path, monkeypatch):
    stored_run(tmp_path, failed_public_verdict())
    plugin = action(enforce_action, monkeypatch)

    with pytest.raises(AnsibleError, match="did not pass"):
        plugin.run(
            task_vars={
                "decide_result": {
                    "status": "PASS",
                    "converg_result": {"status": "PASS"},
                }
            }
        )


def test_a_failed_spool_verdict_fails_regardless_of_input(tmp_path, monkeypatch):
    stored_run(tmp_path, failed_public_verdict())
    plugin = action(enforce_action, monkeypatch)

    with pytest.raises(AnsibleError, match="CONVERGENCE_TIMEOUT"):
        plugin.run(
            task_vars={
                "status": "PASS",
                "failure_codes": [],
                "artifact": {"filename": "forged.json"},
            }
        )


def test_enforce_fails_closed_when_the_decide_step_did_not_run(tmp_path, monkeypatch):
    stored_run(tmp_path)
    plugin = action(enforce_action, monkeypatch)

    with pytest.raises(AnsibleError, match="decide step did not run"):
        plugin.run(task_vars={"converg_result": {"status": "PASS"}})


@pytest.mark.parametrize("pack,version", [
    ("converg.verify.eos", "999.0.0"),
    ("converg.verify.eos", "0.1.0"),
    ("converg.verify.ios", "999.0.0"),
])
def test_fragment_pack_must_match_planned_platform(pack, version):
    observed = fragment()
    observed["observations"][0].update(pack=pack, pack_version=version)
    decision = deciding.reconcile(PLAN, [observed])
    assert decision.status == "FAIL"
    assert decision.codes[0] == "INTEGRITY_FAILED"
    assert "pack identity or version" in decision.summary
    assert "ios-01" in decision.summary


@pytest.mark.parametrize("planned_packs", [None, {}, {"ios-01": "unknown"}])
def test_observations_without_a_planned_pack_fail_integrity(planned_packs):
    plan = seal({**deepcopy(PLAN), "packs": planned_packs})
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert decision.status == "FAIL"
    assert decision.codes[0] == "INTEGRITY_FAILED"
    assert "planned platform" in decision.summary
