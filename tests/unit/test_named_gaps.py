"""Named capture gaps survive sealing and publication without becoming claims."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.callback.capture import CallbackModule
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    classify,
    coverage,
    deciding,
    planning,
    spool,
)
from read_fixtures import decide_observations
from test_capture import make_result
from test_classify import IOS_ACTION, NETWORK_HOSTS, config_fields, task
from test_seal_logic import HOSTVARS, bgp_task
from test_verdict import normalized_value, observations_for


@pytest.fixture(autouse=True)
def reset_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def publish(tmp_path, plan, observations):
    decision = decide_observations(plan.obligations, observations, plan.problems, coverage=plan.coverage)
    if not plan.run_id:
        plan.run_id = "named"
    sealed = {**plan.to_dict(), "digest": plan.digest()}
    body, _ = deciding.build_body_and_counts(sealed, [
        {"observations": [item.to_dict() for item in observations]}])
    written = artifact.write(tmp_path, "named", decision, body, {})
    public = artifact.public_result("named", decision, written,
                                    {"tasks": 2, "obligations": len(plan.obligations),
                                     "observations": len(observations)})
    return decision, public, written


@pytest.mark.parametrize("gap", ["no_log", "unknown_action"])
def test_unclaimed_device_reaches_published_result(tmp_path, monkeypatch, gap):
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path / "spool"))
    callback = CallbackModule()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))
    args = {"state": "merged", "config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.100.0.2", "remote_as": "65002"}]}}
    callback.v2_runner_on_ok(make_result(IOS_ACTION, "ios-01", args))
    callback.v2_runner_on_ok(make_result(
        IOS_ACTION if gap == "no_log" else "cisco.ios.ios_config", "controller", args,
        delegate_to="ios-02", no_log=gap == "no_log"))
    run = spool.require_run()
    plan, _ = planning.seal_capture(run, {**HOSTVARS, "ios-02": {"ansible_network_os": "ios"}},
                                    preservation_enabled=False)
    planning.verify_plan(spool.read_document(run, "plan"))
    # Only obligations select reads; naming a gap must not invent a device read.
    assert plan.devices == ["ios-01"]
    decision, public, written = publish(tmp_path / "evidence", plan,
                                        observations_for(plan.obligations))
    assert public["status"] == "PASS"
    assert public["affected_devices"] == ["ios-01", "ios-02"]
    assert public["scope"]["intent"]["devices"] == ["ios-01", "ios-02"]
    assert public["scope"]["unclaimed"] == [{
        "sequence": 1, "device": "ios-01", "action": IOS_ACTION, "path": None,
        "disposition": "unclaimed",
        "reason": "written_leaf_and_alias_checks_skipped_non_mapping",
    }, {
        "sequence": 2, "device": "ios-02", "action": IOS_ACTION if gap == "no_log"
        else "cisco.ios.ios_config", "path": None, "disposition": "unclaimed",
        "reason": "arguments_withheld" if gap == "no_log" else "no_adapter_for_action"}]
    assert "2 unclaimed tasks, 0 unclaimed leaves on 2 devices" in decision.summary
    assert '"ios-02"' in written.path.read_text()


@pytest.mark.parametrize("case,reason", [
    ("template", "host_unresolved"), ("undeclared", "host_not_declared"),
    ("no_log", "arguments_withheld"), ("empty", "no_subject_in_scope"),
])
def test_capture_decides_exact_availability_reason(case, reason):
    record = task(IOS_ACTION, fields=config_fields())
    if case == "template":
        record = task(IOS_ACTION, host="{{ target }}", fields=config_fields())
    elif case == "undeclared":
        record = task(IOS_ACTION, host="ios-02", fields=config_fields())
    elif case == "no_log":
        record = replace(record, fields={}, args_available=False)
    else:
        fields = config_fields()
        fields["neighbors"] = []
        record = replace(record, fields=fields)
    classification = classify.classify(record, NETWORK_HOSTS)
    assert classification.klass == classify.UNSUPPORTED
    assert classification.availability_reason == reason
    records = classify.coverage_for(record, classification)
    assert all(r["reason"] == reason for r in records)
    assert all(r["device"] == record.host for r in records)
    coverage.validate(records)


def test_coverage_copies_classification_reason_without_reinferring():
    record = task(IOS_ACTION, fields=config_fields())
    result = classify.Classification(classify.UNSUPPORTED, "Already classified", "arguments_withheld")
    assert {r["reason"] for r in classify.coverage_for(record, result)} == {"arguments_withheld"}


@pytest.mark.parametrize("klass,reason", [(classify.UNSUPPORTED, None),
                                         (classify.UNSUPPORTED, "refuted"),
                                         (classify.READ_ONLY, "arguments_withheld")])
def test_classification_owns_availability_reason(klass, reason):
    with pytest.raises(ValueError, match="availability reason"):
        classify.Classification(klass, "test", reason)


def test_platform_conflict_blocks_a_run_with_other_proven_work(tmp_path):
    good = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    conflict = bgp_task(2, "eos-01", "10.100.0.2", "65002", "65001")
    conflict["host"] = "ios-01"
    plan = planning.build_plan([good, conflict], HOSTVARS, preservation_enabled=False)
    records = [r for r in plan.coverage if r["sequence"] == 2]
    assert records and all(r["disposition"] == "blocking" and r["reason"] is None for r in records)
    decision, public, _ = publish(tmp_path, plan, observations_for(plan.obligations))
    assert public["status"] == "FAIL"
    assert decision.codes == ["INTEGRITY_FAILED"]
    assert all(f.status == "met" for f in decision.findings)
    assert "is for arista.eos.eos" in decision.summary
    assert "declares cisco.ios.ios" in decision.summary
    assert "sealed plan integrity failed" not in decision.summary


@pytest.mark.parametrize("case", ["space_key", "int_key", "bool_key", "dotted_key",
                                 "empty_action", "hyphen_action"])
@pytest.mark.parametrize("failed", [False, True])
def test_unspellable_capture_seals_valid_task_coverage(tmp_path, case, failed):
    record = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    record["failed"] = failed
    if case.endswith("action"):
        record["action"] = "" if case == "empty_action" else "vendor.os.bad-action"
        record["fields"] = {}
    else:
        key = {"space_key": "bad key", "int_key": 12, "bool_key": True,
               "dotted_key": "neighbors.remote_as"}[case]
        record["fields"] = adapters.for_action(IOS_ACTION).extract({
            "state": "merged", "config": {"as_number": "65001", key: "not-a-value-to-publish",
            "neighbors": [{"neighbor_address": "10.100.0.2", "remote_as": "65002"}]}})
    run = spool.open_run(base_dir=tmp_path / "spool")
    spool.append_task(run, record)
    plan, _ = planning.seal_capture(run, HOSTVARS, preservation_enabled=False)
    stored = spool.read_document(run, "plan")
    planning.verify_plan(stored)
    base = plan.coverage[0]
    assert base["device"] == "ios-01" and base["path"] is None
    assert base["disposition"] == ("blocking" if failed else "unclaimed")
    if case.endswith("action"):
        assert base["action"] is None
        assert len(plan.coverage) == 1
    elif not failed:
        assert base["reason"] == "no_admission_for_leaf"
        assert any(r["path"] == "config.neighbors[0].remote_as"
                   and r["disposition"] == "verified" for r in plan.coverage)
    decision, public, _ = publish(tmp_path / "evidence", plan, observations_for(plan.obligations))
    assert "INTEGRITY_FAILED" not in decision.codes
    if failed:
        assert public["status"] == "FAIL"
        assert decision.codes == ["AUTOMATION_FAILED", "NO_VERIFIABLE_INTENT"]
    assert "not-a-value-to-publish" not in str(stored)


def test_seal_validates_coverage_before_writing(tmp_path, monkeypatch):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    original = classify.coverage_for

    def malformed(*args):
        records = original(*args)
        records[0]["reason"] = "refuted"
        return records

    monkeypatch.setattr(classify, "coverage_for", malformed)
    with pytest.raises(ValueError, match="only unclaimed"):
        planning.seal_capture(run, HOSTVARS)
    assert not (run.path / "plan.json").exists()


def test_seal_validates_the_final_coverage_before_writing(tmp_path, monkeypatch):
    """Rows the plan builder hands back are checked again before the seal writes them."""
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    original = planning.build_plan

    def malformed(*args, **kwargs):
        plan = original(*args, **kwargs)
        plan.coverage[0]["reason"] = "refuted"
        return plan

    monkeypatch.setattr(planning, "build_plan", malformed)
    with pytest.raises(ValueError, match="only unclaimed"):
        planning.seal_capture(run, HOSTVARS)
    assert not (run.path / "plan.json").exists()


def test_missing_neighbor_diagnostic_distinguishes_absence_from_wrong_as(tmp_path):
    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")],
                               HOSTVARS, preservation_enabled=False)
    for missing in (True, False):
        value = deepcopy(normalized_value())
        if missing:
            value["neighbors"].pop("10.100.0.2")
        else:
            value["neighbors"]["10.100.0.2"]["remote_as"] = 65099
        decision, _, _ = publish(tmp_path / str(missing), plan,
                                  observations_for(plan.obligations, value=value))
        neighbor_id = next(o.obligation_id for o in plan.obligations
                           if o.kind == "bgp.neighbor.configured")
        finding = next(f for f in decision.findings if f.obligation_id == neighbor_id)
        assert finding.code == "STATE_MISMATCH"
        if missing:
            assert finding.detail == (
                "neighbor 10.100.0.2 has no row in the IPv4 unicast summary on ios-01; "
                "it is either not configured or not activated in IPv4 unicast, "
                "and this read cannot tell which.")
        else:
            assert finding.detail == "neighbor 10.100.0.2 reports a different remote AS; observed remote_as: 65099"


@pytest.mark.parametrize("key", [12, True, "bad key"])
def test_non_string_top_level_key_reaches_safe_seal(tmp_path, monkeypatch, key):
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path / "spool"))
    callback = CallbackModule()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))
    callback.v2_runner_on_failed(make_result(IOS_ACTION, "ios-01", {
        "state": "merged", key: "not-a-value-to-publish", "config": {"as_number": "65001",
        "neighbors": [{"neighbor_address": "10.100.0.2", "remote_as": "65002"}]}}))
    assert not callback.capture_failed
    run = spool.require_run()
    plan, _ = planning.seal_capture(run, HOSTVARS, preservation_enabled=False)
    planning.verify_plan(spool.read_document(run, "plan"))
    assert plan.problems[0][0] == "AUTOMATION_FAILED"
    assert plan.coverage[0]["disposition"] == "blocking"
    assert "not-a-value-to-publish" not in str(plan.to_dict())
