"""An unread task is availability coverage; readable work still reaches enforcement."""
import json
from dataclasses import replace
from types import SimpleNamespace

import bgp_detail
import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.action import seal as seal_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    classify,
    deciding,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp, ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
from support.ledger import anchor_run
from test_artifact import a_body, a_verdict
from test_deciding import action, decide_action, enforce_action
from test_seal_logic import HOSTVARS, bgp_task
from test_sealed_reads import FIXTURES

UNREAD = Cell.from_dict({**bgp.CELL.to_dict(), "vrf": "unread"})


class TwoCellAdapter:
    """A probe intake with an additional cell but the existing certified read."""

    def __init__(self, original):
        self.original = original
        self.converted = []

    def __getattr__(self, name):
        return getattr(self.original, name)

    def subject_keys(self, device, fields):
        return tuple(replace(key, cell=UNREAD) if key.key == "10.100.0.3" else key
                     for key in self.original.subject_keys(device, fields))

    def to_assertions(self, device, fields, binding):
        self.converted.append(device)
        for key in self.subject_keys(device, fields):
            binding.read("bgp.summary", key.cell)
        return self.original.to_assertions(device, fields, binding)


@pytest.fixture
def partial_binding(monkeypatch):
    original = ios_bgp.BINDING
    adapter = TwoCellAdapter(next(iter(original.adapters.values())))
    changed = replace(original, adapters={adapter.action: adapter})
    registry = bindings._build_registry([
        SimpleNamespace(__name__="partial_bgp", BINDING=changed), eos_bgp])
    monkeypatch.setattr(bindings, "REGISTRY", registry)
    monkeypatch.setattr(bindings, "_READ_REGISTRY", bindings._build_read_registry(registry))
    monkeypatch.setattr(adapters, "_ADAPTERS", adapters._build_dispatch())
    return adapter


def mixed_task():
    record = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    record["task_name"] = "configure two cells"
    record["fields"] = adapters.for_action(record["action"]).extract({
        "state": "merged", "config": {"as_number": "65001", "neighbors": [
            {"neighbor_address": "10.100.0.2", "remote_as": "65002"},
            {"neighbor_address": "10.100.0.3", "remote_as": "65003"}]}})
    return record


def test_unread_cell_is_named_before_assertion_conversion(partial_binding):
    task = planning.captured_task(mixed_task())
    assert [key.cell for key in partial_binding.subject_keys(task.host, task.to_dict()["fields"])] == [bgp.CELL, UNREAD]
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.klass == classify.UNSUPPORTED
    assert result.availability_reason == "no_reader_for_cell"
    assert partial_binding.converted == []
    for detail in ("task 1", "configure two cells", task.host, partial_binding.platform,
                   "afi ipv4", "safi unicast", "vrf unread"):
        assert detail in result.reason
    coverage = classify.coverage_for(task, result)
    assert any(item["path"] == "config.neighbors[0].remote_as" for item in coverage)
    assert all(item["disposition"] == "unclaimed" and item["reason"] == "no_reader_for_cell"
               for item in coverage)


@pytest.mark.parametrize("case,reason", [
    ("arguments", "arguments_withheld"), ("state", "unsupported_state"),
    ("invalid", "no_admission_for_leaf"), ("shape", "no_admission_for_leaf"),
])
def test_existing_availability_checks_precede_unread_cells(partial_binding, monkeypatch, case, reason):
    task = planning.captured_task(mixed_task())
    if case == "arguments":
        task = replace(task, args_available=False, fields=task.to_dict()["fields"])
    elif case == "state":
        task = replace(task, fields={**task.to_dict()["fields"], "state": "deleted"})
    elif case == "invalid":
        monkeypatch.setattr(partial_binding, "invalid_fields", lambda fields: ("remote_as",))
    else:
        monkeypatch.setattr(partial_binding, "supports", lambda fields: False)
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.availability_reason == reason
    assert partial_binding.converted == []


@pytest.mark.parametrize("refuted", [False, True], ids=["pass", "refuted"])
def test_unread_task_keeps_readable_task_verifying_through_actions(
        partial_binding, monkeypatch, tmp_path, refuted):
    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(base_dir=tmp_path)
    try:
        spool.append_task(run, mixed_task())
        spool.append_task(run, bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001"))
        sealed = action(seal_action, monkeypatch, args={"preservation": False}).run(
            task_vars={"hostvars": HOSTVARS})
        assert sealed["converg_devices"] == ["ios-01"]
        plan = spool.read_document(run, "plan")
        assert plan["problems"] == []
        assert plan["intents"] and all(item["sources"] == [2] for item in plan["intents"])
        assert all(item["cell"] == bgp.CELL.to_dict() for item in plan["obligations"])
        assert all(item["disposition"] == "unclaimed" for item in plan["coverage"] if item["sequence"] == 1)
        assert all(item["disposition"] == "verified" for item in plan["coverage"] if item["sequence"] == 2)
        seen = []
        raw = (FIXTURES / "ios_bgp_summary_established.txt").read_text()
        if refuted:
            raw = raw.replace("65001", "65099")

        # The neighbor detail read answers with the complete no-timer record.
        details = bgp_detail.no_timer()

        def reader(socket, command, timeout):
            seen.append(command)
            return details.get(command, raw)

        monkeypatch.setattr(observe_action, "_read", reader)
        observe = action(observe_action, monkeypatch)
        observe._task.delegate_to = "ios-01"
        observe._connection = SimpleNamespace(socket_path="recording")
        anchor_run(run)
        observe.run(task_vars={})
        assert seen == [item["command"] for item in plan["reads"]]
        anchor_run(run)
        public = action(decide_action, monkeypatch).run()["converg_result"]
        anchor_run(run)
        assert public["status"] == ("FAIL" if refuted else "PASS")
        assert "no reader for cell" in public["summary"]
        assert {item["sequence"] for item in public["scope"]["unclaimed"]} == {1}
        assert all(item["reason"] == "no_reader_for_cell" for item in public["scope"]["unclaimed"])
        loaded, fragments, problems = deciding.load_evidence(run)
        assert problems == []
        replay = deciding.reconcile(loaded, fragments, run_id=run.token)
        assert replay.status == public["status"]
        assert len(replay.findings) == len(plan["obligations"])
        if refuted:
            assert "STATE_MISMATCH" in public["failure_codes"]
            with pytest.raises(AnsibleError, match="STATE_MISMATCH"):
                action(enforce_action, monkeypatch).run()
        else:
            assert all(finding.status == "met" for finding in replay.findings)
            assert public["failure_codes"] == []
            assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
    finally:
        spool.close_run()


def test_evidence_accepts_no_reader_reason(tmp_path):
    # Construct under an existing reason, then change both carried copies. This
    # reaches artifact validation even if the new reason is removed from the set.
    record = {"sequence": 1, "device": "ios-01", "action": "cisco.ios.ios_bgp_global",
              "path": None, "disposition": "unclaimed", "reason": "no_admission_for_leaf"}
    decision = replace(a_verdict(), coverage=[record])
    decision.coverage[0]["reason"] = "no_reader_for_cell"
    decision.scope["unclaimed"][0]["reason"] = "no_reader_for_cell"
    object.__setattr__(decision, "summary", decision.summary.split("; scope: ")[0]
                       + "; scope: " + verdict.scope_text(decision.scope))
    written = artifact.write(tmp_path, "unread", decision, a_body(), {})
    evidence = json.loads(written.path.read_text())
    assert "no_reader_for_cell" in json.dumps(evidence)
    assert artifact.recomputed_result(decision, a_body())["scope"]["unclaimed"][0]["reason"] == "no_reader_for_cell"


def test_absent_binding_removes_adapter_without_integrity_failure(monkeypatch):
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
             bgp_task(2, "eos-01", "10.100.0.1", "65001", "65002")]
    remaining = eos_bgp.BINDING
    registry = {(remaining.category, remaining.platform): remaining}
    monkeypatch.setattr(bindings, "REGISTRY", registry)
    monkeypatch.setattr(bindings, "_READ_REGISTRY", bindings._build_read_registry(registry))
    monkeypatch.setattr(adapters, "_ADAPTERS", adapters._build_dispatch())
    plan = planning.build_plan(tasks, HOSTVARS)
    assert plan.problems == []
    assert plan.devices == ["eos-01"]
    assert all(item["reason"] == "no_adapter_for_action" for item in plan.coverage if item["sequence"] == 1)


def test_read_removed_after_sealing_is_integrity_failure(monkeypatch, tmp_path):
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    try:
        spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
        action(seal_action, monkeypatch, args={"preservation": False}).run(task_vars={"hostvars": HOSTVARS})
        plan = spool.read_document(run, "plan")
        assert plan["reads"]
        plan["reads"] = []
        decision = deciding.reconcile(plan, [], run_id=run.token)
        assert decision.status == "FAIL"
        assert decision.codes[0] == "INTEGRITY_FAILED"
        assert "digest mismatch" in decision.summary
    finally:
        spool.close_run()
