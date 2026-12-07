"""The summary line names what converg did not claim, from sealed coverage only."""
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    deciding,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import UNSAFE_MESSAGE
from read_fixtures import decide_observations
from test_deciding import fragment, seal, shared_plan
from test_seal_logic import HOSTVARS, bgp_task
from test_summary_bound import CODE, report_for

FULL_LIST = "the full list is in the evidence scope"


@pytest.fixture(autouse=True)
def reset_capture():
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def unclaimed(sequence, device="eos-01", action="ansible.builtin.shell", path=None,
              reason="no_adapter_for_action"):
    return {"sequence": sequence, "device": device, "action": action, "path": path,
            "disposition": "unclaimed", "reason": reason}


def passing(coverage):
    """Reconcile a sealed passing plan that carries the given coverage."""
    plan = shared_plan()
    plan["coverage"].extend(coverage)
    seal(plan)
    decision = deciding.reconcile(plan, [fragment(digest=plan["digest"])])
    assert decision.status == "PASS"
    return plan, decision


def test_one_unclaimed_task_is_named_after_its_count():
    _plan, decision = passing([unclaimed(6)])
    assert decision.summary.endswith(
        "1 unclaimed task, 0 unclaimed leaves on 1 device; "
        "unclaimed: task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)")
    verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "PASS")


def test_five_entries_are_named_and_the_rest_counted():
    coverage = [unclaimed(sequence) for sequence in range(2, 8)]
    _plan, decision = passing(coverage)
    named = ", ".join(f"task {sequence} ansible.builtin.shell on eos-01 (no_adapter_for_action)"
                      for sequence in range(2, 7))
    assert decision.summary.endswith(
        "6 unclaimed tasks, 0 unclaimed leaves on 1 device; "
        f"unclaimed: {named}, and 1 more; {FULL_LIST}" + verdict.SUMMARY_CUT_MARKER)
    assert "task 7 " not in decision.summary
    assert decision.scope["unclaimed"] == coverage


def test_five_entries_need_no_remainder():
    _plan, decision = passing([unclaimed(sequence) for sequence in range(2, 7)])
    assert decision.summary.endswith("task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)")
    assert "more;" not in decision.summary


def test_unclaimed_leaf_is_named_by_path_task_and_reason():
    leaf = unclaimed(3, device="ios-01", action="cisco.ios.ios_bgp_global",
                     path="config.neighbors[0].description", reason="no_admission_for_leaf")
    _plan, decision = passing([leaf])
    assert decision.summary.endswith(
        "0 unclaimed tasks, 1 unclaimed leaf on 1 device; unclaimed: leaf config.neighbors[0].description "
        "of task 3 cisco.ios.ios_bgp_global on ios-01 (no_admission_for_leaf)")


def test_unspellable_action_is_named_by_sequence_and_device_only():
    _plan, decision = passing([unclaimed(4, action=None)])
    assert decision.summary.endswith("unclaimed: task 4 on eos-01 (no_adapter_for_action)")


def test_text_unsafe_for_evidence_is_withheld_but_still_counted():
    secret_device = "a" * 40
    coverage = [unclaimed(3, device="ios-01", action="cisco.ios.ios_bgp_global",
                          path="config.neighbors[0].password", reason="no_admission_for_leaf"),
                unclaimed(5, device=secret_device)]
    _plan, decision = passing(coverage)
    assert decision.summary.endswith(
        "unclaimed: a leaf of task 3 cisco.ios.ios_bgp_global on ios-01 (no_admission_for_leaf), "
        "task 5 ansible.builtin.shell (no_adapter_for_action)")
    assert UNSAFE_MESSAGE.search(decision.summary) is None
    artifact._safe_message(decision.summary, "decision.summary")



def test_entry_too_long_for_evidence_text_keeps_only_its_task_and_reason():
    device = "edge-" * 40 + "router"
    path = "config." + ".".join(["neighbor_description"] * 20)
    _plan, decision = passing([unclaimed(3, device=device, action="cisco.ios.ios_bgp_global",
                                         path=path, reason="no_admission_for_leaf")])
    assert decision.summary.endswith("unclaimed: a leaf of task 3 (no_admission_for_leaf)")
    artifact._safe_message(decision.summary, "decision.summary")


def test_no_room_for_names_still_points_to_the_evidence_scope():
    records = [unclaimed(sequence) for sequence in range(2, 4)]
    assert verdict.unclaimed_names(records, 0) == "; the unclaimed entries are named in the evidence scope"
    assert verdict.unclaimed_names([], 0) == ""

def test_task_names_and_leaf_values_never_reach_the_line():
    marker = "ZEBRAMARK"
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    task["task_name"] = f"Configure {marker} peers"
    task["fields"] = adapters.for_action(task["action"]).extract({"state": "merged", "config": {
        "as_number": "65001",
        "neighbors": [{"neighbor_address": "10.100.0.2", "remote_as": "65002",
                       "description": f"{marker} description"}],
    }})
    shell = {"sequence": 2, "action": "ansible.builtin.shell", "host": "ios-01",
             "task_name": f"Read {marker} through shell"}
    plan = planning.build_plan([task, shell], HOSTVARS, preservation_enabled=False)
    plan.run_id = "test"
    plan.observation_started_at = 0
    decision = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [])
    assert marker not in decision.summary
    assert marker not in str(decision.scope)
    assert plan.problems == []
    assert "leaf config.neighbors[0].description of task 1 cisco.ios.ios_bgp_global on ios-01" in decision.summary
    assert "task 2 ansible.builtin.shell on ios-01 (no_adapter_for_action)" in decision.summary


def test_recomputed_decision_names_the_same_entries():
    coverage = [unclaimed(sequence) for sequence in range(2, 9)]
    plan, decision = passing(coverage)
    again = deciding.reconcile(deepcopy(plan), [fragment(digest=plan["digest"])])
    assert again.summary == decision.summary
    assert "and 2 more; " + FULL_LIST in decision.summary
    base = decision.summary.split("; scope: ", 1)[0]
    assert verdict.bounded_summary(base, decision.scope, decision.preservation) == decision.summary
    verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "PASS", plan=plan)
    altered = {**decision.scope, "unclaimed": decision.scope["unclaimed"][1:]}
    with pytest.raises(ValueError, match="summary must display the verdict scope"):
        verdict.validate_scope(altered, decision.summary, decision.preservation, "PASS")


def test_names_give_way_after_preservation_and_before_domains(monkeypatch):
    result = report_for(monkeypatch, 30)
    device = "core-switch-in-building-north-room-east-rack-upper"
    path = "config.neighbors[0].description_of_the_neighbor_session_for_audit"
    coverage = [unclaimed(sequence, device=device, action="cisco.ios.ios_bgp_global", path=path,
                          reason="no_admission_for_leaf") for sequence in range(1, 7)]
    decision = verdict.Verdict("FAIL", CODE, codes=["STATE_MISMATCH"], preservation=result,
                               coverage=coverage)
    domains = [{"category": "synthetic00", "cell": {"partition": "one"}, "obligations": 1, "proven": 0}]
    scope = {**decision.scope, "intent": {**decision.scope["intent"], "domains": domains,
                                          "domain": verdict.render_domains(domains)}}
    summary = verdict.bounded_summary(CODE, scope, result)
    assert summary.startswith(CODE + "; scope: ")
    assert len(summary) <= verdict.SUMMARY_LIMIT
    named = summary.count(f"leaf {path} of task")
    assert 0 < named < 5
    assert f"and {6 - named} more; {FULL_LIST}" in summary
    # Every preservation clause gave way before the first name did, and no domain did.
    count = preservation.summary_clauses(result).count
    assert f"and {count} more scope clauses (see scope.preservation)" in summary
    assert scope["intent"]["domain"] in summary
    assert "more domain" not in summary
    # One more name would not fit.
    longer = verdict._scope_text(scope, scope["intent"]["domain"],
                                 preservation.summary_clauses(result).render(count), named + 1)
    assert len(CODE) + len("; scope: " + longer) > verdict.SUMMARY_LIMIT
    assert decision.summary == verdict.bounded_summary(CODE, decision.scope, result)


def test_no_unclaimed_work_adds_no_names():
    _plan, decision = passing([])
    assert decision.summary.endswith("0 unclaimed tasks, 0 unclaimed leaves on 0 devices")
    assert "unclaimed:" not in decision.summary


def test_task_unsupported_is_no_longer_a_known_code():
    assert "TASK_UNSUPPORTED" not in verdict.KNOWN_CODES
    decision = decide_observations([], [], [("TASK_UNSUPPORTED", "unknown task")])
    assert decision.codes[0] == "INTEGRITY_FAILED"
    assert "unrecognized failure code (type str)" in decision.summary
