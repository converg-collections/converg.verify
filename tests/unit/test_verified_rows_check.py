"""The opt-in check for verified rows without an obligation finds them and changes nothing."""
import json
import os
from dataclasses import replace

import verified_rows
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_peer_groups import EOS, HOSTVARS, PLAIN, captured, global_task
from test_capture_arguments import callback  # noqa: F401


def row(sequence, path, disposition="verified", reason=None, device="eos-01", action=EOS):
    return {"sequence": sequence, "device": device, "action": action, "path": path,
            "disposition": disposition, "reason": reason}


def plan_with(coverage, obligations=(), problems=()):
    return planning.Plan(coverage=list(coverage), obligations=list(obligations), problems=list(problems))


def found(plan, records):
    return [(item["rule"], item["sequence"], item["paths"][0], item.get("needs"))
            for item in verified_rows.violations(plan, records)]


def test_the_check_is_off_unless_turned_on():
    wrapped = planning.build_plan.__qualname__ != "build_plan"
    assert wrapped == (os.environ.get("CONVERG_CHECK_VERIFIED_ROWS") == "1")


def test_the_floor_rule_names_a_task_with_verified_rows_and_no_obligation_on_its_device():
    process = bgp._make("ios-01", bgp.PROCESS_PRESENT, "", {"local_as": 65001})
    plan = plan_with([row(1, None), row(1, "config.as_number"), row(1, "state"),
                      row(2, None, "unclaimed", "no_subject_in_scope"),
                      row(3, None, device="ios-01", action="cisco.ios.ios_bgp_global")],
                     [process], [("INTENT_CONFLICT", "x")])
    assert verified_rows.floor_violations(plan) == [{
        "rule": "floor", "sequence": 1, "action": EOS, "device": "eos-01", "category": "bgp",
        "paths": [None, "config.as_number", "state"], "problems": ["INTENT_CONFLICT"]}]
    other = bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65002})
    assert verified_rows.floor_violations(plan_with(plan.coverage, [process, other])) == []
    # Another category's obligation on the same device does not count.
    assert verified_rows.floor_violations(plan_with(plan.coverage, [
        process, replace(other, category="ospf")]))[0]["sequence"] == 1


def test_the_leaf_rule_needs_positive_support_for_each_verified_leaf(callback):  # noqa: F811
    records = captured(callback, [global_task("eos", PLAIN, {"neighbor_address": "10.0.0.2", "shutdown": True})])
    plan = planning.build_plan(records, HOSTVARS)
    assert verified_rows.violations(plan, records) == []
    plan.obligations = [item for item in plan.obligations if item.peer != "10.0.0.2"]
    assert found(plan, records) == [("leaf", 1, "config.neighbor[1].neighbor_address", "neighbor"),
                                    ("leaf", 1, "config.neighbor[1].shutdown", "admin_down")]
    # The wrong session kind is no support, and neither is a claim that states another remote AS.
    plan.obligations = [item for item in plan.obligations if item.peer != "10.0.0.9"] + [
        bgp._make("eos-01", bgp.SESSION_ESTABLISHED, "10.0.0.2", {}, bgp.CELL),
        bgp._make("eos-01", bgp.SESSION_ESTABLISHED, "10.0.0.9", {"remote_as": 65010}, bgp.CELL)]
    assert found(plan, records) == [("leaf", 1, "config.neighbor[0].remote_as", "remote_as"),
                                    ("leaf", 1, "config.neighbor[1].shutdown", "admin_down")]
    # A process claim with another AS does not support the task's AS, and then no leaf supports the task row.
    plan.obligations = [bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65003})]
    assert {(path, need) for _rule, _seq, path, need in found(plan, records)} == {
        (None, "supported_leaf"), ("config.as_number", "process"), ("state", "supported_leaf"),
        ("config.neighbor[0].neighbor_address", "neighbor"), ("config.neighbor[0].remote_as", "remote_as"),
        ("config.neighbor[1].neighbor_address", "neighbor"), ("config.neighbor[1].shutdown", "admin_down")}


def test_the_leaf_rule_never_takes_an_absence_claim_as_support(callback):  # noqa: F811
    records = captured(callback, [global_task("eos", PLAIN, {"neighbor_address": "10.0.0.2", "remote_as": "65002"},
                                              state="replaced")])
    plan = planning.build_plan(records, HOSTVARS)
    absent = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absent and "10.0.0.2" in absent[0].expected["named"]
    # Being named in the absence claim's exclusions is not a claim about the neighbor.
    plan.obligations = absent
    assert ("leaf", 1, "config.neighbor[1].neighbor_address", "neighbor") in found(plan, records)


def test_a_leaf_without_a_recipe_or_a_readable_value_is_reported():
    plan = plan_with([row(1, None), row(1, "config.router_id"), row(1, "config.neighbor[0].remote_as")],
                     [bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65002})])
    records = [{"sequence": 1, "fields": {"as_number": "65002", "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"}]}}]
    assert found(plan, records) == [("leaf", 1, None, "supported_leaf"),
                                    ("leaf", 1, "config.neighbor[0].remote_as", "cannot_check"),
                                    ("leaf", 1, "config.router_id", "no_recipe")]


def test_the_wrapper_returns_the_same_plan_and_appends_one_line_per_violation(tmp_path):
    bare = plan_with([row(4, None), row(4, "state")])
    target = tmp_path / "found.jsonl"
    calls = []

    def build(records, hostvars, **kwargs):
        calls.append((records, hostvars, kwargs))
        return bare

    checked = verified_rows.checking(build, "tests/unit/x.py::case", str(target))
    assert checked([], {}, preservation_enabled=False) is bare
    assert checked([], {}) is bare
    assert calls == [([], {}, {"preservation_enabled": False}), ([], {}, {})]
    lines = [json.loads(line) for line in target.read_text().splitlines()]
    assert [(item["test"], item["plan"], item["rule"], item["sequence"], item["paths"]) for item in lines] == [
        ("tests/unit/x.py::case", 1, "floor", 4, [None, "state"]),
        ("tests/unit/x.py::case", 1, "leaf", 4, [None]), ("tests/unit/x.py::case", 1, "leaf", 4, ["state"]),
        ("tests/unit/x.py::case", 2, "floor", 4, [None, "state"]),
        ("tests/unit/x.py::case", 2, "leaf", 4, [None]), ("tests/unit/x.py::case", 2, "leaf", 4, ["state"])]
    # A clean plan writes nothing, and a failure inside the check is recorded, never raised.
    clean = tmp_path / "clean.jsonl"
    assert verified_rows.checking(lambda *a, **k: plan_with([]), "t", str(clean))([], {}).coverage == []
    assert not clean.exists()
    verified_rows.checking(lambda *a, **k: object(), "t", str(clean))([], {})
    assert json.loads(clean.read_text())["rule"] == "checker_error"
