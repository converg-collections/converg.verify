# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify recorded resource input against the observed cluster object and its status."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, planning, proof, spool
from test_cluster_advertisement import absent_task, bodies, execute, plan_for
from test_cluster_intake import FIXTURES, callback, kubeconfig, recorded, recorded_plan, send
from test_vrf_leaf_rule import supporting_rows

__all__ = ["callback", "kubeconfig"]
ACTIONS = ("community.okd.k8s", "kubernetes.core.k8s", "kubernetes.core.k8s_json_patch", "redhat.openshift.k8s")


def resource_input(action, obj):
    if action.endswith("json_patch"):
        args = {"name": obj["metadata"]["name"], "api_version": obj["apiVersion"], "kind": obj["kind"],
                "patch": [{"op": "test", "path": "/kind", "value": obj["kind"]}]}
    else:
        args = {"state": "present", "resource_definition": {"apiVersion": obj["apiVersion"], "kind": obj["kind"],
                "metadata": {"name": obj["metadata"]["name"]}, "spec": deepcopy(obj["spec"])}}
    return args, {"result": obj, "invocation": {"module_args": args}}


def cluster_plan(action):
    data = bodies()
    args, payload = resource_input(action, data["routeadvertisements"]["items"][0])
    fields = adapters.for_action(action).extract(args, result=payload)
    record = {"sequence": 1, "host": "sno", "action": action, "args_available": True,
              "arg_keys": sorted(args), "fields": fields}
    return planning.build_plan([record], {"sno": {"converg_platform": "openshift"}}, preservation_enabled=False), "src"


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("generation,observed,code", [(3, 3, None), (3, 1, "CONVERGENCE_TIMEOUT"), (1, 1, "STATE_MISMATCH")])
def test_later_observed_generation_and_stale_status(callback, kubeconfig, monkeypatch, tmp_path, action, generation, observed, code):
    data = bodies()
    actual = data["routeadvertisements"]["items"][0]
    returned = deepcopy(actual)
    returned["metadata"]["generation"] = 2
    args, payload = resource_input(action, returned)
    args["kubeconfig"] = kubeconfig["converg_kubeconfig"]
    send(callback, {"action": action, "resolved_action": action, "task_name": "configure advertisements",
                    "task_check_mode": False, "task_no_log": False, "args": args, "payload": payload, "hook": "ok"})
    records = spool.read_tasks(spool.current_run())
    assert records[0]["fields"]["objects"][0]["generation"] == 2
    plan = planning.build_plan(records, {"sno": {"converg_platform": "openshift", **kubeconfig}},
                               preservation_enabled=False, sampling_policy=plan_for(data).sampling_policy)
    assert not plan.problems, plan.problems
    assert kubeconfig["converg_kubeconfig"] not in json.dumps(plan.proof)
    assert plan.intents[0].get("minimum_generation") == 2
    if action.endswith("json_patch"):
        assert {row.field for _, row in supporting_rows(plan, 1, "name")} == {"uid"}
        assert next(row for row in plan.coverage if row["path"] == "patch")["disposition"] == "unclaimed"
        assert all(row["path"] != "resource_definition" for row in plan.coverage)
    else:
        path = "resource_definition.spec.advertisements[0]"
        assert {row.field for _, row in supporting_rows(plan, 1, path)} == {"configuration"}
    actual["metadata"]["generation"] = generation
    accepted = next(condition for condition in actual["status"]["conditions"] if condition["type"] == "Accepted")
    accepted["observedGeneration"] = observed
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    if code:
        assert result.status == "FAIL" and code in result.codes
    else:
        assert result.status == "PASS", result.summary


def test_withdrawn_selector_needs_both_rows_in_its_scope(callback, kubeconfig):
    plan = recorded_plan(callback, kubeconfig, [absent_task()])
    path = "resource_definition.spec.advertisements[0]"
    rows = supporting_rows(plan, 1, path)
    assert {row.field for _, row in rows} == {"generated", "realized"}
    for item, row in rows:
        unrelated = replace(row, scope=replace(row.scope, device="other-cluster"))
        changed = replace(item, rows=tuple(unrelated if original is row else original for original in item.rows))
        _, problems = proof.resolve(plan.proof, [changed])
        assert any(path in problem for problem in problems)


@pytest.mark.parametrize("target", [{"context": "other-cluster"}, {"kubeconfig": {"users": []}},
                                    {"host": "https://cluster.example:6443/other-cluster"}])
def test_unresolved_explicit_withdrawal_target_cannot_verify_absence(callback, kubeconfig, target):
    task = recorded("T04")
    for args in (task["args"], task["payload"]["invocation"]["module_args"]):
        args.pop("kubeconfig", None)
        args.update(target)
    send(callback, task)
    plan = planning.build_plan(spool.read_tasks(spool.current_run()), {"sno": {"converg_platform": "openshift", **kubeconfig}},
                               preservation_enabled=False)
    assert [code for code, _ in plan.problems] == ["INTEGRITY_FAILED"]
    assert not plan.obligations and all(row["disposition"] != "verified" for row in plan.coverage)


@pytest.mark.parametrize("shape,prefix", [("list", "resource_definition[0]"), ("wrapper", "resource_definition.items[0]")])
def test_written_manifest_paths_survive_flattening(callback, kubeconfig, shape, prefix):
    task = recorded("T02")
    for args in (task["args"], task["payload"]["invocation"]["module_args"]):
        for key in ("definition", "resource_definition"):
            if isinstance(args.get(key), dict):
                manifest = args[key]
                args[key] = [manifest] if shape == "list" else {"apiVersion": "v1", "kind": "List", "items": [manifest]}
    plan = recorded_plan(callback, kubeconfig, [task])
    assert supporting_rows(plan, 1, prefix + ".metadata.name")
    if shape == "wrapper":
        assert next(row for row in plan.coverage if row["path"] == "resource_definition.kind")["disposition"] == "unclaimed"
    assert all(row["path"] != "resource_definition.metadata.name" for row in plan.coverage)


@pytest.mark.parametrize("label,path", [("M03", "template"), ("M05", "server_side_apply.field_manager")])
def test_consumed_written_option_keeps_its_coverage_gap(callback, kubeconfig, label, path):
    records = json.loads((FIXTURES / "intake-02-other-methods.json").read_text())
    task = next(record for record in records if record["task_name"].startswith(label + " "))
    plan = recorded_plan(callback, kubeconfig, [task])
    assert next(row for row in plan.coverage if row["path"] == path)["reason"] == "no_admission_for_leaf"


def test_null_frr_node_selector_remains_an_empty_selector(callback, kubeconfig, monkeypatch, tmp_path):
    data = bodies()
    obj = next(o for o in data["frrconfigurations"]["items"] if o["metadata"]["name"] == "provider-eos")
    obj["spec"]["nodeSelector"] = None
    action = "kubernetes.core.k8s"
    args, payload = resource_input(action, obj)
    send(callback, {"action": action, "resolved_action": action, "task_name": "record empty selector",
                    "task_check_mode": False, "task_no_log": False, "args": args, "payload": payload, "hook": "ok"})
    plan = planning.build_plan(spool.read_tasks(spool.current_run()), {"sno": {"converg_platform": "openshift", **kubeconfig}},
                               preservation_enabled=False, sampling_policy=plan_for(data).sampling_policy)
    assert not plan.problems, plan.problems
    assert plan.intents[0].get("node_selector") == {"matchLabels": {}, "matchExpressions": []}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == "PASS", result.summary


def test_older_sealed_cluster_obligation_replays_without_a_generation_bound(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    plan = plan_for(data)
    assert plan.intents[0].get("generation") is not None
    assert plan.intents[0].get("minimum_generation") is None
    result, _, _, sealed = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == "PASS", result.summary
    assert "generation" not in sealed["obligations"][0]["expected"]
