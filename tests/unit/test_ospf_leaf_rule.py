# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve each written OSPF area and process against its device row."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import planning, proof
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from ospf_set_gate import EOS, IOS
from test_ospf_category import HOSTVARS, adapter_for
from test_ospf_v3 import interface_task
from test_vrf_leaf_rule import sealed, supporting_rows


def process_plan(platform, module):
    adapter = adapter_for(platform, module)
    process = {"router_id": "10.0.0.1", "areas": [{"area_id": "0"}, {"area_id": "1"}]}
    if module != "ospfv3" or platform == IOS:
        process["process_id"] = 1
    if platform == EOS:
        process["vrf"] = "default"
    fields = adapter.extract({"config": {"processes": [process]}, "state": "replaced"})
    task = CapturedTask(sequence=1, host="ios-01" if platform == IOS else "eos-01", action=adapter.action, fields=fields)
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    return plan, "config.processes[0].areas[2].area_id"


@pytest.mark.parametrize("platform", [IOS, EOS])
@pytest.mark.parametrize("module", ["ospfv2", "ospfv3"])
def test_area_member_uses_the_process_cell_and_measured_area_set(platform, module):
    plan, _ = process_plan(platform, module)
    assert not plan.problems, plan.problems
    for number in (0, 1):
        (item, row), = supporting_rows(plan, 1, f"config.processes[0].areas[{number}].area_id")
        assert item.peer == "process" and item.cell.to_dict()["protocol"] == module
        assert row.field == "areas" and set(row.expected.items) == {"0.0.0.0", "0.0.0.1"}
    planning.verify_plan(sealed(plan))

def ospf_interface_plan(platform):
    task, _ = interface_task(platform)
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    return plan, "config[1].name"


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_interface_area_requires_its_own_adjacency_check(platform):
    plan, _ = ospf_interface_plan(platform)
    assert not plan.problems, plan.problems
    suffix = "process.area_id" if platform == IOS else "area.area_id"
    rows = supporting_rows(plan, 1, f"config[0].address_family[0].{suffix}")
    assert sorted(row.field for _, row in rows) == ["area", "state"]
    (item, row), = [(item, row) for item, row in rows if item.kind == ospf.KIND]
    recipe = next(rule for rule in ospf.PROOF_RECIPES if rule.attribute == "adjacency")
    contribution = {"attribute": "adjacency", "value": True, "component": None, "polarity": "asserted"}
    assert proof.matches(recipe, contribution, item.subject, "ospf", item, row)
    for scope in [replace(row.scope, device="other"), replace(row.scope, cell=ospf.CELL),
                  replace(row.scope, where=(c.FieldIn("interface", {"other"}),))]:
        assert not proof.matches(recipe, contribution, item.subject, "ospf", item, replace(row, scope=scope))
    assert not proof.matches(recipe, contribution, item.subject, "ospf", item, replace(row, expected=c.Equals("FULL")))
    planning.verify_plan(sealed(plan))


def test_process_passive_replacement_keeps_interface_configuration():
    original, _ = interface_task(IOS)
    adapter = adapter_for(IOS, "ospfv3")
    family = {"afi": "ipv6", "unicast": True, "passive_interface": "GigabitEthernet3"}
    args = {"state": "replaced", "config": {"processes": [{"process_id": 1, "address_family": [family]}]}}
    passive = CapturedTask(sequence=2, host=original.host, action=adapter.action, fields=adapter.extract(args))
    plan = planning.build_plan([original.to_dict(), passive.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    assert {item.kind for item in plan.obligations} == {f"ospf.interface.{field}" for field in ("passive", "area", "cost", "priority")}
    for field in ("priority", "cost.interface_cost"):
        assert supporting_rows(plan, 1, "config[0].address_family[0]." + field)
    planning.verify_plan(sealed(plan))
