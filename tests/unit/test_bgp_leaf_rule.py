# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP inputs must be supported by the device checks for their own writes."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import planning, proof
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_replaced import EOS, IOS, af_task, global_task, peer, plan_for
from test_vrf_leaf_rule import resolution, sealed, supporting_rows


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_each_remote_system_number_uses_its_own_neighbor_and_value(platform):
    plan = plan_for(global_task(platform, 65001, [peer("10.0.0.2", 65002), peer("10.0.0.3", 65003)]))
    key = "neighbors" if platform == IOS else "neighbor"
    for index, address in enumerate(("10.0.0.2", "10.0.0.3")):
        path = f"config.{key}[{index}].remote_as"
        (support,) = supporting_rows(plan, 1, path)
        obligation, row = support
        assert obligation.peer == address and row.subject == obligation.subject
        assert row.field == "remote_as" and row.expected.value == 65002 + index
        damaged = [replace(item, rows=()) if item.subject == obligation.subject else item for item in plan.obligations]
        resolutions, problems = proof.resolve(plan.proof, damaged)
        leaf = next(item for item in resolutions if item["path"] == path)
        assert problems and leaf["disposition"] == "integrity" and leaf["support"] == []
    planning.verify_plan(sealed(plan))


def test_ios_clear_shutdown_needs_both_neighbor_detail_reads():
    plan = plan_for(global_task(IOS, 65001, [peer("10.0.0.2", 65002, shutdown={"set": False})]))
    path = "config.neighbors[0].shutdown.set"
    rows = supporting_rows(plan, 1, path)
    assert {(item.kind, row.field) for item, row in rows} == {
        (kind, field) for kind, first in ((bgp.SESSION_ESTABLISHED, "state"),
                                          (bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "shutdown_line"))
        for field in (first, "detail_state", "graceful_timer")}
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        damaged = [replace(item, rows=tuple(row for row in item.rows if row.field != "graceful_timer"))
                   if item.kind == kind else item for item in plan.obligations]
        resolutions, problems = proof.resolve(plan.proof, damaged)
        leaf = next(item for item in resolutions if item["path"] == path)
        assert problems and leaf["disposition"] == "integrity"


def test_an_address_family_selector_keeps_its_written_cell():
    task = af_task("2001:db8::1", "ipv6")
    plan = plan_for(task)
    (support,) = supporting_rows(plan, 1, "config.address_family[0].afi")
    assert support[0].cell.to_dict()["afi"] == "ipv6"
    assert support[0].peer == "2001:db8::1" and support[1].field == "activated"
    assert resolution(plan, 1, "config.address_family[0].afi")["disposition"] == "verified"
    task["fields"]["proof"]["entries"][0]["entry"] = "config.address_family[1].neighbor[0]"
    forged = planning.build_plan([task], {"eos-01": {"ansible_network_os": EOS}})
    assert any(code == "INTEGRITY_FAILED" and "no matching contribution" in detail for code, detail in forged.problems), forged.problems
    assert all(row["disposition"] != "verified" for row in forged.coverage)


def test_source_positions_of_two_entries_for_the_same_peer_cannot_be_swapped():
    action = "arista.eos.eos_bgp_address_family"
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    fields = adapters.for_action(action).extract({
        "state": "merged", "config": {"as_number": "65001", "address_family": [
            {"afi": "ipv4", "neighbor": [{"peer": "10.0.0.2", "activate": True},
                                        {"peer": "10.0.0.2", "activate": False}]}]}})
    neighbors = fields["families"][0]["neighbors"]
    entries = fields["proof"]["entries"]
    neighbors[0]["path"], neighbors[1]["path"] = neighbors[1]["path"], neighbors[0]["path"]
    entries[0]["entry"], entries[1]["entry"] = entries[1]["entry"], entries[0]["entry"]
    task = {"sequence": 1, "action": action, "host": "eos-01", "fields": fields}
    plan = planning.build_plan([task], {"eos-01": {"ansible_network_os": EOS}})
    assert any(code == "INTEGRITY_FAILED" and "another source position" in detail for code, detail in plan.problems)
    assert all(row["disposition"] != "verified" for row in plan.coverage)


def test_equal_neighbor_values_keep_the_source_vrf():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    neighbors = [peer("10.0.0.2", 65002)]
    task = global_task(EOS, 65001, vrfs={"BLUE": neighbors, "RED": neighbors})
    plan = plan_for(task)
    for index, vrf in enumerate(("BLUE", "RED")):
        path = f"config.vrfs[{index}].neighbor[0].remote_as"
        (support,) = supporting_rows(plan, 1, path)
        assert support[0].cell.to_dict()["vrf"] == vrf
        assert support[1].expected.value == 65002
    fields = task["fields"]
    blue, red = fields["neighbors"]
    mismatched = [{**blue, "path": red["path"]}, {**red, "path": blue["path"]}]
    assert adapters.for_action(task["action"]).invalid_fields({**fields, "neighbors": mismatched}) == ("config.vrfs",)
    other = planning.build_plan([{**task, "fields": {**fields, "neighbors": mismatched}}],
                                {"eos-01": {"ansible_network_os": EOS}})
    assert not any(row["disposition"] == "verified" for row in other.coverage)


@pytest.mark.parametrize("case", ["no-activation", "activation", "group-member"])
def test_exact_vrf_proof_uses_the_routing_tables_in_the_final_check(case):
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    task = global_task(EOS, 65002, [peer("10.0.0.2", 65001)])
    family = af_task("10.0.1.2", "ipv4", sequence=2)
    write_activation = case != "no-activation"
    setting = {"activate": True} if write_activation else {"weight": 20}
    args = {"config": {"as_number": "65002", "address_family": [
        {"afi": "ipv4", "vrf": "BLUE", "neighbor": [{"peer": "10.0.1.2", **setting}]}]}, "state": "merged"}
    family["fields"] = adapters.for_action(family["action"]).extract(args)
    tasks = [task, family]
    if case == "group-member":
        tasks.append(global_task(EOS, 65002, state="merged", sequence=3, vrfs={
            "BLUE": [{"neighbor_address": "10.0.1.2", "peer_group": "BLUEGROUP"}]}))
    plan = plan_for(*tasks)
    if case == "group-member":
        subject = next(item for item in plan.intents if item.peer == "10.0.1.2")
        assert bgp.unclaimed_reason(subject) == bgp.GROUP_MEMBER
        assert not any(item.subject == subject.subject for item in plan.obligations)
    (obligation,) = [item for item in plan.obligations if item.kind == bgp.VRF_UNNAMED_ABSENT]
    (row,) = obligation.rows
    assert set(row.expected.items) == ({"default", "BLUE"} if write_activation else {"default"})
    state = resolution(plan, 1, "state")
    assert state["disposition"] == ("unclaimed" if write_activation else "verified")
    if write_activation:
        assert state["reason"] == ("superseded_by_later_task" if case == "group-member" else "no_reader_for_leaf")
    else:
        assert any(item["field"] == "configured_vrfs" for item in state["support"])
    planning.verify_plan(sealed(plan))


@pytest.mark.parametrize("name,neighbor", [
    (bgp.CLEARED_MARK, peer("10.0.0.2", 65002, shutdown={"set": False})),
    (bgp.GRACEFUL_MARK, peer("10.0.0.2", 65002, shutdown={"set": True, "graceful": 600})),
    (bgp.GRACEFUL_MARK, peer("10.0.0.2", 65002, shutdown={"set": True})),
    (bgp.GROUP_MEMBER, {"neighbor_address": "10.0.0.2", "peer_group": "PG1"}),
])
def test_an_implicit_neighbor_setting_requires_its_input(name, neighbor):
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    task = global_task(IOS, 65001, [neighbor])
    plan = plan_for(task)
    adapter = adapters.for_action(task["action"])
    (contribution,) = [item for item in plan.proof["contributions"]
                       if item["attribute"] == name and item["rule"] == "bgp_derived_input"]
    expression = next(item for item in plan.proof["expressions"] if item["id"] == contribution["expression"])
    rule = contribution["rule"]
    assert adapter.proof_implicit_from_fields(rule, contribution, expression, task["fields"])
    plain = global_task(IOS, 65001, [peer("10.0.0.2", 65002)])
    assert not adapter.proof_implicit_from_fields(rule, contribution, expression, plain["fields"])
    planning.verify_plan(sealed(plan))


def test_an_implicit_exact_set_must_list_the_written_vrfs():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    task = global_task(EOS, 65001, vrfs={"BLUE": [peer("10.0.0.2", 65002)]})
    plan = plan_for(task)
    adapter = adapters.for_action(task["action"])
    (contribution,) = [item for item in plan.proof["contributions"]
                       if item["attribute"] == "vrfs" and item["component"] == {"exact": True}]
    expression = next(item for item in plan.proof["expressions"] if item["id"] == contribution["expression"])
    assert adapter.proof_implicit_from_fields(contribution["rule"], contribution, expression, task["fields"])
    other = global_task(EOS, 65001, vrfs={"RED": [peer("10.0.0.2", 65002)]})
    assert not adapter.proof_implicit_from_fields(contribution["rule"], contribution, expression, other["fields"])
    planning.verify_plan(sealed(plan))
