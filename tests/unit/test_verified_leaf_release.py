# SPDX-License-Identifier: GPL-3.0-or-later
"""Require witnessed coverage for every action admitted by the registry."""
from functools import partial
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, planning
from test_acl_attachment_leaf_rule import attachment_plan
from test_acl_leaf_rule import list_plan
from test_cluster_leaf_rule import ACTIONS, cluster_plan
from test_eos_l3_leaf_rule import EOS_L3, eos_addresses
from test_l3_leaf_rule import L3, interface, l3, v4
from test_lag_leaf_rule import EOS, IOS, bundle_plan, port_plan, priority_plan
from test_ospf_leaf_rule import ospf_interface_plan, process_plan
from test_vrf_batch2_leaf_rule import EOS_GLOBAL, eos_global
from test_vrf_leaf_rule import GLOBAL, build, entry, record, refused, sealed, vrfs


def admitted_actions():
    return {action for binding in bindings.REGISTRY.values() for action in binding.adapters}


def test_every_admitted_action_uses_the_verified_leaf_rule():
    admitted = admitted_actions()
    assert admitted and admitted <= bindings.PROOF_ACTIONS, sorted(admitted - bindings.PROOF_ACTIONS)


def test_the_release_gate_reads_the_registry(monkeypatch):
    # An action admitted after this list was written still fails the gate.
    probe = "example.collection.unmigrated_action"
    monkeypatch.setitem(bindings.REGISTRY, "example", SimpleNamespace(adapters={probe: None}))
    assert probe in admitted_actions()
    monkeypatch.setattr(bindings, "PROOF_ACTIONS", frozenset(admitted_actions() - {probe}))
    with pytest.raises(AssertionError):
        test_every_admitted_action_uses_the_verified_leaf_rule()
    monkeypatch.setattr(bindings, "PROOF_ACTIONS", frozenset(admitted_actions()))
    test_every_admitted_action_uses_the_verified_leaf_rule()


def test_every_admitted_action_has_a_release_control():
    assert set(BUILDERS) == admitted_actions()


def vrf_global_plan():
    return build(vrfs(1, entry("BLUE", rd="1:1"))), "config.vrfs[0].description"


def l3_interfaces_plan():
    return build(l3(1, interface(ipv4=[v4("10.0.0.1/24")]))), "config[0].ipv4[1].address"


# One plan per migrated action. An action that moves to the rule adds its builder here.
def eos_global_plan():
    return build(eos_global(entry("BLUE", rd="1:1"))), "config[0].description"


def eos_l3_plan():
    return build(eos_addresses(interface(ipv4=[v4("10.0.0.1/24")]))), "config[0].ipv4[1].address"


def written_plan(action, args, absent):
    host = "eos-01" if action.startswith("arista.eos.") else "ios-01"
    return lambda: (build({**record(1, action, args), "host": host}), absent)


BUILDERS = {GLOBAL: vrf_global_plan, L3: l3_interfaces_plan,
            EOS_GLOBAL: eos_global_plan, EOS_L3: eos_l3_plan,
            **{action: written_plan(action, {"state": "merged", "config": {"as_number": "65001", key: [
                {"neighbor_address": "10.0.0.2", "remote_as": "65002"}]}}, "config.router_id")
               for action, key in (("cisco.ios.ios_bgp_global", "neighbors"), ("arista.eos.eos_bgp_global", "neighbor"))},
            "arista.eos.eos_bgp_address_family": written_plan(
                "arista.eos.eos_bgp_address_family", {"state": "merged", "config": {"as_number": "65001", "address_family": [
                    {"afi": "ipv4", "neighbor": [{"peer": "10.0.0.2", "activate": True}]}]}}, "config.router_id"),
            **{action: written_plan(action, {"name": "BLUE", "rd": "1:1"}, "description")
               for action in ("arista.eos.eos_vrf", "cisco.ios.ios_vrf")},
            "cisco.ios.ios_vrf_address_family": written_plan(
                "cisco.ios.ios_vrf_address_family",
                {"config": [{"name": "BLUE", "address_families": [{"afi": "ipv4"}]}]},
                "config[0].address_families[0].export.map"),
            "cisco.ios.ios_vrf_interfaces": written_plan(
                "cisco.ios.ios_vrf_interfaces", {"config": [{"name": "Ethernet1", "vrf_name": "BLUE"}]},
                "config[1].vrf_name"),
            **{action: partial(cluster_plan, action) for action in ACTIONS},
            "arista.eos.eos_acls": partial(list_plan, EOS),
            "cisco.ios.ios_acls": partial(list_plan, IOS),
            "cisco.ios.ios_ospfv2": partial(process_plan, IOS, "ospfv2"),
            "cisco.ios.ios_ospfv3": partial(process_plan, IOS, "ospfv3"),
            "arista.eos.eos_ospfv2": partial(process_plan, EOS, "ospfv2"),
            "arista.eos.eos_ospfv3": partial(process_plan, EOS, "ospfv3"),
            "arista.eos.eos_ospf_interfaces": partial(ospf_interface_plan, EOS),
            "cisco.ios.ios_ospf_interfaces": partial(ospf_interface_plan, IOS),
            "cisco.ios.ios_lacp": partial(priority_plan, IOS),
            "arista.eos.eos_lacp": partial(priority_plan, EOS),
            "arista.eos.eos_lacp_interfaces": partial(port_plan, EOS),
            "cisco.ios.ios_lacp_interfaces": partial(port_plan, IOS),
            "cisco.ios.ios_lag_interfaces": partial(bundle_plan, IOS),
            "arista.eos.eos_lag_interfaces": partial(bundle_plan, EOS),
            "cisco.ios.ios_acl_interfaces": partial(attachment_plan, IOS),
            "arista.eos.eos_acl_interfaces": partial(attachment_plan, EOS)}


@pytest.mark.parametrize("action", sorted(bindings.PROOF_ACTIONS))
def test_a_verified_row_no_obligation_backs_is_refused(action):
    assert action in BUILDERS, f"{action} uses the rule but has no coverage leaf control"
    plan, path = BUILDERS[action]()
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    assert all(row["path"] != path for row in document["coverage"])
    # A row for a leaf the task did not write, with no obligation behind it, resealed.
    document["coverage"].append({"sequence": 1, "device": plan.devices[0], "action": action, "path": path,
                                 "disposition": "verified", "reason": None})
    refused(document, "the coverage of a migrated task does not publish its resolutions")
