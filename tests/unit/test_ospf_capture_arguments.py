"""OSPF tasks on the rebuilt-argument path (ansible-core 2.21, or a module run in the worker).

The OSPF modules have `no_log` options, so the callback stores rebuilt arguments only
through the adapter's `withhold_invalid`. These tests run the real callback and the
vendors' real argument specs.
"""
from __future__ import annotations

import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    classify,
    planning,
)
from test_capture_arguments import callback, make_result, records, spool_text  # noqa: F401

MARKER = "S3CRET-MARKER-9"
IOS, EOS = "cisco.ios.ios", "arista.eos.eos"
HOSTS = {IOS: {"device-01": IOS}, EOS: {"device-01": EOS}}


def action(platform, module):
    return f"cisco.ios.ios_{module}" if platform == IOS else f"arista.eos.eos_{module}"


VALID = {
    (IOS, "ospf_interfaces"): {"config": [{"name": "GigabitEthernet2", "address_family": [
        {"afi": "ipv4", "process": {"id": 1, "area_id": "0"}, "cost": {"interface_cost": 10}, "priority": 1}]}],
        "state": "merged"},
    (EOS, "ospf_interfaces"): {"config": [{"name": "Ethernet1", "address_family": [
        {"afi": "ipv4", "area": {"area_id": "0.0.0.0"}, "cost": 10, "priority": 1}]}], "state": "merged"},
    (IOS, "ospfv2"): {"config": {"processes": [{"process_id": 1, "router_id": "10.100.255.1",
                                                "areas": [{"area_id": "0"}], "passive_interface": "GigabitEthernet3"}]},
                      "state": "merged"},
    (EOS, "ospfv2"): {"config": {"processes": [{"process_id": 1, "router_id": "10.100.255.2",
                                                "areas": [{"area_id": "0.0.0.0"}], "max_lsa": {"count": 12000},
                                                "passive_interface": {"interface_list": "Ethernet2"}}]},
                      "state": "merged"},
}

# Text slots the argument specs accept and extract then refuses. A VRF name is safe text
# when well formed, so its invalid form carries a line break.
TEXT_SLOTS = {
    (IOS, "ospf_interfaces"): (
        (("config", 0, "name"), MARKER, "config[0].name"),
        (("config", 0, "address_family", 0, "process", "area_id"), MARKER, "config[0].address_family[0].area"),
    ),
    (EOS, "ospf_interfaces"): (
        (("config", 0, "name"), MARKER, "config[0].name"),
        (("config", 0, "address_family", 0, "area", "area_id"), MARKER, "config[0].address_family[0].area"),
    ),
    (IOS, "ospfv2"): (
        (("config", "processes", 0, "router_id"), MARKER, "config.processes[0].router_id"),
        (("config", "processes", 0, "areas", 0, "area_id"), MARKER, "config.processes[0].areas[0].area_id"),
        (("config", "processes", 0, "passive_interface"), MARKER, "config.processes[0].passive_interface"),
        (("config", "processes", 0, "vrf"), MARKER + "\nx", "config.processes[0].vrf"),
    ),
    (EOS, "ospfv2"): (
        (("config", "processes", 0, "router_id"), MARKER, "config.processes[0].router_id"),
        (("config", "processes", 0, "areas", 0, "area_id"), MARKER, "config.processes[0].areas[0].area_id"),
        (("config", "processes", 0, "passive_interface", "interface_list"), MARKER,
         "config.processes[0].passive_interface.interface_list"),
        (("config", "processes", 0, "vrf"), MARKER + "\nx", "config.processes[0].vrf"),
    ),
}

# Integer slots: the argument spec refuses the marker before extract runs.
INTEGER_SLOTS = {
    (IOS, "ospf_interfaces"): (("config", 0, "address_family", 0, "process", "id"),
                               ("config", 0, "address_family", 0, "cost", "interface_cost"),
                               ("config", 0, "address_family", 0, "priority")),
    (EOS, "ospf_interfaces"): (("config", 0, "address_family", 0, "cost"),
                               ("config", 0, "address_family", 0, "priority")),
    (IOS, "ospfv2"): (("config", "processes", 0, "process_id"),),
    (EOS, "ospfv2"): (("config", "processes", 0, "process_id"), ("config", "processes", 0, "max_lsa", "count")),
}


def with_value(args, path, value):
    args = json.loads(json.dumps(args))
    node = args
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = value
    return args


def capture(callback, platform, module, args):  # noqa: F811
    callback.v2_runner_on_ok(make_result(action(platform, module), args))
    return records()[-1]


@pytest.mark.parametrize("platform,module", list(VALID))
def test_rebuilt_valid_arguments_are_claimed_and_verified(callback, platform, module):  # noqa: F811
    adapter = adapters.for_action(action(platform, module))
    # ospfv2 has no no_log option, so it never needed the withholding rule.
    assert adapting.may_hold_device_secrets(adapter) is (module != 'ospfv2')
    record = capture(callback, platform, module, VALID[(platform, module)])
    assert record["args_available"] is True
    assert record["fields"]["entries"] and not record["fields"]["invalid"]
    result = classify.classify(planning.captured_task(record), HOSTS[platform])
    assert result.klass == classify.SUPPORTED_CONFIG, result.reason


@pytest.mark.parametrize("platform,module", list(TEXT_SLOTS))
def test_rebuilt_invalid_text_values_are_never_stored(callback, platform, module):  # noqa: F811
    args = VALID[(platform, module)]
    expected = []
    for path, value, named in TEXT_SLOTS[(platform, module)]:
        args = with_value(args, path, value)
        expected.append(named)
    record = capture(callback, platform, module, args)
    assert record["args_available"] is True
    assert MARKER not in json.dumps(record) and MARKER not in spool_text()
    assert set(expected) <= set(record["fields"]["invalid"])
    result = classify.classify(planning.captured_task(record), HOSTS[platform])
    assert result.klass == classify.UNSUPPORTED
    assert all(path in result.reason for path in expected)


@pytest.mark.parametrize("platform,module", list(INTEGER_SLOTS))
def test_rebuilt_marker_in_an_integer_slot_withholds_the_arguments(callback, platform, module):  # noqa: F811
    for path in INTEGER_SLOTS[(platform, module)]:
        record = capture(callback, platform, module, with_value(VALID[(platform, module)], path, MARKER))
        assert record["args_available"] is False and record["fields"] == {}
    assert MARKER not in spool_text()


@pytest.mark.parametrize("platform,process", [
    (IOS, {"process_id": 1, "router_id": MARKER, "areas": [{"area_id": MARKER}], "passive_interface": MARKER}),
    (EOS, {"vrf": "default", "router_id": MARKER, "areas": [{"area_id": MARKER}], "passive_interface": True}),
    (EOS, {"router_id": MARKER}),
])
def test_rebuilt_ospfv3_stores_state_paths_and_invalid_names_only(callback, platform, process):  # noqa: F811
    record = capture(callback, platform, "ospfv3", {"config": {"processes": [process]}, "state": "merged"})
    assert record["args_available"] is True
    assert MARKER not in json.dumps(record) and MARKER not in spool_text()
    fields = record["fields"]
    assert fields["state"] == "merged" and fields["entries"] == [] and fields["claimed"] == []
    assert set(fields) <= {"state", "shape", "leaf_paths", "entries", "claimed", "invalid", "alias_conflicts", "proof"}
    expected = {"config.processes[0].areas[0].area_id", "config.processes[0].router_id",
                "config.processes[0]." + ("process_id" if platform == IOS else "vrf")}
    assert set(fields["invalid"]) == (expected if "vrf" in process or platform == IOS else {"config.processes[0].vrf"})
    assert "config.processes[0].router_id" in fields["leaf_paths"]
