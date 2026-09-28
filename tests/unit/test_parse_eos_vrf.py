"""EOS VRF draft parsers against published samples and hostile inputs.

Fixtures named `published_*` are third-party published samples, never converg lab
captures (CAPTURE-NOTES.md). Inputs named SYNTHETIC are built in the test from a
published sample by the edit the test names, or from scratch; they are never
device output.
"""
import copy
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def load(name: str) -> dict:
    return json.loads(read(name))


def protocols(v4="up", v6="down"):
    return {"ipv4": {"supported": True, "protocol_state": "up", "routing_state": v4},
            "ipv6": {"supported": True, "protocol_state": "up", "routing_state": v6}}


def vrf(interfaces=(), v4=None, v6=(), **changes):
    record = {"rd": None, "state": "up", "vrf_id": None, "protocols": protocols(),
              "interfaces": tuple(interfaces),
              "interfaces_v4": tuple(interfaces if v4 is None else v4),
              "interfaces_v6": tuple(v6)}
    record.update(changes)
    return record


# show vrf | json


def test_ceos_capture_with_the_default_vrf_only():
    assert eos_vrf.parse_table(read("published_batfish_ceos_vrf_default.json")) == {
        "vrfs": {"default": vrf(("Loopback0", "Ethernet1", "Management0"),
                                v6=("Management0",), vrf_id=0)},
        "interfaces": {"Loopback0": "default", "Ethernet1": "default",
                       "Management0": "default"},
    }


def test_ceos_capture_with_a_user_vrf_and_no_rd():
    assert eos_vrf.parse_table(read("published_batfish_ceos_vrf_two.json")) == {
        "vrfs": {"default": vrf(("Management0",), v6=("Management0",), vrf_id=0),
                 "vxlan_public": vrf(("Ethernet2", "Ethernet1"), vrf_id=1)},
        "interfaces": {"Management0": "default", "Ethernet2": "vxlan_public",
                       "Ethernet1": "vxlan_public"},
    }


def test_napalm_sample_with_an_rd_and_ipv4_routing_off():
    parsed = eos_vrf.parse_table(read("published_napalm_eos_vrf.json"))
    assert parsed["vrfs"]["foo"] == vrf(rd="0:1")
    assert parsed["vrfs"]["bar"] == vrf(protocols=protocols(v4="down"))
    assert parsed["vrfs"]["default"]["vrf_id"] is None


def test_routing_state_is_kept_as_printed_and_maps_to_the_schema_values():
    parsed = eos_vrf.parse_table(read("published_napalm_eos_vrf.json"))["vrfs"]
    assert parsed["bar"]["protocols"]["ipv4"]["routing_state"] == "down"
    assert eos_vrf.routing_ipv4(parsed["bar"]) == "no routing"
    assert eos_vrf.routing_ipv4(parsed["foo"]) == "routing"
    assert set(eos_vrf.ROUTING_VALUES) == eos_vrf._PROTOCOL_STATES
    assert set(eos_vrf.ROUTING_VALUES.values()) == {"routing", "no routing"}


def test_table_shape_keeps_default_and_management_and_reads_an_empty_rd_as_none():
    # On the published cEOS 4.36 data.
    parsed = eos_vrf.parse_table(read("published_batfish_ceos_vrf_two.json"))
    assert "default" in parsed["vrfs"] and parsed["interfaces"]["Management0"] == "default"
    raw = json.loads(read("published_batfish_ceos_vrf_two.json"))
    assert raw["vrfs"]["vxlan_public"]["routeDistinguisher"] == ""
    assert parsed["vrfs"]["vxlan_public"]["rd"] is None
    assert all("description" not in record for record in parsed["vrfs"].values())
    assert eos_vrf.VRF_STATES == {"up"}


def table_with(**changes):
    payload = load("published_batfish_ceos_vrf_two.json")
    payload["vrfs"]["vxlan_public"].update(changes)
    return json.dumps(payload)


def table_without(key):
    payload = load("published_batfish_ceos_vrf_two.json")
    del payload["vrfs"]["vxlan_public"][key]
    return json.dumps(payload)


@pytest.mark.parametrize(("raw", "reason"), [
    (table_with(vrfState="initializing"),
     "unknown vrfState 'initializing'; a capture that prints the word certifies it"),
    (table_with(vrfState="active"), "unknown vrfState 'active'"),
    (table_with(vrfState="Up"), "unknown vrfState 'Up'"),
    (table_with(routeDistinguisher="65002:0101"), "route distinguisher"),
    (table_with(routeDistinguisher=None), "routeDistinguisher has the wrong type"),
    (table_with(protocols={"ipv4": {}}), "has no supported field"),
    (table_with(protocols={**load("published_batfish_ceos_vrf_two.json")["vrfs"]["default"][
        "protocols"], "mpls": {}}), "unknown protocol families"),
    (table_with(interfaces=["Ethernet2"]), "per family but not in interfaces"),
    (table_with(interfaces=["Ethernet2", "Ethernet1", "Et1"], interfacesV4=[]),
     "lists Ethernet1 twice"),
    (table_with(interfaces=["Management0", "Ethernet2", "Ethernet1"]),
     "Management0 is also in VRF default"),
    (table_with(interfaces=["Gi2"], interfacesV4=[]), "'Gi2' is not recognised"),
    (table_with(vrfId=True), "vrfId has the wrong type"),
    (table_with(interfacesV6=None), "interfacesV6 has the wrong type"),
    (table_without("vrfState"), "has no vrfState field"),
    (table_without("interfacesV4"), "has no interfacesV4 field"),
    (json.dumps({"vrfs": {"x": []}}), "VRF x is not an object"),
    (json.dumps({"vrf": {}}), "has no vrfs field"),
    ('{"vrfs": {}, "vrfs": {}}', "duplicate JSON key 'vrfs'"),
    ("[]", "JSON is not an object"),
    ("% Invalid input", "did not return valid JSON"),
    ("", "did not return valid JSON"),
])
def test_synthetic_hostile_vrf_tables_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        eos_vrf.parse_table(raw)


def test_duplicate_keys_inside_a_vrf_are_refused():
    # SYNTHETIC: the published text with a second vrfState key typed into one VRF.
    raw = read("published_batfish_ceos_vrf_two.json").replace(
        '"vrfState": "up",', '"vrfState": "up", "vrfState": "up",', 1)
    with pytest.raises(PackError, match="duplicate JSON key 'vrfState'"):
        eos_vrf.parse_table(raw)


def test_an_empty_vrf_object_is_an_empty_enumeration():
    assert eos_vrf.parse_table('{"vrfs": {}}') == {"vrfs": {}, "interfaces": {}}


# show ip interface | json


def test_napalm_sample_management_interface_in_the_default_vrf():
    assert eos_vrf.parse_interfaces(read("published_napalm_eos_ip_interface.json")) == {
        "Management0": {"vrf": "default", "ipv4": "172.20.20.2/24", "ipv4_secondary": (),
                        "protocol": "up", "raw_protocol": "up",
                        "interface_status": "connected"}}


def test_nautobot_sample_has_an_unaddressed_member_of_a_user_vrf():
    # The mock stores the command output as a JSON value; the test re-serializes it.
    output = load("published_nautobot_eos_onboarding.json")["show ip interface | json"]
    parsed = eos_vrf.parse_interfaces(json.dumps(output))
    assert parsed["Ethernet4"] == {"vrf": "jeff", "ipv4": None, "ipv4_secondary": (),
                                   "protocol": "up", "raw_protocol": "up",
                                   "interface_status": "connected"}
    assert parsed["Ethernet5"]["ipv4_secondary"] == ("2.2.2.3/24", "2.3.3.4/24")
    assert parsed["Ethernet1"]["protocol"] == "down"
    assert set(parsed) == {"Ethernet1", "Ethernet4", "Ethernet5", "Management1"}


def interface_with(**changes):
    payload = load("published_napalm_eos_ip_interface.json")
    payload["interfaces"]["Management0"].update(changes)
    return json.dumps(payload)


def address_with(**changes):
    payload = load("published_napalm_eos_ip_interface.json")
    payload["interfaces"]["Management0"]["interfaceAddress"].update(changes)
    return json.dumps(payload)


@pytest.mark.parametrize(("word", "protocol"), [
    ("up", "up"), ("down", "down"), ("testing", "down"), ("unknown", "down"),
    ("dormant", "down"), ("notPresent", "down"), ("lowerLayerDown", "down"),
])
def test_every_rfc_2863_word_is_admitted_and_only_up_is_up(word, protocol):
    parsed = eos_vrf.parse_interfaces(interface_with(lineProtocolStatus=word))
    assert parsed["Management0"]["protocol"] == protocol
    assert parsed["Management0"]["raw_protocol"] == word
    assert len(eos_vrf.LINE_PROTOCOL) == 7


@pytest.mark.parametrize(("raw", "reason"), [
    (interface_with(lineProtocolStatus="Up"), "unknown lineProtocolStatus 'Up'"),
    (interface_with(lineProtocolStatus="lowerlayerdown"), "unknown lineProtocolStatus"),
    (interface_with(lineProtocolStatus="adminDown"), "unknown lineProtocolStatus"),
    (interface_with(lineProtocolStatus=""), "unknown lineProtocolStatus ''"),
    (interface_with(lineProtocolStatus=None), "lineProtocolStatus has the wrong type"),
    (interface_with(vrf=""), "invalid vrf ''"),
    (interface_with(vrf=" CV_A"), "invalid vrf"),
    (interface_with(name="Management1"), "name field does not match"),
    (interface_with(interfaceStatus=None), "interfaceStatus has the wrong type"),
    (address_with(primaryIp={"address": "172.20.20.2", "maskLen": 33}), "invalid address"),
    (address_with(primaryIp={"address": "0.0.0.0", "maskLen": 8}), "invalid address"),
    (address_with(primaryIp={"address": "172.20.20.2", "maskLen": "24"}),
     "maskLen has the wrong type"),
    (address_with(primaryIp={"address": "172.20.20.02", "maskLen": 24}), "invalid address"),
    (address_with(secondaryIpsOrderedList=[{"address": "0.0.0.0", "maskLen": 0}]),
     "unset or repeated secondary"),
    (address_with(secondaryIpsOrderedList=[{"address": "10.0.0.1", "maskLen": 24}] * 2),
     "unset or repeated secondary"),
    (json.dumps({"interfaces": {"management0": {"name": "management0"}}}),
     "not in canonical form"),
    (json.dumps({"interfaces": {"Nve1": {"name": "Nve1"}}}), "'Nve1' is not recognised"),
    (json.dumps({"interfaces": []}), "interfaces has the wrong type"),
])
def test_synthetic_hostile_interface_reads_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        eos_vrf.parse_interfaces(raw)


def test_missing_vrf_key_is_refused_not_defaulted():
    payload = load("published_napalm_eos_ip_interface.json")
    del payload["interfaces"]["Management0"]["vrf"]
    with pytest.raises(PackError, match="has no vrf field"):
        eos_vrf.parse_interfaces(json.dumps(payload))


# show ip route vrf NAME connected | json


def test_ceos_full_table_with_bgp_routes_is_not_a_connected_read():
    with pytest.raises(PackError, match="route type 'eBGP', which a connected read never"):
        eos_vrf.parse_connected(read("published_batfish_ceos_route_vrf_all.json"))


def connected_only() -> dict:
    # SYNTHETIC: the published `vrf all` table with every non-connected route removed.
    payload = load("published_batfish_ceos_route_vrf_all.json")
    for data in payload["vrfs"].values():
        data["routes"] = {prefix: route for prefix, route in data["routes"].items()
                          if route["routeType"] == "connected"}
    return payload


def route(interface):
    return {"type": "connected", "interface": interface, "hw_programmed": True,
            "kernel_programmed": True, "directly_connected": True, "leaked": False}


def test_ceos_connected_routes_per_vrf():
    assert eos_vrf.parse_connected(json.dumps(connected_only())) == {
        "default": {"table_exists": True, "routing_disabled": False,
                    "all_programmed_hardware": True,
                    "all_programmed_kernel": True,
                    "routes": {"172.20.20.0/24": route("Management0")}},
        "vxlan_public": {"table_exists": True, "routing_disabled": False,
                         "all_programmed_hardware": True,
                         "all_programmed_kernel": True,
                         "routes": {"10.10.10.0/24": route("Ethernet1"),
                                    "11.11.11.0/24": route("Ethernet2")}},
    }


def test_an_empty_routes_object_is_an_empty_table():
    payload = connected_only()
    payload["vrfs"]["vxlan_public"]["routes"] = {}
    assert eos_vrf.parse_connected(json.dumps(payload))["vxlan_public"]["routes"] == {}


def edited(change):
    payload = connected_only()
    data = payload["vrfs"]["vxlan_public"]
    change(data, data["routes"]["10.10.10.0/24"])
    return json.dumps(payload)


@pytest.mark.parametrize(("raw", "reason"), [
    (edited(lambda v, r: r.update(vias=[{"interface": "Ethernet1", "nexthopAddr": "10.0.0.1"}])),
     "via with a next hop"),
    (edited(lambda v, r: r.update(vias=[])), "has 0 vias"),
    (edited(lambda v, r: r.update(vias=[{"interface": "Ethernet1"}] * 2)), "has 2 vias"),
    (edited(lambda v, r: r.update(vias=["Ethernet1"])), "via with a next hop"),
    (edited(lambda v, r: r.update(vias=[{}])), "has no interface field"),
    (edited(lambda v, r: r.update(vias=[{"interface": "Gi2"}])), "'Gi2' is not recognised"),
    (edited(lambda v, r: r.update(routeType="static")), "route type 'static'"),
    (edited(lambda v, r: r.update(hardwareProgrammed="yes")),
     "hardwareProgrammed has the wrong type"),
    (edited(lambda v, r: r.pop("routeLeaked")), "has no routeLeaked field"),
    (edited(lambda v, r: v.update(routingDisabled=None)), "routingDisabled has the wrong type"),
    (edited(lambda v, r: v.pop("allRoutesProgrammedHardware")),
     "has no allRoutesProgrammedHardware field"),
    (edited(lambda v, r: v["routes"].update({"10.10.10.1/24": copy.deepcopy(r)})),
     "not a network prefix"),
    (edited(lambda v, r: v["routes"].update({"10.10.010.0/24": copy.deepcopy(r)})),
     "not a network prefix"),
    (json.dumps({"vrfs": {"CV_A": {"routes": []}}}), "routes has the wrong type"),
])
def test_synthetic_hostile_connected_tables_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        eos_vrf.parse_connected(raw)


def test_ipv6_route_keys_must_already_be_canonical():
    payload = connected_only()
    data = payload["vrfs"]["vxlan_public"]
    data["routes"] = {"2001:DB8::/64": data["routes"]["10.10.10.0/24"]}
    with pytest.raises(PackError, match="not in canonical form"):
        eos_vrf.parse_connected(json.dumps(payload))
