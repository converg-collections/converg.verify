"""EOS OSPF parsers against every committed OSPF capture.

Inputs named SYNTHETIC are derived in the test from a real capture by the one
edit the test names. They are never device output.
"""
import copy
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    UNKNOWN_WORD,
    is_interface_key,
    is_neighbor_key,
    neighbor_key,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "10.100.255.1/Ethernet1"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


FULL = read("eos_ospf_neighbor_detail_device_order.json")
INTERFACE = read("eos_ospf_interface_bdr.json")
# Real captures with several records, for partial reads: three neighbors of eos-01,
# and its three interfaces, one of them a loopback.
NEIGHBORS = read("eos_ospf_neighbor_detail_bdr_drother.json")
INTERFACES = read("eos_ospf_interface_loopback_dr.json")


def edit_entry(raw: str, section: str, pick, **changes) -> str:
    """Return a SYNTHETIC copy of `raw` with one entry of `section` updated."""
    payload = json.loads(raw)
    found = payload["vrfs"]["default"]["instList"]["1"][section]
    found[pick].update(changes)
    return json.dumps(payload)


def assert_one_word_part(parsed, original, key, field, label, word, **changes):
    """Every record reads; the one part leaves exactly `field` out of its record."""
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason, part.text) == (
        key, frozenset({field}), UNKNOWN_WORD, f"{label}: {word}")
    assert "capture" in part.closes and "(type str)" in part.closes and repr(word) not in part.closes
    assert is_neighbor_key(key) or is_interface_key(key)
    want = {name: dict(record) for name, record in original.items()}
    want[key].update(changes)
    del want[key][field]
    assert dict(parsed) == want


def neighbor(epoch, **changes):
    record = {
        "router_id": "10.100.255.1", "interface": "Ethernet1", "address": "10.100.0.1",
        "area": "0.0.0.0", "raw_area": "0.0.0.0", "state": "FULL", "raw_state": "full",
        "neighbor_role": "DR", "raw_role": "DR", "priority": 1,
        "dr_address": "10.100.0.1", "bdr_address": "10.100.0.2",
        "uptime": {"seconds": None, "semantics": "since_last_state_change",
                   "granularity_seconds": None, "certified": False,
                   "basis": "eos_epoch", "transition_epoch": epoch},
        "state_changes": 6,
    }
    record.update(changes)
    return record


def entries(raw: str) -> tuple[dict, list]:
    payload = json.loads(raw)
    return payload, payload["vrfs"]["default"]["instList"]["1"]["ospfNeighborEntries"]


def edited(edit) -> str:
    """Return a SYNTHETIC copy of the real neighbor capture with one edit applied."""
    payload, found = entries(FULL)
    edit(found)
    return json.dumps(payload)


@pytest.mark.parametrize(("name", "epoch"), [
    ("eos_ospf_neighbor_full.json", 1790105482.759337),
    ("eos_ospf_neighbor_detail_device_order.json", 1790118069.35659),
])
def test_each_full_capture_parses_to_one_neighbor_keyed_by_router_id_and_interface(name, epoch):
    assert eos_ospf.parse_neighbor_detail(read(name)) == {KEY: neighbor(epoch)}


def test_the_absent_capture_is_a_valid_empty_enumeration():
    assert eos_ospf.parse_neighbor_detail(read("eos_ospf_neighbor_absent.json")) == {}


def test_synthetic_duplicate_entry_is_refused():
    with pytest.raises(PackError, match="duplicate neighbor 10.100.255.1 on Ethernet1"):
        eos_ospf.parse_neighbor_detail(edited(lambda found: found.append(found[0])))


def parallel_link(found):
    """Add a second link to the same router on Ethernet2, 10.100.0.4/30, still in 2-Way."""
    second = copy.deepcopy(found[0])
    second.update(interfaceName="Ethernet2", interfaceAddress="10.100.0.5",
                  adjacencyState="2Ways")
    second["details"].update(designatedRouter="10.100.0.5", backupDesignatedRouter="10.100.0.6",
                             stateTime=1790200000.5, numberOfStateChanges=2)
    found.append(second)


def test_synthetic_parallel_adjacencies_to_one_router_are_two_records():
    parsed = eos_ospf.parse_neighbor_detail(edited(parallel_link))
    assert parsed == {
        KEY: neighbor(1790118069.35659),
        "10.100.255.1/Ethernet2": neighbor(
            1790200000.5, interface="Ethernet2", address="10.100.0.5", state="2WAY",
            raw_state="2Ways", dr_address="10.100.0.5", bdr_address="10.100.0.6",
            state_changes=2),
    }


def test_synthetic_same_router_twice_on_one_interface_is_refused_even_with_new_addresses():
    def repeat(found):
        second = copy.deepcopy(found[0])
        second["interfaceAddress"] = "10.100.0.9"
        second["details"]["designatedRouter"] = "10.100.0.9"
        found.append(second)

    with pytest.raises(PackError, match="duplicate neighbor 10.100.255.1 on Ethernet1"):
        eos_ospf.parse_neighbor_detail(edited(repeat))


@pytest.mark.parametrize("cut", [1, 40, 200, 600, -30, -2])
def test_synthetic_truncated_json_is_refused(cut):
    with pytest.raises(PackError, match="valid JSON"):
        eos_ospf.parse_neighbor_detail(FULL[:cut])


def test_synthetic_full_edited_to_2ways_is_reported_as_2way_not_dropped():
    raw = edited(lambda found: found[0].update(adjacencyState="2Ways"))
    assert eos_ospf.parse_neighbor_detail(raw) == {
        KEY: neighbor(1790118069.35659, state="2WAY", raw_state="2Ways")}


@pytest.mark.parametrize("word", ["fullAdj", "2ways", "2WAYS", "exchstart", "ExchStart"])
def test_synthetic_unknown_state_word_is_an_unreadable_state(word):
    # The EOS spellings that are not RFC names are admitted exactly as captured.
    raw = edit_entry(NEIGHBORS, "ospfNeighborEntries", 1, adjacencyState=word)
    assert_one_word_part(eos_ospf.parse_neighbor_detail(raw),
                         eos_ospf.parse_neighbor_detail(NEIGHBORS), "10.100.255.3/Ethernet4",
                         "state", "state", word, raw_state=word)


@pytest.mark.parametrize("value", ["", None, 8])
def test_synthetic_non_word_state_is_refused_as_invalid(value):
    with pytest.raises(PackError, match="invalid OSPF state"):
        eos_ospf.parse_neighbor_detail(
            edited(lambda found: found[0].update(adjacencyState=value)))


@pytest.mark.parametrize("path", [
    ("routerId",), ("interfaceName",), ("interfaceAddress",), ("adjacencyState",),
    ("drState",), ("details",), ("details", "areaId"), ("details", "numberOfStateChanges"),
    ("details", "stateTime"),
])
def test_synthetic_missing_required_field_is_refused(path):
    def drop(found):
        node = found[0]
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    with pytest.raises(PackError, match="has no"):
        eos_ospf.parse_neighbor_detail(edited(drop))


@pytest.mark.parametrize(("field", "value"), [
    ("numberOfStateChanges", True), ("numberOfStateChanges", -1), ("numberOfStateChanges", "6"),
    ("stateTime", "1790118069"), ("stateTime", -1.0), ("areaId", "backbone"),
])
def test_synthetic_invalid_detail_value_is_refused(field, value):
    with pytest.raises(PackError, match="invalid"):
        eos_ospf.parse_neighbor_detail(
            edited(lambda found: found[0]["details"].update({field: value})))


def test_synthetic_nan_state_time_is_refused():
    raw = FULL.replace('"stateTime": 1790118069.35659', '"stateTime": NaN')
    assert raw != FULL
    with pytest.raises(PackError, match="invalid stateTime"):
        eos_ospf.parse_neighbor_detail(raw)


def test_synthetic_duplicate_json_key_is_refused():
    raw = FULL.replace('"adjacencyState": "full",',
                       '"adjacencyState": "full",\n"adjacencyState": "full",')
    with pytest.raises(PackError, match='ospf.neighbor: duplicate JSON key \\(type str\\)'):
        eos_ospf.parse_neighbor_detail(raw)


def test_synthetic_dr_word_that_contradicts_the_dr_address_is_refused():
    raw = edited(lambda found: found[0]["details"].update(designatedRouter="10.100.0.2"))
    with pytest.raises(PackError, match="drState 'DR' but the DR is 10.100.0.2"):
        eos_ospf.parse_neighbor_detail(raw)


@pytest.mark.parametrize(("word", "dr"), [
    ("BDR", "10.100.0.1"), ("DROTHER", "10.100.0.1"), (None, "10.100.0.1"),
])
def test_synthetic_role_word_that_contradicts_the_addresses_is_refused(word, dr):
    # In this capture the neighbor is the DR, so BDR, DROTHER and no role all disagree.
    raw = edited(lambda found: found[0].update(drState=word))
    with pytest.raises(PackError, match=f"drState {word!r} but the DR is {dr}"):
        eos_ospf.parse_neighbor_detail(raw)


@pytest.mark.parametrize("word", ["drOther", "Dr", "p2p", "BACKUP"])
def test_synthetic_uncaptured_role_word_is_an_unreadable_role(word):
    # An unknown word is never read as None: None means the device printed no role,
    # which demands FULL, while an unknown word stays unreadable. The role check
    # against the addresses cannot run on an unread role.
    raw = edit_entry(NEIGHBORS, "ospfNeighborEntries", 0, drState=word)
    assert_one_word_part(eos_ospf.parse_neighbor_detail(raw),
                         eos_ospf.parse_neighbor_detail(NEIGHBORS), "10.100.255.1/Ethernet1",
                         "neighbor_role", "drState", word, raw_role=word)


@pytest.mark.parametrize("value", ["", 1, True])
def test_synthetic_non_word_role_is_refused_as_invalid(value):
    with pytest.raises(PackError, match="invalid OSPF drState"):
        eos_ospf.parse_neighbor_detail(edited(lambda found: found[0].update(drState=value)))


def test_a_missing_cell_is_refused_not_read_as_empty():
    with pytest.raises(PackError, match="no VRF blue section"):
        eos_ospf.parse_neighbor_detail(FULL, vrf="blue")
    with pytest.raises(PackError, match="no instance 2 section"):
        eos_ospf.parse_neighbor_detail(FULL, process="2")
    with pytest.raises(PackError, match="no vrfs section"):
        eos_ospf.parse_neighbor_detail('{"vrfs_": {}}')


def test_synthetic_non_list_entries_are_refused():
    payload = json.loads(FULL)
    instance = payload["vrfs"]["default"]["instList"]["1"]
    instance["ospfNeighborEntries"] = {"10.100.255.1": instance["ospfNeighborEntries"][0]}
    with pytest.raises(PackError, match="not a list"):
        eos_ospf.parse_neighbor_detail(json.dumps(payload))


def interface(**changes):
    record = {
        "interface": "Ethernet1", "area": "0.0.0.0", "raw_area": "0.0.0.0",
        "local_role": "BDR", "raw_local_state": "backupDr", "address": "10.100.0.2",
        "prefix_length": 30, "process": "1", "router_id": None, "network_type": "broadcast",
        "raw_network_type": "broadcast", "passive": False, "priority": 1, "cost": 10, "dr_router_id": "10.100.255.1",
        "bdr_router_id": "10.100.255.2", "neighbor_count": 1, "adjacent_count": None,
        "adjacent_neighbors": None, "line_status": None, "line_protocol": None,
    }
    record.update(changes)
    return record


def interface_edited(edit) -> str:
    """Return a SYNTHETIC copy of the real interface capture with one edit applied."""
    payload = json.loads(INTERFACE)
    edit(payload["vrfs"]["default"]["instList"]["1"]["interfaces"])
    return json.dumps(payload)


def test_the_interface_capture_parses_to_one_record_keyed_by_interface():
    assert eos_ospf.parse_interface(INTERFACE) == {"Ethernet1": interface()}


def test_synthetic_empty_interface_object_is_an_empty_enumeration():
    assert eos_ospf.parse_interface(interface_edited(lambda found: found.clear())) == {}


@pytest.mark.parametrize("key", ["state", "area", "interfaceAddress", "interfaceMask",
                                 "interfaceType", "neighborCount"])
def test_synthetic_interface_missing_required_field_is_refused(key):
    with pytest.raises(PackError, match="has no"):
        eos_ospf.parse_interface(interface_edited(lambda found: found["Ethernet1"].pop(key)))


@pytest.mark.parametrize("word", ["pointToPoint", "waiting", "down", "DR", "bdr"])
def test_synthetic_uncaptured_local_state_word_is_an_unreadable_role(word):
    raw = edit_entry(INTERFACES, "interfaces", "Ethernet4", state=word)
    assert_one_word_part(eos_ospf.parse_interface(raw), eos_ospf.parse_interface(INTERFACES),
                         "Ethernet4", "local_role", "interface state", word,
                         raw_local_state=word)


@pytest.mark.parametrize("word", ["pointToPoint", "loopback", "nonBroadcast"])
def test_synthetic_uncaptured_network_type_word_is_an_unreadable_type(word):
    # Each field is its own JSON key, so the other fields of the entry still read.
    raw = edit_entry(INTERFACES, "interfaces", "Ethernet4", interfaceType=word)
    assert_one_word_part(eos_ospf.parse_interface(raw), eos_ospf.parse_interface(INTERFACES),
                         "Ethernet4", "network_type", "network type", word,
                         raw_network_type=word)


def test_synthetic_unknown_words_on_two_records_are_two_parts():
    raw = edit_entry(INTERFACES, "interfaces", "Ethernet4", interfaceType="pointToPoint")
    raw = edit_entry(raw, "interfaces", "Loopback9", state="loopback")
    parsed = eos_ospf.parse_interface(raw)
    assert {(p.key, p.fields) for p in parsed.unreadable} == {
        ("Ethernet4", frozenset({"network_type"})), ("Loopback9", frozenset({"local_role"}))}
    assert parsed["Ethernet1"] == eos_ospf.parse_interface(INTERFACES)["Ethernet1"]


@pytest.mark.parametrize("value", [["broadcast"], 1, ""])
def test_synthetic_json_type_error_in_a_word_field_is_still_refused(value):
    with pytest.raises(PackError, match="invalid interfaceType"):
        eos_ospf.parse_interface(edit_entry(INTERFACES, "interfaces", "Ethernet4",
                                            interfaceType=value))


def test_synthetic_passive_true_is_read_and_a_missing_passive_is_undetermined():
    passive = eos_ospf.parse_interface(
        interface_edited(lambda found: found["Ethernet1"].update(passive=True)))
    assert passive["Ethernet1"] == interface(passive=True)
    missing = eos_ospf.parse_interface(
        interface_edited(lambda found: found["Ethernet1"].pop("passive")))
    assert missing["Ethernet1"] == interface(passive=None)


@pytest.mark.parametrize("value", ["false", 0, 1])
def test_synthetic_non_boolean_passive_is_refused(value):
    with pytest.raises(PackError, match="invalid passive"):
        eos_ospf.parse_interface(
            interface_edited(lambda found: found["Ethernet1"].update(passive=value)))


def test_the_interface_count_and_the_neighbor_records_share_the_interface_name():
    # EOS gives only a count. The completeness data is that count against the
    # neighbor records whose key names the same interface.
    local = eos_ospf.parse_interface(INTERFACE)["Ethernet1"]
    peers = eos_ospf.parse_neighbor_detail(FULL)
    on_link = [key for key, record in peers.items() if record["interface"] == "Ethernet1"]
    assert on_link == [neighbor_key("10.100.255.1", local["interface"])]
    assert len(on_link) >= local["neighbor_count"] == 1


def test_synthetic_truncated_interface_json_is_refused():
    with pytest.raises(PackError, match="valid JSON"):
        eos_ospf.parse_interface(INTERFACE[:-40])


def test_the_two_vendors_agree_on_the_segment_they_share():
    # Real captures from one session on 2026-09-27: each side's interface read
    # names the role the other side's neighbor read gives it.
    ios_local = ios_ospf.parse_interface(read("ios_ospf_interface_dr.txt"))["GigabitEthernet2"]
    eos_local = eos_ospf.parse_interface(INTERFACE)["Ethernet1"]
    eos_peer = eos_ospf.parse_neighbor_detail(FULL)[KEY]
    ios_peer = ios_ospf.parse_neighbor_detail(
        read("ios_ospf_neighbor_detail_4d.txt"))["10.100.255.2/GigabitEthernet2"]
    assert (ios_local["local_role"], eos_peer["neighbor_role"]) == ("DR", "DR")
    assert (eos_local["local_role"], ios_peer["neighbor_role"]) == ("BDR", "BDR")
    assert eos_peer["address"] == ios_local["address"]
    assert ios_peer["address"] == eos_local["address"]
    assert eos_peer["area"] == ios_local["area"] == eos_local["area"] == ios_peer["area"]


# Day 0 captures, 2026-09-27. eos-01 (10.100.255.2) is DR on Ethernet1 (to ios-01
# Gi2) and on the shared segment Ethernet4 (10.100.1.0/29); eos-02 (10.100.255.3)
# is a DROTHER on the segment through its Ethernet1.
def segment_neighbor(epoch, router_id, interface_name, address, dr, bdr, **changes):
    record = neighbor(epoch, router_id=router_id, interface=interface_name, address=address,
                      dr_address=dr, bdr_address=bdr)
    record.update(changes)
    return record


def roles_and_states(name: str) -> dict:
    parsed = eos_ospf.parse_neighbor_detail(read(name))
    return {key: (record["state"], record["raw_state"], record["neighbor_role"],
                  record["raw_role"]) for key, record in parsed.items()}


def test_the_eos02_capture_reads_the_2ways_drother_pair():
    # The rule-1 branch from the device: eos-02 and ios-01 are both DROTHER and stop
    # at 2-Way, printed as adjacencyState 2Ways and drState DROTHER.
    assert eos_ospf.parse_neighbor_detail(read("eos_ospf_neighbor_detail_2ways.json")) == {
        "10.100.255.1/Ethernet1": segment_neighbor(
            1790547506.22699, "10.100.255.1", "Ethernet1", "10.100.1.1", "10.100.1.2",
            "0.0.0.0", state="2WAY", raw_state="2Ways", neighbor_role="DROTHER",
            raw_role="DROTHER", priority=0, state_changes=3),
        "10.100.255.2/Ethernet1": segment_neighbor(
            1790547531.227206, "10.100.255.2", "Ethernet1", "10.100.1.2", "10.100.1.2",
            "0.0.0.0"),
    }


def test_the_eos01_capture_reads_bdr_drother_and_one_router_on_two_interfaces():
    assert roles_and_states("eos_ospf_neighbor_detail_bdr_drother.json") == {
        "10.100.255.1/Ethernet1": ("FULL", "full", "BDR", "BDR"),
        "10.100.255.3/Ethernet4": ("FULL", "full", "DROTHER", "DROTHER"),
        "10.100.255.1/Ethernet4": ("FULL", "full", "DROTHER", "DROTHER"),
    }


@pytest.mark.parametrize(("name", "expected"), [
    ("eos_ospf_neighbor_detail_init.json", {
        "10.100.255.1/Ethernet1": ("INIT", "init", None, None),
        "10.100.255.2/Ethernet1": ("FULL", "full", "DR", "DR"),
    }),
    ("eos_ospf_neighbor_detail_exchstart.json", {
        "10.100.255.1/Ethernet1": ("FULL", "full", "BDR", "BDR"),
        "10.100.255.3/Ethernet4": ("EXSTART", "exchStart", None, None),
        "10.100.255.1/Ethernet4": ("FULL", "full", "DROTHER", "DROTHER"),
    }),
    ("eos_ospf_neighbor_detail_full_no_dr.json", {
        "10.100.255.1/Ethernet1": ("FULL", "full", "BDR", "BDR"),
        "10.100.255.3/Ethernet4": ("FULL", "full", None, None),
        "10.100.255.1/Ethernet4": ("FULL", "full", "DROTHER", "DROTHER"),
    }),
])
def test_transitional_captures_read_the_state_words_and_a_null_role_as_no_role(name, expected):
    # drState null is the device printing no role, always with DR 0.0.0.0. It is
    # None, which demands FULL; it is not an unknown word.
    assert roles_and_states(name) == expected
    for record in eos_ospf.parse_neighbor_detail(read(name)).values():
        if record["neighbor_role"] is None:
            assert (record["dr_address"], record["bdr_address"]) == ("0.0.0.0", "0.0.0.0")


def test_the_null_role_is_printed_as_json_null_not_omitted():
    _, found = entries(read("eos_ospf_neighbor_detail_init.json"))
    assert "drState" in found[0] and found[0]["drState"] is None


def test_the_eos01_interface_capture_reads_the_loopback_as_broadcast_dr():
    # EOS has no loopback network type: Loopback9 prints interfaceType broadcast and
    # state dr, so an EOS loopback expectation is broadcast, per vendor.
    parsed = eos_ospf.parse_interface(read("eos_ospf_interface_loopback_dr.json"))
    assert parsed["Loopback9"] == interface(
        interface="Loopback9", area="0.0.0.1", raw_area="0.0.0.1", local_role="DR",
        raw_local_state="dr", address="10.100.251.2", prefix_length=32,
        dr_router_id="10.100.255.2", bdr_router_id=None, neighbor_count=0)
    assert {name: (r["local_role"], r["network_type"]) for name, r in parsed.items()} == {
        "Ethernet1": ("DR", "broadcast"), "Ethernet4": ("DR", "broadcast"),
        "Loopback9": ("DR", "broadcast"),
    }


def test_the_eos02_interface_capture_reads_drother():
    assert eos_ospf.parse_interface(read("eos_ospf_interface_drother.json")) == {
        "Ethernet1": interface(
            local_role="DROTHER", raw_local_state="drOther", address="10.100.1.3",
            prefix_length=29, priority=0, dr_router_id="10.100.255.2", bdr_router_id=None,
            neighbor_count=2),
    }


def test_the_three_nodes_agree_on_the_drother_2way_pair():
    # One snapshot, 2026-09-27 22:20 UTC: each DROTHER sees the other in 2WAY and the
    # DR in FULL, and the DR sees both in FULL.
    ios_local = ios_ospf.parse_interface(
        read("ios_ospf_interface_loopback_drother.txt"))["GigabitEthernet5"]
    ios_peers = ios_ospf.parse_neighbor_detail(read("ios_ospf_neighbor_detail_2way_drother.txt"))
    eos2_local = eos_ospf.parse_interface(read("eos_ospf_interface_drother.json"))["Ethernet1"]
    eos2_peers = eos_ospf.parse_neighbor_detail(read("eos_ospf_neighbor_detail_2ways.json"))
    eos1_peers = eos_ospf.parse_neighbor_detail(read("eos_ospf_neighbor_detail_bdr_drother.json"))
    assert (ios_local["local_role"], eos2_local["local_role"]) == ("DROTHER", "DROTHER")
    assert ios_peers["10.100.255.3/GigabitEthernet5"]["state"] == "2WAY"
    assert eos2_peers["10.100.255.1/Ethernet1"]["state"] == "2WAY"
    assert ios_peers["10.100.255.3/GigabitEthernet5"]["neighbor_role"] == "DROTHER"
    assert eos2_peers["10.100.255.1/Ethernet1"]["neighbor_role"] == "DROTHER"
    assert {eos1_peers[key]["state"] for key in
            ("10.100.255.1/Ethernet4", "10.100.255.3/Ethernet4")} == {"FULL"}
    assert eos1_peers["10.100.255.1/Ethernet1"]["neighbor_role"] == "BDR"
