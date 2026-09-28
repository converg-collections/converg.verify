"""IOS-XE OSPF parsers against every committed OSPF capture.

Inputs named SYNTHETIC are derived in the test from a real capture by the one
edit the test names. They are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    UnknownWord,
    neighbor_key,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "10.100.255.2/GigabitEthernet2"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def uptime(seconds, grain, certified=True):
    return {"seconds": seconds, "semantics": "neighbor_up_duration",
            "granularity_seconds": grain, "certified": certified, "basis": "ios_duration",
            "transition_epoch": None}


def neighbor(**changes):
    record = {
        "router_id": "10.100.255.2", "interface": "GigabitEthernet2", "address": "10.100.0.2",
        "area": "0.0.0.0", "raw_area": "0", "state": "FULL", "raw_state": "FULL",
        "neighbor_role": "BDR", "raw_role": "DR is 10.100.0.1 BDR is 10.100.0.2",
        "priority": 1, "dr_address": "10.100.0.1", "bdr_address": "10.100.0.2",
        "uptime": uptime(129, 1), "state_changes": 6,
    }
    record.update(changes)
    return record


FULL = read("ios_ospf_neighbor_detail_full.txt")
INTERFACE = read("ios_ospf_interface_dr.txt")


@pytest.mark.parametrize(("name", "age"), [
    ("ios_ospf_neighbor_detail_full.txt", uptime(129, 1)),
    ("ios_ospf_neighbor_detail_1d.txt", uptime(86400, 3600)),
    ("ios_ospf_neighbor_detail_4d.txt", uptime(4 * 86400 + 22 * 3600, 3600)),
])
def test_each_full_capture_parses_to_one_neighbor_keyed_by_router_id_and_interface(name, age):
    assert ios_ospf.parse_neighbor_detail(read(name)) == {KEY: neighbor(uptime=age)}


def test_the_device_indent_and_uptime_padding_are_part_of_the_real_output():
    # The 1d capture keeps the device's leading space and the padded uptime field.
    raw = read("ios_ospf_neighbor_detail_1d.txt")
    assert raw.startswith(" Neighbor ")
    assert "Neighbor is up for 1d00h   \n" in raw


def test_the_absent_capture_is_a_valid_empty_enumeration():
    assert read("ios_ospf_neighbor_detail_absent.txt") == "\n"
    assert ios_ospf.parse_neighbor_detail(read("ios_ospf_neighbor_detail_absent.txt")) == {}


def test_the_summary_table_is_not_accepted_as_detail_output():
    with pytest.raises(PackError, match="text before the first block"):
        ios_ospf.parse_neighbor_detail(read("ios_ospf_neighbor_full.txt"))


def test_synthetic_duplicate_block_is_refused():
    with pytest.raises(PackError, match="duplicate neighbor 10.100.255.2 on GigabitEthernet2"):
        ios_ospf.parse_neighbor_detail(FULL + FULL)


def synthetic_parallel_link() -> str:
    """The real 4d capture plus a second link to the same router on Gi3, 10.100.0.4/30."""
    real = read("ios_ospf_neighbor_detail_4d.txt")
    second = (real.replace("10.100.0.1", "10.100.0.5").replace("10.100.0.2", "10.100.0.6")
              .replace("GigabitEthernet2", "GigabitEthernet3").replace("4d22h", "00:00:41"))
    return real + second


def test_synthetic_parallel_adjacencies_to_one_router_are_two_records():
    parsed = ios_ospf.parse_neighbor_detail(synthetic_parallel_link())
    assert set(parsed) == {KEY, "10.100.255.2/GigabitEthernet3"}
    assert parsed[KEY] == neighbor(uptime=uptime(4 * 86400 + 22 * 3600, 3600))
    assert parsed["10.100.255.2/GigabitEthernet3"] == neighbor(
        interface="GigabitEthernet3", address="10.100.0.6", dr_address="10.100.0.5",
        bdr_address="10.100.0.6", raw_role="DR is 10.100.0.5 BDR is 10.100.0.6",
        uptime=uptime(41, 1))


def test_synthetic_parallel_link_that_is_not_full_stays_its_own_record():
    # One link up and one link stuck: the stuck one must stay visible, not merge.
    real = read("ios_ospf_neighbor_detail_4d.txt")
    raw = synthetic_parallel_link()
    raw = raw[:len(real)] + raw[len(real):].replace("State is FULL", "State is INIT")
    parsed = ios_ospf.parse_neighbor_detail(raw)
    assert parsed[KEY]["state"] == "FULL"
    assert parsed["10.100.255.2/GigabitEthernet3"]["state"] == "INIT"


def test_synthetic_same_router_twice_on_one_interface_is_refused_even_with_new_addresses():
    second = FULL.replace("10.100.0.2", "10.100.0.9")
    with pytest.raises(PackError, match="duplicate neighbor 10.100.255.2 on GigabitEthernet2"):
        ios_ospf.parse_neighbor_detail(FULL + second)


def test_the_key_splits_on_its_first_slash_when_the_interface_name_holds_one():
    key = neighbor_key("10.100.255.2", "GigabitEthernet0/0/1")
    assert key == "10.100.255.2/GigabitEthernet0/0/1"
    assert key.split("/", 1) == ["10.100.255.2", "GigabitEthernet0/0/1"]


def synthetic_second_neighbor() -> str:
    return (FULL.replace("10.100.255.2", "10.100.255.3").replace("10.100.0.2", "10.100.0.3")
            .replace("GigabitEthernet2", "GigabitEthernet3"))


def test_synthetic_two_neighbors_parse_to_two_records():
    parsed = ios_ospf.parse_neighbor_detail(FULL + synthetic_second_neighbor())
    second = "10.100.255.3/GigabitEthernet3"
    assert set(parsed) == {KEY, second}
    assert parsed[second]["interface"] == "GigabitEthernet3"
    # The BDR address was edited too, so the second neighbor is still the BDR.
    assert parsed[second]["neighbor_role"] == "BDR"


@pytest.mark.parametrize("kept", range(1, len(FULL.splitlines())))
def test_synthetic_truncation_at_every_line_is_refused(kept):
    cut = "\n".join(FULL.splitlines()[:kept]) + "\n"
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail(cut)


@pytest.mark.parametrize("kept", range(1, len(FULL.splitlines())))
def test_synthetic_truncation_inside_a_later_block_is_refused(kept):
    second = synthetic_second_neighbor().splitlines()
    cut = FULL + "\n".join(second[:kept]) + "\n"
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail(cut)


def test_synthetic_truncation_mid_line_is_refused():
    with pytest.raises(PackError, match="truncated"):
        ios_ospf.parse_neighbor_detail(FULL.rstrip("\n")[:-4])


def test_synthetic_full_edited_to_2way_is_reported_as_2way_not_dropped():
    parsed = ios_ospf.parse_neighbor_detail(FULL.replace("State is FULL", "State is 2WAY"))
    assert parsed == {KEY: neighbor(state="2WAY", raw_state="2WAY",
                                                uptime=uptime(129, 1, certified=False))}


@pytest.mark.parametrize("word", ["Full/BDR", "FULLY", "2-WAY", ""])
def test_synthetic_unknown_state_word_is_refused(word):
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail(FULL.replace("State is FULL", f"State is {word}"))


@pytest.mark.parametrize("prefix", [
    "In the area", "Neighbor priority is", "DR is", "Neighbor is up for",
])
def test_synthetic_missing_required_line_is_refused(prefix):
    lines = [line for line in FULL.splitlines() if not line.strip().startswith(prefix)]
    with pytest.raises(PackError, match="has no"):
        ios_ospf.parse_neighbor_detail("\n".join(lines) + "\n")


def test_synthetic_repeated_required_line_is_refused():
    lines = FULL.splitlines()
    lines.insert(2, lines[2])
    with pytest.raises(PackError, match="repeats"):
        ios_ospf.parse_neighbor_detail("\n".join(lines) + "\n")


def test_synthetic_role_is_undetermined_when_no_dr_is_elected():
    parsed = ios_ospf.parse_neighbor_detail(
        FULL.replace("DR is 10.100.0.1 BDR is 10.100.0.2", "DR is 0.0.0.0 BDR is 0.0.0.0"))
    assert parsed[KEY]["neighbor_role"] is None


def test_synthetic_role_is_drother_when_the_neighbor_is_neither_dr_nor_bdr():
    parsed = ios_ospf.parse_neighbor_detail(
        FULL.replace("DR is 10.100.0.1 BDR is 10.100.0.2", "DR is 10.100.0.1 BDR is 10.100.0.9"))
    assert parsed[KEY]["neighbor_role"] == "DROTHER"


@pytest.mark.parametrize(("area", "expected"), [("1", "0.0.0.1"), ("0.0.0.7", "0.0.0.7"),
                                                  ("4294967295", "255.255.255.255")])
def test_synthetic_area_forms_normalize_to_a_dotted_quad(area, expected):
    parsed = ios_ospf.parse_neighbor_detail(FULL.replace("area 0 via", f"area {area} via"))
    assert (parsed[KEY]["area"], parsed[KEY]["raw_area"]) == (
        expected, area)


@pytest.mark.parametrize("area", ["4294967296", "backbone", "0.0.0"])
def test_synthetic_invalid_area_is_refused(area):
    with pytest.raises(PackError, match="invalid OSPF area"):
        ios_ospf.parse_neighbor_detail(FULL.replace("area 0 via", f"area {area} via"))


def test_synthetic_uncertified_uptime_rendering_is_kept_uncertified():
    parsed = ios_ospf.parse_neighbor_detail(
        FULL.replace("up for 00:02:09", "up for 1w2d"))
    assert parsed[KEY]["uptime"] == uptime(9 * 86400, 86400, certified=False)


def test_non_text_input_is_refused():
    with pytest.raises(PackError, match="not text"):
        ios_ospf.parse_neighbor_detail(None)


def interface(**changes):
    record = {
        "interface": "GigabitEthernet2", "area": "0.0.0.0", "raw_area": "0",
        "local_role": "DR", "raw_local_state": "DR", "address": "10.100.0.1",
        "prefix_length": 30, "process": "1", "router_id": "10.100.255.1",
        "network_type": "broadcast", "raw_network_type": "BROADCAST", "passive": False,
        "priority": 1, "cost": 1,
        "dr_router_id": "10.100.255.1", "bdr_router_id": "10.100.255.2",
        "neighbor_count": 1, "adjacent_count": 1, "adjacent_neighbors": ("10.100.255.2",),
        "line_status": "up", "line_protocol": "up",
    }
    record.update(changes)
    return record


def test_the_interface_capture_parses_to_one_record_keyed_by_interface():
    assert ios_ospf.parse_interface(INTERFACE) == {"GigabitEthernet2": interface()}


def test_empty_interface_output_is_an_empty_enumeration():
    assert ios_ospf.parse_interface("\n") == {}


def test_synthetic_duplicate_interface_block_is_refused():
    with pytest.raises(PackError, match="duplicate interface GigabitEthernet2"):
        ios_ospf.parse_interface(INTERFACE + INTERFACE)


@pytest.mark.parametrize("kept", range(1, len(INTERFACE.splitlines())))
def test_synthetic_interface_truncation_at_every_line_is_refused(kept):
    cut = "\n".join(INTERFACE.splitlines()[:kept]) + "\n"
    with pytest.raises(PackError):
        ios_ospf.parse_interface(cut)


def test_synthetic_missing_adjacent_neighbor_line_is_refused():
    lines = [line for line in INTERFACE.splitlines() if "Adjacent with neighbor" not in line]
    with pytest.raises(PackError, match="lists 0 adjacent neighbors"):
        ios_ospf.parse_interface("\n".join(lines) + "\n")


@pytest.mark.parametrize("prefix", [
    "Internet Address", "Process ID", "Transmit Delay", "Neighbor Count",
])
def test_synthetic_interface_missing_required_line_is_refused(prefix):
    lines = [line for line in INTERFACE.splitlines() if not line.strip().startswith(prefix)]
    with pytest.raises(PackError, match="has no"):
        ios_ospf.parse_interface("\n".join(lines) + "\n")


@pytest.mark.parametrize("word", ["POINT_TO_POINT", "WAITING", "DOWN", "dr", "Dr"])
def test_synthetic_uncaptured_local_state_word_refuses_the_read_by_name(word):
    # An unknown word is never read as None: None means the device printed no role.
    with pytest.raises(UnknownWord, match=f"unknown OSPF interface state '{word}'") as caught:
        ios_ospf.parse_interface(INTERFACE.replace("State DR,", f"State {word},"))
    assert (caught.value.field, caught.value.word) == ("interface state", word)


@pytest.mark.parametrize("word", ["POINT_TO_POINT", "NON_BROADCAST", "Broadcast"])
def test_synthetic_uncaptured_network_type_word_refuses_the_read_by_name(word):
    with pytest.raises(UnknownWord, match=f"unknown OSPF network type '{word}'") as caught:
        ios_ospf.parse_interface(INTERFACE.replace("Type BROADCAST", f"Type {word}"))
    assert (caught.value.field, caught.value.word) == ("network type", word)


@pytest.mark.parametrize("word", ["BDR", "DROTHER"])
def test_synthetic_local_role_that_contradicts_the_dr_line_is_refused(word):
    # In the DR capture the router is the DR, so no other role word can agree.
    with pytest.raises(PackError, match=f"State {word} but the DR is 10.100.255.1"):
        ios_ospf.parse_interface(INTERFACE.replace("State DR,", f"State {word},"))


def test_synthetic_missing_hello_timer_leaves_passive_undetermined():
    lines = [line for line in INTERFACE.splitlines() if "Hello due in" not in line]
    parsed = ios_ospf.parse_interface("\n".join(lines) + "\n")
    assert parsed["GigabitEthernet2"] == interface(passive=None)


def test_synthetic_repeated_hello_timer_line_is_refused():
    lines = INTERFACE.splitlines()
    at = next(i for i, line in enumerate(lines) if "Hello due in" in line)
    lines.insert(at, lines[at])
    with pytest.raises(PackError, match="repeats the hello due line"):
        ios_ospf.parse_interface("\n".join(lines) + "\n")


def test_synthetic_parallel_link_interface_reads_join_the_parallel_neighbor_records():
    # Completeness data for parallel links: each interface names the router once, and
    # the pair (router id, interface) finds exactly one neighbor record each.
    second = (INTERFACE.replace("GigabitEthernet2", "GigabitEthernet3")
              .replace("10.100.0.1", "10.100.0.5").replace("10.100.0.2", "10.100.0.6"))
    interfaces = ios_ospf.parse_interface(INTERFACE + second)
    neighbors = ios_ospf.parse_neighbor_detail(synthetic_parallel_link())
    wanted = {neighbor_key(router_id, name)
              for name, record in interfaces.items()
              for router_id in record["adjacent_neighbors"]}
    assert wanted == set(neighbors)


def test_synthetic_unindented_unknown_line_is_refused():
    with pytest.raises(PackError, match="unrecognized line"):
        ios_ospf.parse_interface("% OSPF: process not running\n" + INTERFACE)


def test_the_two_reads_of_one_session_agree_on_the_segment():
    # Real captures from one session: ios_ospf_interface_dr.txt and
    # ios_ospf_neighbor_detail_4d.txt, 2026-09-27.
    local = ios_ospf.parse_interface(INTERFACE)["GigabitEthernet2"]
    peer = ios_ospf.parse_neighbor_detail(read("ios_ospf_neighbor_detail_4d.txt"))
    # The completeness data: every adjacent router id has a record on this interface.
    assert {neighbor_key(router_id, local["interface"])
            for router_id in local["adjacent_neighbors"]} == set(peer)
    assert peer[KEY]["interface"] == local["interface"]
    assert peer[KEY]["area"] == local["area"]
    assert peer[KEY]["dr_address"] == local["address"]


# Day 0 captures, 2026-09-27: ios-01 on the shared segment Gi5 (10.100.1.0/29) with
# eos-01 as DR and eos-02 as a second DROTHER, plus Gi2 and the area 1 Loopback9.
SEGMENT = read("ios_ospf_interface_loopback_drother.txt")
TWO_WAY = read("ios_ospf_neighbor_detail_2way_drother.txt")
EXSTART = read("ios_ospf_neighbor_detail_exstart.txt")


def segment_neighbor(router_id, interface_name, address, dr, bdr, **changes):
    record = neighbor(router_id=router_id, interface=interface_name, address=address,
                      dr_address=dr, bdr_address=bdr, raw_role=f"DR is {dr} BDR is {bdr}")
    record.update(changes)
    return record


def test_the_segment_interface_capture_reads_drother_bdr_and_the_loopback_block():
    assert ios_ospf.parse_interface(SEGMENT) == {
        "GigabitEthernet5": interface(
            interface="GigabitEthernet5", local_role="DROTHER", raw_local_state="DROTHER",
            address="10.100.1.1", prefix_length=29, priority=0,
            dr_router_id="10.100.255.2", bdr_router_id=None, neighbor_count=2),
        "GigabitEthernet2": interface(
            local_role="BDR", raw_local_state="BDR",
            dr_router_id="10.100.255.2", bdr_router_id="10.100.255.1"),
        "Loopback9": {
            "interface": "Loopback9", "area": "0.0.0.1", "raw_area": "1",
            "local_role": None, "raw_local_state": None, "address": "10.100.251.1",
            "prefix_length": 32, "process": "1", "router_id": "10.100.255.1",
            "network_type": "loopback", "raw_network_type": "LOOPBACK", "passive": None,
            "priority": None, "cost": 1, "dr_router_id": None, "bdr_router_id": None,
            "neighbor_count": None, "adjacent_count": None, "adjacent_neighbors": None,
            "line_status": "up", "line_protocol": "up",
        },
    }


def test_the_loopback_role_is_none_because_the_device_prints_no_state_line():
    block = SEGMENT[SEGMENT.index("Loopback9 is up"):]
    assert "Transmit Delay" not in block
    assert ios_ospf.parse_interface(block)["Loopback9"]["local_role"] is None


@pytest.mark.parametrize("kept", range(1, len(SEGMENT.splitlines())))
def test_synthetic_segment_interface_truncation_at_every_line_is_refused(kept):
    lines = SEGMENT.splitlines()
    cut = "\n".join(lines[:kept]) + "\n"
    if not lines[kept][:1].isspace():
        # A cut between two whole blocks leaves whole blocks; the neighbor join and
        # the interface list catch that, not this parser.
        assert len(ios_ospf.parse_interface(cut)) == sum(
            not line[:1].isspace() for line in lines[:kept])
        return
    with pytest.raises(PackError):
        ios_ospf.parse_interface(cut)


def test_synthetic_loopback_block_with_a_state_line_is_refused():
    raw = SEGMENT.replace(
        "  Loopback interface is treated as a stub Host\n",
        "  Transmit Delay is 1 sec, State DR, Priority 1\n"
        "  Loopback interface is treated as a stub Host\n")
    with pytest.raises(PackError, match="LOOPBACK block with a state and priority line"):
        ios_ospf.parse_interface(raw)


def test_synthetic_broadcast_block_ending_on_the_stub_host_line_is_refused():
    raw = SEGMENT.replace("Network Type LOOPBACK", "Network Type BROADCAST")
    with pytest.raises(PackError, match="Loopback9 is truncated"):
        ios_ospf.parse_interface(raw)


def test_synthetic_loopback_block_ending_on_the_suppress_hello_line_is_refused():
    raw = SEGMENT.replace("Network Type BROADCAST, Cost: 1\n", "Network Type LOOPBACK, Cost: 1\n")
    with pytest.raises(PackError, match="GigabitEthernet5 is truncated"):
        ios_ospf.parse_interface(raw)


def test_the_2way_capture_reads_the_drother_pair_and_one_router_on_two_interfaces():
    # The rule-1 branch from the device: ios-01 (DROTHER on Gi5) and 10.100.255.3
    # (DROTHER) stop at 2WAY. eos-01 is on Gi5 and on Gi2: two adjacencies, two records.
    assert ios_ospf.parse_neighbor_detail(TWO_WAY) == {
        "10.100.255.2/GigabitEthernet5": segment_neighbor(
            "10.100.255.2", "GigabitEthernet5", "10.100.1.2", "10.100.1.2", "0.0.0.0",
            neighbor_role="DR", uptime=uptime(118, 1)),
        "10.100.255.3/GigabitEthernet5": segment_neighbor(
            "10.100.255.3", "GigabitEthernet5", "10.100.1.3", "10.100.1.2", "0.0.0.0",
            state="2WAY", raw_state="2WAY", neighbor_role="DROTHER", priority=0,
            state_changes=2, uptime=uptime(127, 1, certified=False)),
        "10.100.255.2/GigabitEthernet2": segment_neighbor(
            "10.100.255.2", "GigabitEthernet2", "10.100.0.2", "10.100.0.2", "10.100.0.1",
            neighbor_role="DR", uptime=uptime(2071, 1)),
    }


def test_the_segment_reads_of_one_snapshot_join_on_the_adjacent_list():
    # Gi5 has two neighbors and one adjacency: the DROTHER in 2WAY is a neighbor
    # but not adjacent, so the completeness join is a subset, not equality, there.
    interfaces = ios_ospf.parse_interface(SEGMENT)
    neighbors = ios_ospf.parse_neighbor_detail(TWO_WAY)
    adjacent = {neighbor_key(router_id, name)
                for name, record in interfaces.items() if record["adjacent_neighbors"]
                for router_id in record["adjacent_neighbors"]}
    assert adjacent == {key for key, record in neighbors.items() if record["state"] == "FULL"}
    for name, record in interfaces.items():
        if record["neighbor_count"] is not None:
            on_link = [n for n in neighbors.values() if n["interface"] == name]
            assert len(on_link) == record["neighbor_count"]


def test_the_exstart_capture_reads_exstart_and_the_retransmission_trailer():
    parsed = ios_ospf.parse_neighbor_detail(EXSTART)
    assert EXSTART.endswith("    Link State retransmission due in 4697 msec\n")
    assert {key: record["state"] for key, record in parsed.items()} == {
        "10.100.255.2/GigabitEthernet5": "EXSTART",
        "10.100.255.3/GigabitEthernet5": "2WAY",
        "10.100.255.2/GigabitEthernet2": "FULL",
    }
    exstart = parsed["10.100.255.2/GigabitEthernet5"]
    assert (exstart["state_changes"], exstart["neighbor_role"]) == (7, "DR")
    # The clock kept counting through EXSTART: it is the record's age, and it is
    # certified only in FULL.
    assert exstart["uptime"] == uptime(38 * 60 + 17, 1, certified=False)
    assert parsed["10.100.255.2/GigabitEthernet2"]["uptime"] == uptime(38 * 60 + 19, 1)


@pytest.mark.parametrize("kept", range(1, 14))
def test_synthetic_truncation_inside_the_trailer_block_is_refused(kept):
    # Cuts inside the last block, which ends on the trailer line. Keeping all but
    # the trailer is a cut the device output cannot show, as between whole blocks.
    lines = EXSTART.splitlines()
    start = max(i for i, line in enumerate(lines) if line.startswith(" Neighbor "))
    cut = "\n".join(lines[:start + kept]) + "\n"
    if start + kept == len(lines) - 1:
        assert len(ios_ospf.parse_neighbor_detail(cut)) == 3
        return
    if start + kept >= len(lines):
        return
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail(cut)


def test_synthetic_trailer_cut_mid_line_is_refused():
    with pytest.raises(PackError, match="truncated"):
        ios_ospf.parse_neighbor_detail(EXSTART.rstrip("\n")[:-6] + "\n")


def test_synthetic_trailer_before_the_last_line_is_refused():
    lines = EXSTART.splitlines()
    trailer = lines.pop()
    lines.insert(len(lines) - 2, trailer)
    with pytest.raises(PackError, match="trailer line before its last line"):
        ios_ospf.parse_neighbor_detail("\n".join(lines) + "\n")


def test_synthetic_two_trailer_lines_are_refused():
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail(
            EXSTART + "    Link State retransmission due in 4697 msec\n")
