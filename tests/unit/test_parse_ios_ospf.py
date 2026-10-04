"""IOS-XE OSPF parsers against every committed OSPF capture.

Inputs named SYNTHETIC are derived in the test from a real capture by the one
edit the test names. They are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    UNKNOWN_WORD,
    UNPLACEABLE_LINE,
    UnreadText,
    is_interface_key,
    is_neighbor_key,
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


def edit_block(raw: str, header: str, old: str, new: str) -> str:
    """Return a SYNTHETIC copy of `raw` with one edit inside the block `header` starts."""
    at = raw.index(header)
    ends = [raw.find(start, at + len(header)) for start in ("\n Neighbor ", "\nGigabit", "\nLoopback")]
    end = min((i + 1 for i in ends if i != -1), default=len(raw))
    block = raw[at:end]
    assert old in block
    return raw[:at] + block.replace(old, new, 1) + raw[end:]


def assert_one_part(parsed, expected, key, fields, reason, text, **changes):
    """The read keeps every record; the one part names exactly the fields its record lacks."""
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason, part.text) == (key, frozenset(fields), reason, text)
    assert part.closes and "capture" in part.closes
    assert is_neighbor_key(key) or is_interface_key(key)
    want = {name: dict(record) for name, record in expected.items()}
    want[key].update(changes)
    for name in fields:
        del want[key][name]
    assert dict(parsed) == want
    return part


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
                                                uptime=uptime(129, 1, certified=True))}


@pytest.mark.parametrize("word", ["Full/BDR", "FULLY", "2-WAY"])
def test_synthetic_unknown_state_word_is_an_unreadable_state(word):
    # The word is never guessed: the state is unread on that record, the printed word
    # stays in raw_state, and the other two neighbors still read.
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.3", "State is 2WAY", f"State is {word}")
    assert_one_part(ios_ospf.parse_neighbor_detail(raw), two_way(), "10.100.255.3/GigabitEthernet5",
                    ["state"], UNKNOWN_WORD, f"state: {word}", raw_state=word)


def test_synthetic_unknown_state_word_on_a_full_neighbor_keeps_its_record_age_certified():
    # Record age certifies incarnation independently of the state word.
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.2, interface address 10.100.0.2",
                     "State is FULL", "State is FULLY")
    parsed = ios_ospf.parse_neighbor_detail(raw)
    assert_one_part(parsed, two_way(), "10.100.255.2/GigabitEthernet2", ["state"], UNKNOWN_WORD,
                    "state: FULLY", raw_state="FULLY", uptime=uptime(2071, 1, certified=True))


def test_synthetic_empty_state_word_is_an_unreadable_state_line():
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.3", "State is 2WAY", "State is ")
    assert_one_part(ios_ospf.parse_neighbor_detail(raw), two_way(), "10.100.255.3/GigabitEthernet5",
                    ["priority", "state", "raw_state", "state_changes"], UNPLACEABLE_LINE,
                    "priority and state: Neighbor priority is 0, State is , 2 state changes")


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
def test_synthetic_uncaptured_local_state_word_is_an_unreadable_role(word):
    # An unknown word is never read as None: None means the device printed no role.
    # The role check against the DR lines cannot run on an unread role.
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "State DROTHER,", f"State {word},")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", ["local_role"],
                    UNKNOWN_WORD, f"interface state: {word}", raw_local_state=word)


SHAPED = ("area", "raw_area", "address", "prefix_length", "local_role", "raw_local_state",
          "passive", "priority", "dr_router_id", "bdr_router_id", "neighbor_count",
          "adjacent_count", "adjacent_neighbors")


@pytest.mark.parametrize("word", ["POINT_TO_POINT", "NON_BROADCAST", "Broadcast"])
def test_synthetic_uncaptured_network_type_word_leaves_only_the_block_body_unread(word):
    # The type selects the block's shape, so the body of an uncaptured type is not
    # read. The header and the process line are, and the other blocks still read.
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Type BROADCAST", f"Type {word}")
    part = assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5",
                           ["network_type", *SHAPED], UNKNOWN_WORD, f"network type: {word}",
                           raw_network_type=word)
    assert "block shape" in part.closes


def test_synthetic_point_to_point_block_reads_its_header_and_process_line():
    # The shape IOS prints for a point-to-point interface: no priority on the state
    # line, no DR lines, and no role on the adjacency line. None of it is read.
    block = edit_block(SEGMENT, "GigabitEthernet5 is up", "Type BROADCAST", "Type POINT_TO_POINT")
    block = (block.replace("State DROTHER, Priority 0", "State POINT_TO_POINT")
             .replace("  Designated Router (ID) 10.100.255.2, Interface address 10.100.1.2\n", "")
             .replace("  No backup designated router on this network\n", "")
             .replace("Neighbor Count is 2, Adjacent neighbor count is 1",
                      "Neighbor Count is 1, Adjacent neighbor count is 1")
             .replace("10.100.255.2  (Designated Router)\n  Suppress hello for 0 neighbor(s)\n"
                      "GigabitEthernet2", "10.100.255.2\n  Suppress hello for 0 neighbor(s)\n"
                      "GigabitEthernet2"))
    parsed = ios_ospf.parse_interface(block)
    assert parsed["GigabitEthernet5"] == {
        "interface": "GigabitEthernet5", "line_status": "up", "line_protocol": "up",
        "process": "1", "router_id": "10.100.255.1", "raw_network_type": "POINT_TO_POINT",
        "cost": 1}
    assert parsed["GigabitEthernet2"] == segment()["GigabitEthernet2"]


def test_synthetic_damaged_process_line_leaves_the_block_body_unread():
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Network Type BROADCAST, Cost: 1",
                     "Network Type BROADCAST, Cost: 1, extra")
    fields = ["process", "router_id", "network_type", "raw_network_type", "cost", *SHAPED]
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", fields,
                    UNPLACEABLE_LINE, "process and router id: , extra")


def test_synthetic_damaged_header_inside_an_unshaped_block_is_refused():
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Type BROADCAST", "Type POINT_TO_POINT")
    raw = raw.replace("  Enabled by interface config", "  Gi7 is up, line protocol is up\n"
                      "  Enabled by interface config", 1)
    with pytest.raises(PackError, match="malformed interface start line"):
        ios_ospf.parse_interface(raw)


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


def segment():
    return {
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


def test_the_segment_interface_capture_reads_drother_bdr_and_the_loopback_block():
    parsed = ios_ospf.parse_interface(SEGMENT)
    assert parsed == segment()
    assert parsed.unreadable == ()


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


def two_way():
    return {
        "10.100.255.2/GigabitEthernet5": segment_neighbor(
            "10.100.255.2", "GigabitEthernet5", "10.100.1.2", "10.100.1.2", "0.0.0.0",
            neighbor_role="DR", uptime=uptime(118, 1)),
        "10.100.255.3/GigabitEthernet5": segment_neighbor(
            "10.100.255.3", "GigabitEthernet5", "10.100.1.3", "10.100.1.2", "0.0.0.0",
            state="2WAY", raw_state="2WAY", neighbor_role="DROTHER", priority=0,
            state_changes=2, uptime=uptime(127, 1, certified=True)),
        "10.100.255.2/GigabitEthernet2": segment_neighbor(
            "10.100.255.2", "GigabitEthernet2", "10.100.0.2", "10.100.0.2", "10.100.0.1",
            neighbor_role="DR", uptime=uptime(2071, 1)),
    }


def test_the_2way_capture_reads_the_drother_pair_and_one_router_on_two_interfaces():
    # The rule-1 branch from the device: ios-01 (DROTHER on Gi5) and 10.100.255.3
    # (DROTHER) stop at 2WAY. eos-01 is on Gi5 and on Gi2: two adjacencies, two records.
    parsed = ios_ospf.parse_neighbor_detail(TWO_WAY)
    assert parsed == two_way()
    assert parsed.unreadable == ()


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
    # certified independently of its state.
    assert exstart["uptime"] == uptime(38 * 60 + 17, 1, certified=True)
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


# A line that opens like a line the parser reads but breaks its grammar is never
# skipped. Beside a well-formed copy, or on a line that carries the key, a count
# or the block end, it refuses the read by name. Alone, on a line whose fields
# belong to one record, it makes those fields an unreadable part.
FOUR_DAY = read("ios_ospf_neighbor_detail_4d.txt")


def test_synthetic_malformed_second_state_line_is_refused_not_skipped():
    # The review probe: a damaged second state statement with an unknown word must
    # not leave the good FULL line standing as the record's state.
    raw = FOUR_DAY.replace(
        "    DR is",
        "    Neighbor priority is 1, State is BROKEN, 7 state changes (new rendering)\n"
        "    DR is")
    with pytest.raises(PackError, match="malformed priority and state line"):
        ios_ospf.parse_neighbor_detail(raw)


def test_synthetic_well_formed_second_state_line_with_an_unknown_word_is_refused():
    raw = FOUR_DAY.replace(
        "    DR is", "    Neighbor priority is 1, State is BROKEN, 7 state changes\n    DR is")
    with pytest.raises(PackError, match="repeats the priority and state line"):
        ios_ospf.parse_neighbor_detail(raw)


@pytest.mark.parametrize(("name", "line"), [
    ("neighbor start", "Neighbor 10.100.255.3, interface address 10.100.1.3 (new rendering)"),
    ("neighbor start", "Neighbor 10.100.255.3, interface addr"),
    ("area and interface", "In the area 0 via interface GigabitEthernet2 (new rendering)"),
    ("priority and state", "Neighbor priority is 1, State is FULL"),
    ("priority and state", "neighbor priority is 1, state is BROKEN, 7 state changes"),
    ("DR and BDR", "DR is 10.100.0.9 BDR is 10.100.0.2 (new rendering)"),
    ("uptime", "Neighbor is up for 4d22h (new rendering)"),
    ("retransmission scan time", "Last retransmission scan time is NEVER"),
    ("link state retransmission", "Link State retransmission due in NEVER"),
])
def test_synthetic_malformed_extra_neighbor_line_is_refused_not_skipped(name, line):
    # Inserted beside the good lines, mid-block, where no count or tail check sees it.
    raw = FULL.replace("    DR is", f"    {line}\n    DR is")
    with pytest.raises(PackError, match=f"malformed {name} line"):
        ios_ospf.parse_neighbor_detail(raw)


# An unreadable state does not affect record-age certification.
RECORD_AGE = {"uptime": uptime(2071, 1, certified=True)}


@pytest.mark.parametrize(("good", "bad", "fields", "text", "changes"), [
    ("6 state changes", "6 state changes (new rendering)",
     ["priority", "state", "raw_state", "state_changes"], "priority and state:  (new rendering)",
     RECORD_AGE),
    ("DR is 10.100.0.2 BDR is 10.100.0.1", "DR is 10.100.0.2",
     ["dr_address", "bdr_address", "neighbor_role", "raw_role"],
     "DR and BDR: DR is 10.100.0.2", {}),
    ("Neighbor is up for 00:34:31", "Neighbor is up for", ["uptime"],
     "uptime: Neighbor is up for", {}),
])
def test_synthetic_sole_malformed_neighbor_line_is_an_unreadable_part(good, bad, fields, text,
                                                                      changes):
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.2, interface address 10.100.0.2", good, bad)
    assert_one_part(ios_ospf.parse_neighbor_detail(raw), two_way(),
                    "10.100.255.2/GigabitEthernet2", fields, UNPLACEABLE_LINE, text, **changes)


def test_synthetic_sole_malformed_area_line_is_refused_because_it_carries_the_key():
    raw = FULL.replace("In the area 0 via interface GigabitEthernet2",
                       "In the area 0 via interface GigabitEthernet2 (new rendering)")
    with pytest.raises(PackError, match="malformed area and interface line"):
        ios_ospf.parse_neighbor_detail(raw)
    with pytest.raises(UnreadText, match="area and interface"):
        ios_ospf.parse_neighbor_detail(raw.replace(" (new rendering)", ", extra"))


def test_synthetic_unknown_hello_timer_is_unread_not_read_as_not_passive():
    # The review probe: any token used to count as a running hello timer.
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Hello due in 00:00:05", "Hello due in NEVER")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", ["passive"],
                    UNPLACEABLE_LINE, "hello due: Hello due in NEVER")


@pytest.mark.parametrize(("rendering", "text"), [
    ("Hello due in 333 msec", "Hello due in 333 msec"),
    ("Hello due in 0:00:02", "Hello due in 0:00:02"),
    ("Hello due in 00:00:61", "Hello due in 00:00:61"),
    ("Hello due in 00:00:02 (new rendering)", " (new rendering)"),
    ("Hello due in", "Hello due in"), ("Hello due NEVER", "Hello due NEVER"),
])
def test_synthetic_uncaptured_hello_timer_rendering_leaves_passive_unread(rendering, text):
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Hello due in 00:00:05", rendering)
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", ["passive"],
                    UNPLACEABLE_LINE, f"hello due: {text}")


def test_synthetic_damaged_hello_timer_beside_a_good_one_is_refused():
    raw = INTERFACE.replace("    Hello due in 00:00:02",
                            "    Hello due in NEVER\n    Hello due in 00:00:02")
    with pytest.raises(PackError, match="malformed hello due line 'Hello due in NEVER'"):
        ios_ospf.parse_interface(raw)


@pytest.mark.parametrize(("name", "line"), [
    ("interface start", "GigabitEthernet3 is up, line protocol is up"),
    ("internet address and area", "Internet Address 10.100.9.1/30, Area 0"),
    ("process and router id", "Process ID 1, Router ID 10.100.255.9, Network Type BROADCAST"),
    ("state and priority", "Transmit Delay is 1 sec, State BROKEN"),
    ("designated router", "Designated Router (ID) 10.100.255.9"),
    ("backup designated router", "Backup Designated router (ID) 10.100.255.9"),
    ("neighbor count", "Neighbor Count is 2"),
    ("neighbor adjacency", "Adjacent with neighbors 10.100.255.9"),
    ("neighbor adjacency", "Adjacent with neighbor"),
    ("suppress hello", "Suppress hello for all neighbors"),
    ("stub host", "Loopback interface is treated as a stub Host (new rendering)"),
])
def test_synthetic_malformed_extra_interface_line_is_refused_not_skipped(name, line):
    raw = INTERFACE.replace("  Designated Router", f"  {line}\n  Designated Router")
    with pytest.raises(PackError, match=f"malformed {name} line"):
        ios_ospf.parse_interface(raw)


def test_synthetic_malformed_dr_line_on_a_drother_interface_is_not_read_as_no_dr():
    # A DROTHER role agrees with no DR, so a skipped DR line used to pass as None.
    # Unread, it leaves the role and the adjacency roles unchecked, so they are unread too.
    raw = SEGMENT.replace("Designated Router (ID) 10.100.255.2, Interface address 10.100.1.2",
                          "Designated Router (ID) 10.100.255.2")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5",
                    ["dr_router_id", "local_role", "adjacent_neighbors"], UNPLACEABLE_LINE,
                    "designated router: Designated Router (ID) 10.100.255.2")


def test_synthetic_malformed_bdr_line_on_a_dr_interface_is_not_read_as_no_bdr():
    raw = edit_block(SEGMENT, "GigabitEthernet2 is up",
                     "Backup Designated router (ID) 10.100.255.1, Interface address 10.100.0.1",
                     "Backup Designated router (ID) 10.100.255.1")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet2",
                    ["bdr_router_id", "local_role", "adjacent_neighbors"], UNPLACEABLE_LINE,
                    "backup designated router: Backup Designated router (ID) 10.100.255.1")


def test_synthetic_malformed_second_adjacency_line_is_refused_beside_a_good_one():
    # The count check alone passed: one good line against a stated count of one.
    raw = INTERFACE.replace(
        "  Suppress hello",
        "    Adjacent with neighbor 10.100.255.9, (Designated Router)\n  Suppress hello")
    with pytest.raises(PackError):
        ios_ospf.parse_interface(raw)
    raw = INTERFACE.replace(
        "  Suppress hello", "    Adjacent with neighbors 10.100.255.9\n  Suppress hello")
    with pytest.raises(PackError, match="malformed neighbor adjacency line"):
        ios_ospf.parse_interface(raw)


@pytest.mark.parametrize(("line", "match"), [
    ("Adjacent with neighbor 10.100.255.2", "LOOPBACK block with a neighbor adjacency line"),
    ("Hello due NEVER", "LOOPBACK block with a hello due line"),
    ("Internet Address 10.100.251.1/32", "malformed internet address and area line"),
    ("Loopback interface is a stub", "malformed stub host line"),
])
def test_synthetic_extra_line_in_a_loopback_block_is_refused(line, match):
    raw = SEGMENT.replace("  Enabled by interface config, including secondary ip addresses\n"
                          "  Loopback interface",
                          "  Enabled by interface config, including secondary ip addresses\n"
                          f"  {line}\n  Loopback interface")
    assert raw != SEGMENT
    with pytest.raises(PackError, match=match):
        ios_ospf.parse_interface(raw)


# Each read line is read to its end. Text after the last field is never dropped,
# because it may carry a claim the parser never read: it makes the line's fields
# an unreadable part, or refuses the read by name (UnreadText) where the line
# carries the key or a count.


def test_synthetic_trailing_text_after_the_interface_priority_is_an_unreadable_part():
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "State DROTHER, Priority 0",
                     "State DROTHER, Priority 0, BFD enabled")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5",
                    ["local_role", "raw_local_state", "priority"], UNPLACEABLE_LINE,
                    "state and priority: , BFD enabled")


@pytest.mark.parametrize(("line", "fields", "name", "changes"), [
    ("Neighbor priority is 1, State is FULL, 6 state changes",
     ["priority", "state", "raw_state", "state_changes"], "priority and state",
     {"uptime": uptime(118, 1, certified=True)}),
    ("DR is 10.100.1.2 BDR is 0.0.0.0", ["dr_address", "bdr_address", "neighbor_role", "raw_role"],
     "DR and BDR", {}),
    ("Neighbor is up for 00:01:58", ["uptime"], "uptime", {}),
])
def test_synthetic_trailing_text_on_a_neighbor_line_is_an_unreadable_part(line, fields, name,
                                                                          changes):
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.2, interface address 10.100.1.2",
                     line, f"{line}, extra")
    assert_one_part(ios_ospf.parse_neighbor_detail(raw), two_way(),
                    "10.100.255.2/GigabitEthernet5", fields, UNPLACEABLE_LINE, f"{name}: , extra",
                    **changes)


def test_synthetic_trailing_text_on_a_line_beside_its_copy_is_refused_by_name():
    raw = FULL.replace("    DR is", "    Neighbor is up for 00:02:09, extra\n    DR is")
    with pytest.raises(UnreadText) as caught:
        ios_ospf.parse_neighbor_detail(raw)
    assert (caught.value.line, caught.value.text) == ("uptime", ", extra")


@pytest.mark.parametrize(("line", "fields", "name"), [
    ("Internet Address 10.100.1.1/29, Interface ID 11, Area 0",
     ["address", "prefix_length", "area", "raw_area"], "internet address and area"),
    ("Designated Router (ID) 10.100.255.2, Interface address 10.100.1.2",
     ["dr_router_id", "local_role", "adjacent_neighbors"], "designated router"),
    ("Adjacent with neighbor 10.100.255.2  (Designated Router)", ["adjacent_neighbors"],
     "neighbor adjacency"),
    ("Hello due in 00:00:05", ["passive"], "hello due"),
])
def test_synthetic_trailing_text_on_an_interface_line_is_an_unreadable_part(line, fields, name):
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", line, f"{line}, extra")
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", fields,
                    UNPLACEABLE_LINE, f"{name}: , extra")


def test_synthetic_trailing_text_on_the_backup_designated_router_line_is_an_unreadable_part():
    line = "Backup Designated router (ID) 10.100.255.2, Interface address 10.100.0.2"
    assert_one_part(ios_ospf.parse_interface(INTERFACE.replace(line, f"{line}, extra")),
                    {"GigabitEthernet2": interface()}, "GigabitEthernet2",
                    ["bdr_router_id", "local_role", "adjacent_neighbors"], UNPLACEABLE_LINE,
                    "backup designated router: , extra")


def test_synthetic_trailing_text_on_the_count_line_is_refused_by_name():
    # The count line feeds the adjacency count check, so it is never a part.
    line = "Neighbor Count is 1, Adjacent neighbor count is 1"
    with pytest.raises(UnreadText) as caught:
        ios_ospf.parse_interface(INTERFACE.replace(line, f"{line}, extra"))
    assert (caught.value.line, caught.value.text) == ("neighbor count", ", extra")


def test_synthetic_trailing_text_on_the_loopback_address_line_is_an_unreadable_part():
    line = "Internet Address 10.100.251.1/32, Interface ID 16, Area 1"
    assert_one_part(ios_ospf.parse_interface(SEGMENT.replace(line, f"{line}, extra")), segment(),
                    "Loopback9", ["address", "prefix_length", "area", "raw_area"],
                    UNPLACEABLE_LINE, "internet address and area: , extra")


@pytest.mark.parametrize(("header", "parts"), [
    ("is administratively down, line protocol is down", [
        ("line_status", "line status: administratively down"),
        ("line_protocol", "line protocol: down")]),
    ("is down, line protocol is down", [
        ("line_status", "line status: down"), ("line_protocol", "line protocol: down")]),
])
def test_the_down_header_words_are_parts_until_an_ospf_capture_of_a_shut_interface(header, parts):
    # Captured on this header in other IOS reads, never yet in an OSPF read.
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "is up, line protocol is up", header)
    parsed = ios_ospf.parse_interface(raw)
    assert [(p.key, p.fields, p.reason, p.text) for p in parsed.unreadable] == [
        ("GigabitEthernet5", frozenset({field}), UNKNOWN_WORD, text) for field, text in parts]
    assert all("shut" in p.closes for p in parsed.unreadable)
    want = segment()
    for field, _ in parts:
        del want["GigabitEthernet5"][field]
    assert dict(parsed) == want


@pytest.mark.parametrize(("header", "field", "text"), [
    ("is testing, line protocol is up", "line_status", "line status: testing"),
    ("is up, line protocol is dormant", "line_protocol", "line protocol: dormant"),
])
def test_synthetic_uncaptured_header_word_is_an_unreadable_part(header, field, text):
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "is up, line protocol is up", header)
    assert_one_part(ios_ospf.parse_interface(raw), segment(), "GigabitEthernet5", [field],
                    UNKNOWN_WORD, text)


def test_synthetic_header_with_trailing_text_is_refused():
    raw = INTERFACE.replace("line protocol is up", "line protocol is up (looped)")
    with pytest.raises(PackError, match="unrecognized line"):
        ios_ospf.parse_interface(raw)


def test_synthetic_adjacency_line_without_its_role_is_an_unreadable_list():
    # The line still counts against the stated adjacent count, which holds.
    raw = INTERFACE.replace("10.100.255.2  (Backup Designated Router)", "10.100.255.2")
    assert_one_part(ios_ospf.parse_interface(raw), {"GigabitEthernet2": interface()},
                    "GigabitEthernet2", ["adjacent_neighbors"], UNPLACEABLE_LINE,
                    "neighbor adjacency: Adjacent with neighbor 10.100.255.2")


def test_synthetic_adjacency_line_without_its_role_against_a_wrong_count_is_refused():
    raw = INTERFACE.replace("10.100.255.2  (Backup Designated Router)", "10.100.255.2").replace(
        "Adjacent neighbor count is 1", "Adjacent neighbor count is 0")
    with pytest.raises(PackError, match="malformed neighbor adjacency line"):
        ios_ospf.parse_interface(raw)


def test_synthetic_uncaptured_adjacency_role_word_is_an_unreadable_list():
    raw = INTERFACE.replace("(Backup Designated Router)", "(Designated Router Other)")
    assert_one_part(ios_ospf.parse_interface(raw), {"GigabitEthernet2": interface()},
                    "GigabitEthernet2", ["adjacent_neighbors"], UNKNOWN_WORD,
                    "adjacent neighbor role: Designated Router Other")


def test_synthetic_adjacency_role_that_contradicts_the_dr_line_is_refused():
    raw = INTERFACE.replace("(Backup Designated Router)", "(Designated Router)")
    with pytest.raises(PackError, match="as Designated Router but the DR is 10.100.255.1"):
        ios_ospf.parse_interface(raw)


@pytest.mark.parametrize(("line", "label"), [
    ("Interface address 10.100.0.1", "DR interface address"),
    ("Interface address 10.100.0.2", "BDR interface address"),
])
def test_synthetic_invalid_elected_router_interface_address_is_refused(line, label):
    with pytest.raises(PackError, match=f"invalid {label} 'fe80::1'"):
        ios_ospf.parse_interface(INTERFACE.replace(line, "Interface address fe80::1"))


@pytest.mark.parametrize("rendering", ["NEVER", "never", "1d", "25:00:00", "0d05h"])
def test_synthetic_unreadable_uptime_is_an_unreadable_part_not_kept_as_unknown(rendering):
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.3", "up for 00:02:07", f"up for {rendering}")
    assert_one_part(ios_ospf.parse_neighbor_detail(raw), two_way(), "10.100.255.3/GigabitEthernet5",
                    ["uptime"], UNPLACEABLE_LINE, f"uptime: Neighbor is up for {rendering}")
