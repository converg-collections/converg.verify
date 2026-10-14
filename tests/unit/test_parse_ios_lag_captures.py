"""IOS-XE LAG parsers re-run byte for byte on the c8000v 17.06.05 lab captures.

Every fixture here is real ios-01 output from 2026-09-28, copied byte for byte
from raw files under `domain-captures-2026-09-28/lag/` (CAPTURE-NOTES.md, "EtherChannel
and LACP lab captures"). Inputs named SYNTHETIC are built in the test from a
capture by the one edit the test names. They are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
GI3, GI4, PO5 = "GigabitEthernet3", "GigabitEthernet4", "Port-channel5"
EOS_01 = (32768, "00:1c:73:e5:fa:09")
IOS_01 = (32768, "00:1e:49:ac:f4:00")


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def bits(*names):
    return {name: name in names for name in f.STATE_BITS}


IN_SYNC = bits("activity", "aggregation", "synchronization", "collecting", "distributing")
FAST_NOT_COLLECTING = bits("activity", "timeout", "aggregation", "synchronization")


@pytest.mark.parametrize(("read_id", "name"), [
    (read_id, name) for read_id, names in ios_lag.CERTIFIED.items() for name in names])
def test_every_certified_parser_passes_on_its_c8000v_captures(read_id, name):
    ios_lag.PARSERS[read_id](read(name))


# ---- lag.summary ---------------------------------------------------------------------------

def summary(name):
    return ios_lag.parse_summary(read(name))


def po5(flags, up, protocol, raw_protocol, members):
    return {"raw_name": "Po5", "group": 5, "layer": "l3", "oper_up": up, "raw_flags": flags,
            "protocol": protocol, "raw_protocol": raw_protocol, "members": members}


def member5(raw, state, token):
    return {"raw_name": raw, "bundle": PO5, "group": 5, "member_state": state,
            "raw_member_state": token}


def test_bundled_and_suspended_members_read_from_the_tab_separated_row():
    assert "5\tPo5(RU)\t\tLACP\t Gi3(bndl) Gi4(susp)\n" in read(
        "ios_etherchannel_summary_bndl_susp.txt")
    assert summary("ios_etherchannel_summary_bndl_susp.txt") == {
        "groups_in_use": 1, "aggregators": 1,
        "bundles": {PO5: po5("RU", True, "lacp", "LACP", (GI3, GI4))},
        "members": {GI3: member5("Gi3", "bundled", "bndl"),
                    GI4: member5("Gi4", "suspended", "susp")},
    }


@pytest.mark.parametrize(("name", "states"), [
    ("ios_etherchannel_summary_down.txt", ("bundled", "down")),
    ("ios_etherchannel_summary_hot_standby.txt", ("hot_standby", "bundled")),
    ("ios_etherchannel_summary_expired_susp.txt", ("bundled", "suspended")),
    ("ios_etherchannel_summary_members_down.txt", ("down", "down")),
])
def test_each_certified_member_state_reads_from_its_capture(name, states):
    members = summary(name)["members"]
    assert (members[GI3]["member_state"], members[GI4]["member_state"]) == states


def test_every_certified_token_is_printed_in_a_member_row_of_its_fixture():
    for token, name in f.CERTIFIED_IOS_MEMBER_TOKENS.items():
        tokens = {record["raw_member_state"] for record in summary(name)["members"].values()}
        assert token in tokens, (token, name)
    for flags, name in f.CERTIFIED_IOS_BUNDLE_FLAGS.items():
        assert summary(name)["bundles"][PO5]["raw_flags"] == flags


def test_max_bundle_one_splits_the_bundle_into_one_bundled_and_one_hot_standby():
    # The set rows of lag.bundle.max_bundle run from this read.
    states = [record["member_state"]
              for record in summary("ios_etherchannel_summary_hot_standby.txt")["members"].values()]
    assert sorted(states) == ["bundled", "hot_standby"]


def test_a_created_port_channel_with_no_member_is_present_with_no_protocol():
    # c8000v prints `5\tPo5(RD)\t\t\t`: no protocol and no member.
    assert "5\tPo5(RD)\t\t\t\n" in read("ios_etherchannel_summary_empty_group.txt")
    parsed = summary("ios_etherchannel_summary_empty_group.txt")
    assert parsed["bundles"] == {PO5: po5("RD", False, None, "", ())}
    assert parsed["members"] == {}


def test_the_lag_i_run_left_no_port_channel_so_the_named_bundle_is_absent():
    # ios_lag_interfaces `merged` with no Port-channel5: the device dropped both
    # channel-group lines. The summary enumerates every group, so Port-channel5
    # is absent and so are Gi3 and Gi4 (lag.bundle.present and
    # lag.member.present refute). The output is the baseline empty form, byte for byte.
    parsed = summary("ios_etherchannel_summary_no_groups.txt")
    assert parsed == {"groups_in_use": 0, "aggregators": 0, "bundles": {}, "members": {}}
    assert PO5 not in parsed["bundles"]
    assert read("ios_etherchannel_summary_no_groups.txt") == read(
        "ios_etherchannel_summary_zero_groups.txt")


def test_the_c8000v_legend_is_the_same_in_every_summary_capture():
    legend = read("ios_etherchannel_summary_zero_groups.txt").split("Number of")[0]
    for name in ios_lag.CERTIFIED[f.SUMMARY_READ]:
        assert read(name).startswith(legend), name


def test_static_members_on_a_row_without_a_protocol_are_read():
    raw = read("ios_etherchannel_summary_empty_group.txt").replace(
        "5\tPo5(RD)\t\t\t\n", "5\tPo5(RD)\t\t Gi3(bndl)\n")
    assert ios_lag.parse_summary(raw)["members"]["GigabitEthernet3"]["member_state"] == "bundled"


def test_synthetic_continuation_under_a_row_without_a_protocol_is_refused():
    raw = read("ios_etherchannel_summary_empty_group.txt").replace(
        "5\tPo5(RD)\t\t\t\n", "5\tPo5(RD)\t\t\t\n\t\t\t\t Gi3(bndl)\n")
    with pytest.raises(PackError, match="members continue a row that prints no protocol"):
        ios_lag.parse_summary(raw)


# ---- lag.lacp_internal: show lacp internal detail -------------------------------------------

def actor(raw, port, age, flags, state, raw_state):
    return {"raw_name": raw, "group": 5, "actor_system": IOS_01,
            "raw_actor_system": "32768,001e.49ac.f400", "port_number": port, "actor_age": age,
            "raw_actor_age": f"{age}s", "mode": "active",
            "rate": "fast" if flags[0] == "F" else "slow", "raw_flags": flags,
            "port_priority": 32768, "oper_key": 5, "state": state, "raw_port_state": raw_state}


def test_the_declared_actor_read_parses_both_members():
    assert ios_lag.parse_lacp_internal_detail(read("ios_lacp_internal_detail.txt")) == {
        GI3: actor("Gi3", 4, 12, "SA", IN_SYNC, "0x3D"),
        GI4: actor("Gi4", 5, 0, "FA", FAST_NOT_COLLECTING, "0xF"),
    }


def test_the_plain_form_of_the_same_round_carries_the_same_fields():
    detail = ios_lag.parse_lacp_internal_detail(read("ios_lacp_internal_detail.txt"))
    plain = ios_lag.parse_lacp_internal(read("ios_lacp_internal_plain.txt"))
    assert set(plain) == set(detail)
    for name in plain:
        for field in ("raw_name", "group", "mode", "rate", "raw_flags", "port_priority",
                      "oper_key", "port_number", "state", "raw_port_state"):
            assert plain[name][field] == detail[name][field], (name, field)


def test_the_plain_form_certifies_a_passive_member_with_port_priority_100():
    gi4 = ios_lag.parse_lacp_internal(read("ios_lacp_internal_plain_passive.txt"))[GI4]
    assert (gi4["raw_flags"], gi4["raw_port_state"], gi4["port_priority"]) == ("SP", "0x3C", 100)
    assert gi4["state"] == dict(IN_SYNC, activity=False)
    assert f.ios_member_mode("test", key=GI4, internal_flags=gi4["raw_flags"]) == {
        "mode": "passive", "mode_source": "lag.lacp_internal"}


def test_members_down_are_listed_by_the_actor_read():
    parsed = ios_lag.parse_lacp_internal(read("ios_lacp_internal_plain_members_down.txt"))
    assert {name: record["raw_state"] for name, record in parsed.items()} == {
        GI3: "down", GI4: "down"}
    assert parsed[GI3]["state"] == bits("activity", "aggregation", "synchronization",
                                        "defaulted")


@pytest.mark.parametrize(("parse", "name"), [
    (ios_lag.parse_lacp_internal, "ios_lacp_internal_empty.txt"),
    (ios_lag.parse_lacp_internal_detail, "ios_lacp_internal_detail_empty.txt"),
    (ios_lag.parse_lacp_neighbor_detail, "ios_lacp_neighbor_detail_empty.txt"),
    (ios_lag.parse_lacp_neighbor_detail, "ios_lacp_neighbor_detail_no_partner.txt"),
    (ios_lag.parse_counters, "ios_lacp_counters_empty.txt"),
])
def test_the_captured_empty_rendering_is_zero_bytes_and_zero_members(parse, name):
    assert (FIXTURES / name).read_bytes() == b""
    assert parse(read(name)) == {}


# The merge wave 1 review: a legend with no channel group is what a populated
# table cut short looks like. c8000v prints nothing at all when no group
# exists, so a legend-only prefix is never zero members.
LEGEND_ONLY = [
    (ios_lag.parse_lacp_internal, "ios_lacp_internal_plain.txt", "Channel group 5"),
    (ios_lag.parse_lacp_internal_detail, "ios_lacp_internal_detail.txt", "Channel group 5"),
    (ios_lag.parse_lacp_neighbor_detail, "ios_lacp_neighbor_detail.txt",
     "Channel group 5 neighbors"),
    (ios_lag.parse_counters, "ios_lacp_counters.txt", "Channel group: 5"),
]


@pytest.mark.parametrize(("parse", "name", "group_line"), LEGEND_ONLY)
def test_synthetic_legend_only_prefix_of_a_populated_capture_is_refused(parse, name, group_line):
    text = read(name)
    prefix = text[:text.index(group_line)]
    assert prefix.strip()
    with pytest.raises(PackError, match="no channel group; with no LACP group the device "
                                        "prints nothing, so this is a truncated table"):
        parse(prefix)


@pytest.mark.parametrize(("parse", "name", "command"), [
    (ios_lag.parse_lacp_internal, "ios_lacp_internal_published_genie_csr1000v.txt",
     "show lacp internal"),
    (ios_lag.parse_lacp_neighbor_detail, "ios_lacp_neighbor_detail_published_genie.txt",
     "show lacp neighbor detail"),
])
def test_synthetic_legend_only_prefix_of_the_published_samples_is_refused(parse, name, command):
    # The review's own probe: the Genie sample with its echo removed, cut before
    # the first `Channel group` line.
    lines = read(name).splitlines(keepends=True)
    echo = next(i for i, line in enumerate(lines) if line.strip().endswith(command))
    body = "".join(lines[echo + 1:])
    prefix = body[:body.index("Channel group")]
    prefix = "".join(line for line in prefix.splitlines(keepends=True)
                     if not line.startswith(("Load for ", "Time source is ")))
    with pytest.raises(PackError, match="truncated table"):
        parse(prefix)


def test_synthetic_actor_block_cut_before_its_decode_rows_is_refused():
    text = read("ios_lacp_internal_detail.txt")
    cut = text[:text.index("          Port State Flags Decode:")]
    with pytest.raises(PackError, match="the last block is truncated"):
        ios_lag.parse_lacp_internal_detail(cut)


def test_synthetic_actor_flags_that_disagree_with_the_byte_are_refused():
    raw = read("ios_lacp_internal_detail.txt").replace("0s    FA", "0s    SA")
    with pytest.raises(PackError, match=f"member {GI4}: flags SA disagree"):
        ios_lag.parse_lacp_internal_detail(raw)


def test_the_actor_read_covers_the_summary_only_when_it_lists_the_members():
    down = summary("ios_etherchannel_summary_members_down.txt")
    internal = ios_lag.parse_lacp_internal(read("ios_lacp_internal_plain_members_down.txt"))
    ios_lag.lacp_internal_covers_summary(down, internal)
    ios_lag.lacp_internal_covers_summary(summary("ios_etherchannel_summary_zero_groups.txt"), {})
    ios_lag.lacp_internal_covers_summary(summary("ios_etherchannel_summary_empty_group.txt"), {})
    # SYNTHETIC: the captured empty actor output beside a summary with an LACP group.
    with pytest.raises(PackError, match=f"lists no LACP member but lag.summary lists LACP "
                                        f"group {PO5}"):
        ios_lag.lacp_internal_covers_summary(down, ios_lag.parse_lacp_internal_detail(
            read("ios_lacp_internal_detail_empty.txt")))


# ---- lag.lacp_neighbor: show lacp neighbor detail -------------------------------------------

def partner(raw, port, age, flags, state, raw_state, system=EOS_01,
            raw_system="32768,001c.73e5.fa09", priority=32768, key=6):
    return {"raw_name": raw, "group": 5, "partner_system": system, "partner_cleared": False,
            "raw_partner_system": raw_system, "partner_port": port, "partner_age": age,
            "raw_partner_age": f"{age}s", "partner_flags": flags,
            "partner_port_priority": priority, "partner_oper_key": key, "partner_state": state,
            "raw_partner_port_state": raw_state}


def test_five_decode_values_under_four_headings_are_placed_and_the_byte_is_read():
    text = read("ios_lacp_neighbor_detail.txt")
    assert "          Active      Long       Long       Yes      Yes\n" in text
    assert ios_lag.parse_lacp_neighbor_detail(text) == {
        GI3: partner("Gi3", 2, 25, "SA", IN_SYNC, "0x3D"),
        GI4: partner("Gi4", 3, 25, "SA", IN_SYNC, "0x3D"),
    }


def test_the_partner_cleared_at_expiry_has_no_system_and_is_never_fresh():
    parsed = ios_lag.parse_lacp_neighbor_detail(read("ios_lacp_neighbor_detail_partner_cleared.txt"))
    gi4 = parsed[GI4]
    assert (gi4["partner_system"], gi4["partner_cleared"], gi4["raw_partner_system"]) == (
        None, True, "00000,0000.0000.0000")
    assert (gi4["partner_port"], gi4["partner_flags"], gi4["partner_state"],
            gi4["partner_age"]) == (0, "SP", bits(), 98)
    assert f.ios_partner_fresh(IN_SYNC, gi4, 0) is False
    assert f.IOS_PARTNER_CLEARED.format(age=gi4["partner_age"]).endswith("last LACPDU 98 s ago")
    assert parsed[GI3]["partner_cleared"] is False
    assert f.ios_partner_fresh(IN_SYNC, parsed[GI3], 0) is True


def test_the_partner_priority_prints_five_decimal_digits_and_fast_shows_as_fa():
    parsed = ios_lag.parse_lacp_neighbor_detail(read("ios_lacp_neighbor_detail_fast_priority.txt"))
    assert parsed[GI3]["partner_system"] == (200, "00:1c:73:e5:fa:09")
    assert (parsed[GI3]["partner_flags"], parsed[GI3]["partner_state"]) == (
        "FA", FAST_NOT_COLLECTING)
    assert parsed[GI4]["partner_state"] == IN_SYNC


def test_an_empty_partner_read_beside_members_that_never_heard_a_partner_is_zero_records():
    # One round: the summary lists LACP group 5 with both members down, the
    # actor read lists both, and the partner read prints nothing.
    assert summary("ios_etherchannel_summary_members_down.txt")["bundles"][PO5]["protocol"] \
        == "lacp"
    assert ios_lag.parse_lacp_neighbor_detail(read("ios_lacp_neighbor_detail_no_partner.txt")) == {}
    assert f.ios_partner_fresh(IN_SYNC, None, 0) is False


@pytest.mark.parametrize("row", [
    "Active      Long       Long       Yes      Yes      Yes",        # six words
    "Active      Long       Yes",                                     # three words
    "Active      Long       Maybe      Yes      Yes",                 # a word outside the set
])
def test_synthetic_decode_rows_of_another_shape_are_refused(row):
    raw = read("ios_lacp_neighbor_detail.txt").replace(
        "Active      Long       Long       Yes      Yes", row, 1)
    with pytest.raises(PackError, match="expected the decode row line"):
        ios_lag.parse_lacp_neighbor_detail(raw)


# ---- lag.sys_id, lag.counters ---------------------------------------------------------------

@pytest.mark.parametrize(("name", "priority"), [
    ("ios_lacp_sys_id_default.txt", 32768), ("ios_lacp_sys_id_priority_100.txt", 100)])
def test_sys_id_reads_the_decimal_priority_and_the_dotted_mac(name, priority):
    assert ios_lag.parse_sys_id(read(name)) == {
        "system_priority": priority, "system_mac": "00:1e:49:ac:f4:00",
        "raw": read(name).strip()}


def counters(sent, received):
    return {"lacpdus_sent": sent, "lacpdus_received": received, "markers_sent": 0,
            "markers_received": 0, "marker_responses_sent": 0, "marker_responses_received": 0,
            "lacpdu_errors": 0}


def test_counters_read_every_member_of_every_group():
    assert ios_lag.parse_counters(read("ios_lacp_counters.txt")) == {
        GI3: {"raw_name": "Gi3", "group": 5} | counters(15, 14),
        GI4: {"raw_name": "Gi4", "group": 5} | counters(17, 51),
    }


def test_the_per_group_counters_form_prints_the_same_table():
    parsed = ios_lag.parse_counters(read("ios_lacp_counters_group5.txt"))
    assert parsed[GI3] == {"raw_name": "Gi3", "group": 5} | counters(12, 12)


@pytest.mark.parametrize(("old", "new", "message"), [
    ("Gi4              17", "Gi3              17", "duplicate member"),
    ("Channel group: 5\n", "", "unrecognized line"),
    ("0         0     \nGi4", "0\nGi4", "unrecognized line"),
])
def test_synthetic_counters_breaks_are_refused(old, new, message):
    raw = read("ios_lacp_counters.txt").replace(old, new, 1)
    with pytest.raises(PackError, match=message):
        ios_lag.parse_counters(raw)


# ---- lag.bundle_members: show interfaces Port-channel5 etherchannel ---------------------------

def listed(raw, which, mode):
    return {"raw_name": raw, "listed": which, "bundled": which == "active",
            "lacp_mode": mode, "raw_lacp_mode": mode.capitalize()}


def test_bundle_members_reads_the_active_and_passive_lists():
    assert ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel.txt")) == {
        "configured": (GI3, GI4),
        "members": {GI3: listed("GigabitEthernet3", "active", "active"),
                    GI4: listed("GigabitEthernet4", "passive", "active")},
    }


def test_bundle_members_certifies_both_lacp_mode_words():
    parsed = ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel_hot_standby.txt"))
    assert parsed["members"] == {GI3: listed("GigabitEthernet3", "passive", "active"),
                                 GI4: listed("GigabitEthernet4", "active", "passive")}


def test_bundle_members_with_none_active_and_an_empty_bucket_list():
    parsed = ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel_none_active.txt"))
    assert [record["bundled"] for record in parsed["members"].values()] == [False, False]


def test_bundle_members_of_a_static_bundle_print_no_lacp_mode():
    # lg4x round: `channel-group 5` on Gi3, summary `Po5(RU)` with blank protocol, `Gi3(P)`.
    parsed = ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel_static.txt"))
    assert parsed == {"configured": (GI3,), "members": {
        GI3: {"raw_name": "GigabitEthernet3", "listed": "active", "bundled": True, "raw_lacp_mode": None}}}
    states = summary("lag_registered/ios_static_1.txt")["members"]
    assert parsed["members"][GI3]["bundled"] == (states[GI3]["member_state"] == "bundled")


@pytest.mark.parametrize(("old", "new"), [
    # SYNTHETIC: a static first member followed by a member that prints an LACP Mode line.
    ("  Port: GigabitEthernet3\n    LACP Mode: Active\n", "  Port: GigabitEthernet3\n"),
])
def test_synthetic_mixed_static_and_lacp_members_are_refused(old, new):
    raw = read("ios_interfaces_po5_etherchannel.txt").replace(old, new, 1)
    with pytest.raises(PackError, match="an LACP Mode line after a member that printed none"):
        ios_lag.parse_bundle_members(raw)


def test_the_active_list_agrees_with_the_summary_state_of_the_same_round():
    members = ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel.txt"))["members"]
    states = summary("ios_etherchannel_summary_bndl_susp.txt")["members"]
    for name, record in members.items():
        assert record["bundled"] == (states[name]["member_state"] == "bundled")


def test_the_lacp_mode_line_is_the_cross_check_of_the_actor_flags():
    members = ios_lag.parse_bundle_members(read("ios_interfaces_po5_etherchannel.txt"))["members"]
    actors = ios_lag.parse_lacp_internal_detail(read("ios_lacp_internal_detail.txt"))
    for name, record in members.items():
        assert f.ios_member_mode("test", key=name, internal_flags=actors[name]["raw_flags"],
                                 bundle_members_mode=record["lacp_mode"]) == {
            "mode": "active", "mode_source": "lag.lacp_internal"}


@pytest.mark.parametrize("name", [
    "ios_interfaces_po5_etherchannel_absent.txt",       # Port-channel5 removed
    "ios_interfaces_gi3_etherchannel_empty.txt",        # a member, not a bundle: empty
])
def test_bundle_members_refuses_what_is_not_one_bundle(name):
    with pytest.raises(PackError, match="refused the command|output is empty"):
        ios_lag.parse_bundle_members(read(name))


TWO_CONFIGURED = ("contains 2 configured interfaces\n  Port: GigabitEthernet3 (index: 0)\n"
                  "  Port: GigabitEthernet4 (index: 1)\n")


@pytest.mark.parametrize(("old", "new", "message"), [
    ("Active Member List contains 1", "Active Member List contains 2",
     "Active Member List states 2 interfaces but lists 1"),
    ("contains 2 configured", "contains 3 configured",
     "states 3 configured interfaces but lists 2"),
    (TWO_CONFIGURED,
     "contains 1 configured interfaces\n  Port: GigabitEthernet3 (index: 0)\n",
     "the member lists name"),
    ("  Port: GigabitEthernet4\n    LACP Mode: Active\n",
     "  Port: GigabitEthernet4\n  Port: GigabitEthernet3\n    LACP Mode: Active\n",
     "expected the LACP Mode line"),
    ("(index: 1)", "(index: 2)", "indexes are not 0 to 1"),
    (" Bucket Information for Flow-Based LB:\n", "", "unrecognized line"),
])
def test_synthetic_bundle_member_breaks_are_refused(old, new, message):
    raw = read("ios_interfaces_po5_etherchannel.txt").replace(old, new, 1)
    with pytest.raises(PackError, match=message):
        ios_lag.parse_bundle_members(raw)


def test_synthetic_bundle_members_cut_before_the_buckets_are_refused():
    text = read("ios_interfaces_po5_etherchannel.txt")
    with pytest.raises(PackError, match="truncated"):
        ios_lag.parse_bundle_members(text[:text.index(" Load-Balancing")])


def test_synthetic_unknown_lacp_mode_word_is_an_unreadable_part_on_that_member():
    raw = read("ios_interfaces_po5_etherchannel.txt").replace("LACP Mode: Active", "LACP Mode: On", 1)
    parsed = ios_lag.parse_bundle_members(raw)
    [part] = parsed.unreadable
    assert (part.key, part.fields) == (GI3, frozenset({"mode", "mode_source"}))
    assert "lacp_mode" not in parsed["members"][GI3]
    assert parsed["members"][GI4]["lacp_mode"] == "active"


# ---- lag.member_resets: show interfaces GigabitEthernet3 --------------------------------------

def test_member_resets_reads_the_interface_resets_counter():
    assert ios_lag.parse_member_resets(read("ios_interfaces_gi3.txt")) == {
        "interface": GI3, "raw_name": "GigabitEthernet3", "interface_resets": 2,
        "raw_last_clearing": "00:05:05"}


@pytest.mark.parametrize(("old", "new", "message"), [
    ("0 collisions, 2 interface resets", "0 collisions", "no resets line"),
    ("  Last clearing", "  Last cleared", "no clearing line"),
    ("     10 unknown protocol drops\n",
     "     0 output errors, 0 collisions, 9 interface resets\n", "repeated resets line"),
    ("GigabitEthernet3 is up", "GigabitEthernet3 is testing", "does not start with an interface"),
])
def test_synthetic_member_resets_breaks_are_refused(old, new, message):
    raw = read("ios_interfaces_gi3.txt").replace(old, new, 1)
    with pytest.raises(PackError, match=message):
        ios_lag.parse_member_resets(raw)


# ---- refused commands: negative fixtures ------------------------------------------------------

REFUSALS = ["ios_etherchannel_5_detail_refused.txt", "ios_etherchannel_5_port_channel_refused.txt",
            "ios_etherchannel_detail_refused.txt"]


@pytest.mark.parametrize("name", REFUSALS)
@pytest.mark.parametrize("read_id", sorted(ios_lag.PARSERS))
def test_every_parser_refuses_a_refused_command_never_an_empty_table(name, read_id):
    assert "% Invalid input detected at '^' marker." in read(name)
    with pytest.raises(PackError, match="the device refused the command"):
        ios_lag.PARSERS[read_id](read(name))


@pytest.mark.parametrize("read_id", sorted(ios_lag.PARSERS))
def test_every_parser_refuses_the_help_capture(read_id):
    with pytest.raises(PackError):
        ios_lag.PARSERS[read_id](read("ios_etherchannel_help.txt"))


def test_the_help_capture_lists_only_load_balancing_and_summary():
    lines = read("ios_etherchannel_help.txt").splitlines()
    assert [line.split()[0] for line in lines[1:] if line.startswith("  ")] == [
        "load-balancing", "summary"]
    assert all("detail" not in line for line in lines)
