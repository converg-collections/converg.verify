"""The ACL parsers on real device captures, byte for byte.

Every fixture here is a lab capture: ios-01 (c8000v, IOS XE 17.06.05) or the vEOS-lab
4.36.1F probe, 2026-09-28. CAPTURE-NOTES.md names each file's command, UTC bracket and
source. A parser is certified for a read only where every capture of that read in this
file parses in full. Task arguments in the module tests are copied from the playbooks
the lab ran; the `*_result_*` files are the modules' registered results.
"""
import json
from pathlib import Path

import pytest
from acl_expectations import json_shape
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as attachment,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl, ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
CONTROL = "default-control-plane-acl"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def result(name: str) -> dict:
    return json.loads(read(name))


def entry(seq, **fields):
    return {"seq": seq, "kind": "entry", **fields}


def without_seq(entries):
    return [{key: value for key, value in item.items() if key != "seq"} for item in entries]


# Certification: every real capture of each read parses in full ----------------------------

IOS_READS = {
    ios_acl.parse_ipv4_lists: [
        "ios_acl_ipv4_pi6.txt", "ios_acl_ipv4_pi8b.txt", "ios_acl_ipv4_pi9.txt",
        "ios_acl_ipv4_pi10r.txt", "ios_acl_ipv4_ni1.txt", "ios_acl_ipv4_ni2.txt",
        "ios_acl_ipv4_ni2_restored.txt", "ios_acl_ipv4_ni7.txt", "ios_acl_ipv4_m1a.txt",
        "ios_acl_ipv4_m1b.txt", "ios_acl_ipv4_m5.txt"],
    ios_acl.parse_ipv6_lists: ["ios_acl_ipv6_pi8b.txt", "ios_acl_ipv6_pi10r.txt"],
    ios_acl.parse_mac_lists: ["ios_acl_all_pi10r.txt"],
    ios_acl.parse_config: ["ios_acl_config_pi8b.txt", "ios_acl_config_pi10r.txt"],
    interface_blocks.parse_ios_blocks: [
        "ios_interfaces_section_pi9.txt", "ios_interfaces_section_ni6.txt",
        "ios_interfaces_section_m6a.txt", "ios_interfaces_section_m6b.txt"],
}
EOS_READS = {
    eos_acl.parse_ipv4_lists: [
        "eos_acl_ipv4_veos_pe1.json", "eos_acl_ipv4_veos_pe2.json",
        "eos_acl_ipv4_veos_pe3.json", "eos_acl_ipv4_veos_pe4.json",
        "eos_acl_ipv4_veos_pe5.json", "eos_acl_ipv4_veos_pe5b.json",
        "eos_acl_ipv4_veos_pe6.json", "eos_acl_ipv4_veos_pe6r_cv_e6.json",
        "eos_acl_ipv4_veos_pe7.json", "eos_acl_ipv4_veos_pe9.json",
        "eos_acl_ipv4_veos_pe9u.json", "eos_acl_ipv4_veos_ne1.json",
        "eos_acl_ipv4_veos_ne2.json", "eos_acl_ipv4_veos_ne7.json",
        "eos_acl_ipv4_veos_m2_before.json", "eos_acl_ipv4_veos_m2_after.json",
        "eos_acl_ipv4_veos_m3_after.json", "eos_acl_ipv4_veos_m4_after.json",
        "eos_acl_ipv4_pe9.json"],
    eos_acl.parse_ipv6_lists: [
        "eos_acl_ipv6_veos_pe8.json", "eos_acl_ipv6_veos_pe6r_cv_e8.json",
        "eos_acl_ipv6_veos_base.json", "eos_acl_ipv6_veos_pe9u.json"],
    eos_acl.parse_ipv4_summary: [
        "eos_acl_ipv4_summary_veos_pe9.json", "eos_acl_ipv4_summary_veos_pe9u.json",
        "eos_acl_ipv4_summary_veos_pe9s.json", "eos_acl_ipv4_summary_veos_ma_before.json",
        "eos_acl_ipv4_summary_veos_pe3_after_removal.json",
        "eos_acl_ipv4_summary_veos_pe5_after_removal.json",
        "eos_acl_ipv4_summary_veos_ne2_after_removal.json", "eos_acl_ipv4_summary_pe9.json"],
    eos_acl.parse_ipv6_summary: [
        "eos_acl_ipv6_summary_veos_pe9.json", "eos_acl_ipv6_summary_veos_pe9u.json",
        "eos_acl_ipv6_summary_veos_ma_before.json"],
    interface_blocks.parse_eos_blocks: [
        "eos_interfaces_section_veos_base.txt", "eos_interfaces_section_veos_pe9.txt",
        "eos_interfaces_section_veos_pe9u.txt", "eos_interfaces_section_veos_ma_before.txt",
        "eos_interfaces_section_veos_ma_after.txt", "eos_interfaces_section_veos_vxlan.txt"],
}


@pytest.mark.parametrize(("parse", "name"), [
    (parse, name) for reads in (IOS_READS, EOS_READS) for parse, names in reads.items()
    for name in names], ids=lambda value: getattr(value, "__name__", value))
def test_every_real_capture_parses_in_full(parse, name):
    assert parse(read(name))


def test_every_certified_read_has_its_captures_here():
    ios_reads = {(f.LIST, "ipv4"): ios_acl.parse_ipv4_lists, (f.LIST, "ipv6"): ios_acl.parse_ipv6_lists,
                 f.MAC_LIST: ios_acl.parse_mac_lists, f.CONFIG: ios_acl.parse_config,
                 "platform.interfaces": interface_blocks.parse_ios_blocks}
    eos_reads = {(f.LIST, "ipv4"): eos_acl.parse_ipv4_lists, (f.LIST, "ipv6"): eos_acl.parse_ipv6_lists,
                 attachment.SUMMARY4: eos_acl.parse_ipv4_summary,
                 attachment.SUMMARY6: eos_acl.parse_ipv6_summary,
                 "platform.interfaces": interface_blocks.parse_eos_blocks}
    assert set(ios_acl.CERTIFIED) == set(ios_reads)
    assert set(eos_acl.CERTIFIED) == set(eos_reads)
    assert all(IOS_READS[parse] for parse in ios_reads.values())
    assert all(EOS_READS[parse] for parse in eos_reads.values())


# IOS lists ------------------------------------------------

def test_p_i6_renderings():
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi6.txt"))
    v4 = {item["seq"]: item for item in lists["CONVERG_ACL_V4"]["entries"]}
    assert json_shape(v4[10]) == json_shape(entry(10, action="permit", protocol=6, src="192.0.2.1/32", dst=f.ANY,
                           dst_ports=("eq", (22,))))
    assert json_shape(v4[30]["dst_ports"]) == json_shape(("eq", (53,)))            # domain
    assert json_shape(v4[70]["dst_ports"]) == json_shape(("eq", (80,)))            # www
    assert json_shape(v4[80]["dst_ports"]) == json_shape(("eq", (179,)))           # bgp
    assert json_shape(v4[90]["dst_ports"]) == json_shape(("eq", (8443,)))          # stays numeric
    assert json_shape(v4[100]["src"]) == "192.0.2.0/24"                # entered as 192.0.2.5 0.0.0.255
    assert json_shape(v4[110]["src"]) == "192.0.2.7/32"                # entered with wildcard 0.0.0.0
    assert json_shape(v4[120]["igmp"]) == 2                            # entered as host-report
    assert json_shape((v4[130]["src_ports"], v4[130]["dst_ports"])) == json_shape((("eq", (68,)), ("eq", (67,))))
    assert json_shape(v4[140]["time_range"]) == "CV_TR"
    assert json_shape(lists["CONVERG_ACL_V4"]["time_range_state"]) == json_shape({140: "inactive"})
    assert json_shape(lists["CONVERG_ACL_V4"]["raw"]["140"]) == "permit ip any any time-range CV_TR (inactive)"
    assert json_shape(lists["88"]["type"]) == "standard"
    assert json_shape(lists["88"]["entries"]) == json_shape((entry(10, action="permit", src="192.0.2.0/24"),
                                      entry(30, action="deny", src=f.ANY)))
    assert json_shape(lists["89"]["entries"]) == json_shape((entry(10, action="permit", src="192.0.2.5/32"),))
    # meraki-fqdn-dns is not system until the configuration join (rule e).
    assert lists["meraki-fqdn-dns"]["system"] is False
    assert "inactive" in read("ios_time_range_pi6.txt").splitlines()[0]


def test_p_i6_intent_meets_the_device_for_the_certified_names():
    task = f.ios_entries({"name": "CONVERG_ACL_V4", "acl_type": "extended", "aces": [
        {"sequence": 120, "grant": "permit", "protocol_options": {"igmp": {"host_report": True}},
         "source": {"any": True}, "destination": {"any": True}},
        {"sequence": 130, "grant": "permit", "protocol": "udp",
         "source": {"any": True, "port_protocol": {"eq": "bootpc"}},
         "destination": {"any": True, "port_protocol": {"eq": "bootps"}}},
    ]}, "ipv4")
    device = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi6.txt"))["CONVERG_ACL_V4"]["entries"]
    assert json_shape(task) == [item for item in device if item["seq"] in (120, 130)]


def test_p_i8b_types_come_from_the_header_and_empty_lists_print():
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi8b.txt"))
    assert json_shape(lists["1300"]["type"]) == "standard"
    assert json_shape(lists["2000"]["type"]) == "extended"
    for name in ("CONVERG_ACL_EMPTY", "CV_EMPTY", "CV/SLASH", "meraki-fqdn-dns"):
        assert json_shape(lists[name]["entries"]) == json_shape(()) and lists[name]["present"] is True
    v6 = ios_acl.parse_ipv6_lists(read("ios_acl_ipv6_pi8b.txt"))["CONVERG_ACL_V6"]
    assert json_shape(v6["entries"]) == json_shape((
        entry(10, action="permit", protocol=6, src=f.ANY, dst=f.ANY, dst_ports=("eq", (22,))),
        entry(20, action="deny", protocol=f.ANY, src="2001:db8::/32", dst=f.ANY, log=True)))


def test_the_configuration_join_adds_remarks_and_finds_device_generated_lists():
    # The remark join by sequence, and system rule (e) by this pair.
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi8b.txt"))
    config = ios_acl.parse_config(read("ios_acl_config_pi8b.txt"))
    joined = ios_acl.join_config(lists, config["ipv4"])
    first = joined["CONVERG_ACL_V4"]["entries"][0]
    assert json_shape(first["seq"]) == 10 and json_shape(first["remarks"]) == json_shape((f.remark_digest("converg fixture first"),))
    assert all("remarks" not in item for item in joined["CONVERG_ACL_V4"]["entries"][1:])
    assert json_shape(joined["CONVERG_ACL_V4"]["orphan_remarks"]) == json_shape({})
    assert joined["meraki-fqdn-dns"]["system"] is True
    assert json_shape({name for name, record in joined.items() if record["system"]}) == json_shape({"meraki-fqdn-dns"})
    assert joined["CONVERG_ACL_EMPTY"]["system"] is False
    # The joined entry equals what ios_acls expresses with a remark.
    task = f.ios_entry({"sequence": 10, "grant": "permit", "protocol": "tcp",
                        "source": {"host": "192.0.2.1"},
                        "destination": {"any": True, "port_protocol": {"eq": "22"}},
                        "remarks": ["converg fixture first"]}, "ipv4", "extended")
    assert json_shape(first) == json_shape(task)
    assert set(config["ipv6"]) == {"CONVERG_ACL_V6"}
    assert json_shape(config["ipv6"]["CONVERG_ACL_V6"]) == json_shape({"remarks": {}, "sequences": frozenset({10, 20})})


def test_a_remark_with_no_entry_is_an_orphan_and_a_configured_list_must_print():
    # SYNTHETIC: the P-I8b configuration with a remark at sequence 15, and with a list
    # the list read does not print.
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi8b.txt"))
    text = read("ios_acl_config_pi8b.txt").replace(
        " 20 deny   ip 198", " 15 remark between\n 20 deny   ip 198")
    joined = ios_acl.join_config(lists, ios_acl.parse_config(text)["ipv4"])
    assert joined["CONVERG_ACL_V4"]["orphan_remarks"] == {"15": [f.remark_digest("between")]}
    extra = read("ios_acl_config_pi8b.txt") + "ip access-list extended CV_GONE\n"
    with pytest.raises(PackError, match="holds CV_GONE, which the list read does not print"):
        ios_acl.join_config(lists, ios_acl.parse_config(extra)["ipv4"])


@pytest.mark.parametrize(("text", "reason"), [
    ("ip access-list extended A\n bogus line\n", "line 2, block 1: unplaceable line"),
    ("ip access-list extended A\n 10 permit ip any any\n 10 deny ip any any\n",
     "line 3, block 1: repeated sequence"),
    ("ip access-list extended A\nip access-list extended A\n", "line 2, block 2: invalid or duplicate list header"),
    ("ip access-list fqdn A\n 10 permit ip any any\n", "line 1, block 1: invalid or duplicate list header"),
])
def test_configuration_hostile_inputs_refuse_the_read(text, reason):
    with pytest.raises(PackError, match=reason):
        ios_acl.parse_config(text)


def test_other_configuration_the_section_filter_matches_is_not_read():
    # SYNTHETIC: a global line that contains `access-list` and an indented line under it.
    config = ios_acl.parse_config("snmp-server community X RO access-list\n"
                                  " indented under it\nip access-list extended A\n"
                                  " 10 permit ip any any\n")
    assert config["ipv4"] == {"A": {"remarks": {}, "sequences": [10]}}


def test_p_i10r_ipv6_wildcard_mac_list_and_empty_lists():
    v6 = ios_acl.parse_ipv6_lists(read("ios_acl_ipv6_pi10r.txt"))["CONVERG_ACL_V6W"]
    assert [item["src"] for item in v6["entries"]] == json_shape(["2001:db8::/64", "2001:db8:0:1::/64"])
    assert json_shape(v6["raw"]["20"]) == "permit ipv6 2001:DB8:0:1:: ::FFFF:FFFF:FFFF:FFFF any"
    mac = ios_acl.parse_mac_lists(read("ios_acl_all_pi10r.txt"))
    assert json_shape(mac) == json_shape({"mac CV_MAC": {
        "key": "mac CV_MAC", "kind": "mac", "present": True, "type": None, "system": False,
        "hits": {}, "entries": ({"kind": "entry", "action": "permit", "src": "0000.1111.2222",
                                 "dst": f.ANY},)}})
    lists = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi10r.txt"))
    # 17.06 refused the fqdn entry and the lock-and-key entry: both lists stay empty.
    assert json_shape(lists["CV_FQDN"]["entries"]) == json_shape(()) and lists["CV_FQDN"]["resolved_entries"] is None
    assert json_shape(lists["CONVERG_ACL_DYN"]["entries"]) == json_shape(())
    config = ios_acl.parse_config(read("ios_acl_config_pi10r.txt"))
    assert json_shape(config["mac"]) == json_shape({"mac CV_MAC": {"remarks": {}, "sequences": frozenset()}})


def test_hostile_ios_order_captures():
    ordered = f.ios_entries({"name": "CONVERG_ACL_ORD", "acl_type": "extended", "aces": [
        {"sequence": 10, "grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
         "destination": {"any": True}},
        {"sequence": 20, "grant": "permit", "protocol": "ip",
         "source": {"address": "192.0.2.0", "wildcard_bits": "0.0.0.255"},
         "destination": {"any": True}},
    ]}, "ipv4")

    def observed(name):
        return ios_acl.parse_ipv4_lists(read(name))["CONVERG_ACL_ORD"]["entries"]

    assert json_shape(observed("ios_acl_ipv4_ni2.txt")) == json_shape(ordered)
    # N-I1: the deny moved behind the permit; first match flips.
    assert json_shape(without_seq(observed("ios_acl_ipv4_ni1.txt"))) == list(reversed(without_seq(ordered)))
    # N-I7: an unexpressed entry in front.
    assert json_shape(observed("ios_acl_ipv4_ni7.txt")[1:]) == json_shape(ordered)
    assert json_shape(observed("ios_acl_ipv4_ni7.txt")[0]) == json_shape(entry(5, action="permit", protocol=f.ANY,
                                                        src=f.ANY, dst=f.ANY))


def test_resequence_keeps_content_and_does_not_restore_numbers_across_a_gap():
    # `resequence 100 5`, then `resequence 10 10` (N-I2).
    before = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi9.txt"))["CONVERG_ACL_V4"]
    moved = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_ni2.txt"))["CONVERG_ACL_V4"]
    back = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_ni2_restored.txt"))["CONVERG_ACL_V4"]
    assert without_seq(moved["entries"]) == without_seq(before["entries"])
    assert [item["seq"] for item in moved["entries"]] == list(range(100, 165, 5))
    assert without_seq(back["entries"]) == without_seq(before["entries"])
    assert [item["seq"] for item in back["entries"]] != [item["seq"] for item in before["entries"]]


# IOS attachments --------------------------------------------

def ios_slots(name):
    return ios_acl.attachments_from_blocks(interface_blocks.parse_ios_blocks(read(name)))


def test_p_i9_attachments_and_an_undefined_bound_list():
    slots = ios_slots("ios_interfaces_section_pi9.txt")
    assert slots["ipv4"]["Loopback101"] == {"in_acl": "CONVERG_ACL_V4",
                                            "out_acl": "CONVERG_ACL_SAME"}
    assert slots["ipv6"]["Loopback101"] == {"in_acl": "CONVERG_ACL_V6", "out_acl": None}
    assert slots["ipv6"]["Loopback19"] == {"in_acl": None, "out_acl": "CONVERG_ACL_V6"}
    bound = slots["ipv4"]["Loopback102"]["in_acl"]
    assert bound == "CONVERG_ACL_UNDEFINED"
    # references_defined: the list read has no such list, so in_defined is False.
    assert bound not in ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_pi9.txt"))


def test_the_include_form_is_a_flat_rendering_not_the_read():
    # PI9's `| include` form keeps only matching lines, so it cannot show sub-modes or
    # other interface configuration. On this state its ACL slots equal the section read.
    include = read("ios_interfaces_include_pi9.txt")
    assert "no ip address" not in include
    assert ios_acl.attachments_from_blocks(interface_blocks.parse_ios_blocks(include)) == (
        ios_slots("ios_interfaces_section_pi9.txt"))


def test_n_i6_a_refused_family_bind_leaves_the_slot_empty():
    # `ipv6 traffic-filter CONVERG_ACL_SAME in` was refused after the
    # old filter was removed. The claim Equals("CONVERG_ACL_SAME") refutes on None.
    assert ios_slots("ios_interfaces_section_ni6.txt")["ipv6"]["Loopback101"] == {
        "in_acl": None, "out_acl": None}


def test_m6_module_runs_reach_their_documented_end_state():
    # Both PASS. M6a `merged` ORD in displaced V4 in (one list per
    # direction); M6b `replaced` V4 out cleared every unexpressed slot on Loopback101.
    merged = ios_slots("ios_interfaces_section_m6a.txt")
    assert merged["ipv4"]["Loopback101"]["in_acl"] == "CONVERG_ACL_ORD"
    assert result("ios_acl_result_m6a.json")["commands"] == [
        "interface Loopback101", "ip access-group CONVERG_ACL_ORD in"]
    replaced = ios_slots("ios_interfaces_section_m6b.txt")
    assert replaced["ipv4"]["Loopback101"] == {"in_acl": None, "out_acl": "CONVERG_ACL_V4"}
    assert replaced["ipv6"]["Loopback101"] == {"in_acl": None, "out_acl": None}


def test_m1_merged_twice_holds_the_two_entries_once():
    # M1: PASS both runs; `changed: true` twice is a report defect.
    task = f.ios_entries({"name": "CONVERG_ACL_M1", "acl_type": "extended", "aces": [
        {"grant": "permit", "protocol": "tcp", "source": {"any": True},
         "destination": {"any": True, "port_protocol": {"eq": "8080"}}},
        {"grant": "permit", "protocol": "tcp", "source": {"any": True},
         "destination": {"any": True, "port_protocol": {"eq": "8081"}}},
    ]}, "ipv4")
    for name, run in (("ios_acl_ipv4_m1a.txt", "ios_acl_result_m1a.json"),
                      ("ios_acl_ipv4_m1b.txt", "ios_acl_result_m1b.json")):
        device = ios_acl.parse_ipv4_lists(read(name))["CONVERG_ACL_M1"]["entries"]
        assert json_shape(without_seq(device)) == json_shape(task)
        assert [item["seq"] for item in device] == json_shape([10, 20])
        assert result(run)["changed"] is True and len(result(run)["commands"]) == 3


def test_m5_replaced_without_sequences_is_exact():
    task = f.ios_entries({"name": "CONVERG_ACL_V4", "acl_type": "extended", "aces": [
        {"grant": "permit", "protocol": "tcp", "source": {"host": "192.0.2.1"},
         "destination": {"any": True, "port_protocol": {"eq": "22"}}},
        {"grant": "deny", "protocol": "ip",
         "source": {"address": "198.51.100.0", "wildcard_bits": "0.0.0.255"},
         "destination": {"any": True}},
        {"grant": "permit", "protocol": "udp", "source": {"any": True},
         "destination": {"any": True, "port_protocol": {"eq": "53"}}},
    ]}, "ipv4")
    device = ios_acl.parse_ipv4_lists(read("ios_acl_ipv4_m5.txt"))["CONVERG_ACL_V4"]["entries"]
    assert json_shape(without_seq(device)) == json_shape(task)
    # The wipe is visible only in the module's commands: the remark and all 13 entries.
    removed = [command for command in result("ios_acl_result_m5.json")["commands"]
               if command.startswith("no ")]
    assert json_shape(removed[0]) == "no 10 remark" and len(removed) == 14


# EOS lists --------------------------------------------------

def eos_list(name, key, afi="ipv4"):
    parse = eos_acl.parse_ipv4_lists if afi == "ipv4" else eos_acl.parse_ipv6_lists
    return parse(read(name))[key]


def test_eos_remark_never_permits():
    # Guard `eos-remark-never-permits`: the P-E1 remark carries
    # `"action": "permit"`, and the record at sequence 10 has no action.
    raw = json.loads(read("eos_acl_ipv4_veos_pe1.json"))
    (acl,) = [item for item in raw["aclList"] if item["name"] == "CONVERG_ACL_V4"]
    assert acl["sequence"][0]["action"] == "permit" and "ruleFilter" not in acl["sequence"][0]
    first = eos_list("eos_acl_ipv4_veos_pe1.json", "CONVERG_ACL_V4")["entries"][0]
    assert first == {"seq": 10, "kind": "remark", "remark": f.remark_digest("converg fixture first")}
    assert "action" not in first
    v6 = eos_list("eos_acl_ipv6_veos_pe8.json", "CONVERG_ACL_V6", "ipv6")["entries"]
    assert v6[1] == {"seq": 20, "kind": "remark", "remark": f.remark_digest("v6 fixture")}


def test_eos_list_flags_type_counters_and_the_implicit_deny():
    standard = eos_list("eos_acl_ipv4_veos_pe2.json", "CONVERG_ACL_STD")
    assert json_shape(standard["type"]) == "standard"
    assert json_shape(standard["entries"]) == json_shape((entry(10, action="permit", src="192.0.2.0/24"),
                                   entry(20, action="permit", src="192.0.2.99/32"),
                                   entry(30, action="deny", src=f.ANY)))
    assert standard["implicit_deny"] is True
    control = eos_list("eos_acl_ipv4_veos_pe1.json", CONTROL)
    assert json_shape((control["system"], "hits" in control)) == json_shape((True, True))
    counted = eos_list("eos_acl_ipv4_veos_pe7.json", "CONVERG_ACL_V4")
    assert json_shape(counted["hits"]) == json_shape({20: 0, 30: 0, 40: 0, 50: 0})   # counters on, no traffic
    assert "hits" not in eos_list("eos_acl_ipv4_veos_pe1.json", "CONVERG_ACL_V4")
    # cEOS 4.32 prints an empty implicitRule: the field is absent there.
    assert "implicit_deny" not in eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_pe9.json"))[
        "CV_PROBE"]


def test_eos_host_bits_and_non_contiguous_wildcards():
    record = eos_list("eos_acl_ipv4_veos_pe6.json", "CONVERG_ACL_V4")
    by_seq = {item["seq"]: item for item in record["entries"]}
    assert json_shape(by_seq[110]["src"]) == "192.0.2.0/24"
    assert json_shape(record["raw"]["110"]) == "permit ip 192.0.2.0/24 any"
    assert json_shape(record["raw_filter_ip"]) == json_shape({110: {"src": "192.0.2.5"}})
    # The pair keeps its printed address in `raw`; the value clears the ignored bits.
    assert json_shape(by_seq[100]["src"]) == json_shape(("192.0.0.0", "0.0.255.0"))
    assert json_shape(record["raw"]["100"]) == "permit ip 192.0.2.0 0.0.255.0 any"
    assert json_shape(by_seq[120]["dst_ports"]) == json_shape(("eq", (8443,)))
    assert json_shape(by_seq[80]["dst_ports"]) == json_shape(("eq", (179,)))


def test_the_p_e6r_set():
    record = eos_list("eos_acl_ipv4_veos_pe6r_cv_e6.json", "CV_E6")
    by_seq = {item["seq"]: item for item in record["entries"]}
    assert json_shape(by_seq[10]["dst_ports"]) == json_shape(("eq", (22, 443)))
    assert json_shape((by_seq[20]["src_ports"], by_seq[20]["dst_ports"])) == json_shape((("eq", (67,)), ("eq", (68,))))
    assert json_shape(by_seq[30]["icmp"]) == json_shape((8, None))
    assert json_shape(by_seq[40]) == json_shape({"seq": 40, "kind": "remark", "remark": f.remark_digest("two spaces")})
    assert json_shape(by_seq[50]["protocol"]) == 4                      # prints as 4, never `ip`
    task = f.eos_entry({"sequence": 40, "remark": "two  spaces"}, "ipv4", False)
    assert json_shape(task) == json_shape(by_seq[40])
    v6 = eos_list("eos_acl_ipv6_veos_pe6r_cv_e8.json", "CV_E8", "ipv6")["entries"]
    assert json_shape(v6[0]["icmp"]) == json_shape((128, None))
    assert json_shape(v6[1]) == json_shape(entry(20, action="permit", protocol=6, src="2001:db8::/64", dst=f.ANY,
                          dst_ports=("eq", (22,))))


def test_eos_sequence_behaviour():
    # The EOS sequence captures.
    def entries(name):
        return eos_list(name, "CONVERG_ACL_V4")["entries"]

    base = entries("eos_acl_ipv4_veos_pe1.json")
    appended = entries("eos_acl_ipv4_veos_pe3.json")
    assert appended[:-1] == base and appended[-1]["seq"] == 60       # last plus 10
    assert entries("eos_acl_ipv4_veos_pe4.json") == base              # duplicate refused
    duplicate = entries("eos_acl_ipv4_veos_pe5.json")
    assert without_seq([duplicate[-1]]) == without_seq([duplicate[3]])   # 70 equals 40
    silent = entries("eos_acl_ipv4_veos_pe5b.json")
    assert silent[:-1] == base and silent[-1]["log"] is True          # only new content added
    moved = entries("eos_acl_ipv4_veos_ne2.json")
    assert without_seq(moved) == without_seq(base)
    assert [item["seq"] for item in moved] == [100, 105, 110, 115, 120]
    restored = [eos_acl.parse_ipv4_summary(read(name))["CONVERG_ACL_V4"]["sequence_length"]
                for name in ("eos_acl_ipv4_summary_veos_pe3_after_removal.json",
                             "eos_acl_ipv4_summary_veos_pe5_after_removal.json",
                             "eos_acl_ipv4_summary_veos_ne2_after_removal.json")]
    assert restored == [len(base)] * 3


def test_hostile_eos_order_captures():
    ordered = f.eos_entries({"name": "CONVERG_ACL_ORD", "aces": [
        {"sequence": 10, "grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
         "destination": {"any": True}},
        {"sequence": 20, "grant": "permit", "protocol": "ip",
         "source": {"subnet_address": "192.0.2.0/24"}, "destination": {"any": True}},
    ]}, "ipv4")
    flipped = eos_list("eos_acl_ipv4_veos_ne1.json", "CONVERG_ACL_ORD")["entries"]
    assert json_shape(without_seq(flipped)) == list(reversed(without_seq(ordered)))
    front = eos_list("eos_acl_ipv4_veos_ne7.json", "CONVERG_ACL_ORD")["entries"]
    assert json_shape(front[1:]) == json_shape(ordered) and json_shape(front[0]["seq"]) == 5


# EOS module runs -------------------------------------------------

def test_m2_replaced_does_not_reorder_and_the_exact_row_refutes():
    task = f.eos_entries({"name": "CONVERG_ACL_ORD", "aces": [
        {"grant": "permit", "protocol": "ip", "source": {"subnet_address": "192.0.2.0/24"},
         "destination": {"any": True}},
        {"grant": "deny", "protocol": "ip", "source": {"host": "192.0.2.1"},
         "destination": {"any": True}},
    ]}, "ipv4")
    before = eos_list("eos_acl_ipv4_veos_m2_before.json", "CONVERG_ACL_ORD")["entries"]
    after = eos_list("eos_acl_ipv4_veos_m2_after.json", "CONVERG_ACL_ORD")["entries"]
    assert after == before
    assert without_seq(after) != list(task)                   # OrderedEquals: REFUTED
    assert without_seq(after) == list(reversed(task))
    for run in ("eos_acl_result_veos_m2_run1.json", "eos_acl_result_veos_m2_run2.json"):
        assert result(run)["changed"] is True


def test_m3_merged_patch_is_refused_and_the_entry_keeps_no_log():
    after = eos_list("eos_acl_ipv4_veos_m3_after.json", "CONVERG_ACL_V4")["entries"]
    assert after == eos_list("eos_acl_ipv4_veos_pe1.json", "CONVERG_ACL_V4")["entries"]
    assert after[1]["seq"] == 20 and "log" not in after[1]    # partial {seq 20, log}: REFUTED
    for run in ("eos_acl_result_veos_m3_run1.json", "eos_acl_result_veos_m3_run2.json"):
        assert result(run)["failed"] is True
        assert "Duplicate sequence number" in result(run)["msg"]


def test_m4_deleted_with_an_entry_leaves_the_list():
    run = result("eos_acl_result_veos_m4_deleted.json")
    assert (run["changed"], run["commands"]) == (False, [])
    assert run["warnings"] == [
        "Deleted operation allows deletion of access-list only and not the entries !!"]
    lists = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_veos_m4_after.json"))
    assert lists["CONVERG_ACL_V4"]["present"] is True          # acl.list.absent: REFUTED


def test_ma_the_module_cannot_see_attachments_that_converg_reads():
    # eos_acl_interfaces `gathered` returns no access groups while Ethernet1 holds three.
    assert result("eos_acl_result_veos_ma1_gathered.json")["gathered"] == [
        {"name": "Ethernet1"}, {"name": "Ethernet2"}, {"name": "Management1"}]
    before = eos_acl.attachments_from_blocks(interface_blocks.parse_eos_blocks(
        read("eos_interfaces_section_veos_ma_before.txt")))
    assert before["ipv4"]["Ethernet1"] == {"in_acl": "CONVERG_ACL_V4",
                                           "out_acl": "CONVERG_ACL_SAME"}
    assert before["ipv6"]["Ethernet1"] == {"in_acl": "CONVERG_ACL_V6", "out_acl": None}
    summary = eos_acl.attachments(eos_acl.parse_ipv4_summary(
        read("eos_acl_ipv4_summary_veos_ma_before.json")))
    assert summary["Ethernet1"]["in_acl"] == "CONVERG_ACL_V4"
    merged = result("eos_acl_result_veos_ma2_merged.json")
    assert merged["before"] == merged["after"] == result(
        "eos_acl_result_veos_ma1_gathered.json")["gathered"]
    after = eos_acl.attachments_from_blocks(interface_blocks.parse_eos_blocks(
        read("eos_interfaces_section_veos_ma_after.txt")))
    assert after["ipv6"]["Ethernet1"]["out_acl"] == "CONVERG_ACL_SAME"   # merged: PROVEN


# EOS attachments -------------------------------------------------------

def test_the_vEOS_summary_interface_entries_carry_no_vrf_and_warnings_are_kept():
    parsed = eos_acl.parse_ipv4_summary(read("eos_acl_ipv4_summary_veos_pe9.json"))
    assert json_shape(parsed["CONVERG_ACL_V4"]["configured_in"]) == json_shape((("Ethernet1", None),))
    assert parsed["CONVERG_ACL_V4"]["hardware_partial"] is True
    assert parsed["CONVERG_ACL_V4"]["raw_warnings"][0].startswith(
        "Warning: ACL CONVERG_ACL_V4 contains rules not supported in data-plane.")
    assert json_shape(parsed["CONVERG_ACL_SAME"]["raw_warnings"]) == json_shape(())
    points = eos_acl.attachments(parsed)
    assert json_shape(points["Ethernet1"]) == json_shape({
        "kind": "interface", "name": "Ethernet1", "in_acl": "CONVERG_ACL_V4",
        "in_active": "active", "out_acl": "CONVERG_ACL_SAME", "out_active": "active",
        "raw_warnings": parsed["CONVERG_ACL_V4"]["raw_warnings"]})
    assert json_shape(points["control-plane vrf default"]["in_acl"]) == json_shape(CONTROL)


def test_the_three_read_join_on_p_e9():
    summary = eos_acl.parse_ipv4_summary(read("eos_acl_ipv4_summary_veos_pe9.json"))
    lists = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_veos_pe9.json"))
    slots = eos_acl.attachments_from_blocks(interface_blocks.parse_eos_blocks(
        read("eos_interfaces_section_veos_pe9.txt")))
    records = eos_acl.attachment_records(summary, lists, slots["ipv4"])
    assert records["Ethernet1"]["in_acl"] == "CONVERG_ACL_V4"
    assert (records["Ethernet1"]["in_active"], records["Ethernet1"]["in_defined"]) == (
        "active", True)
    assert records["Ethernet2"] == {"kind": "interface", "name": "Ethernet2", "raw_warnings": (),
                                    "in_acl": None, "out_acl": None, "in_active": None,
                                    "out_active": None}
    assert records["control-plane vrf default"]["in_defined"] is True


def test_an_undefined_bound_list_appears_only_in_the_interface_block():
    # P-E9u: Ethernet2 binds CONVERG_ACL_UNDEFINED in and CONVERG_ACL_UNDEF6 out.
    summary = eos_acl.parse_ipv4_summary(read("eos_acl_ipv4_summary_veos_pe9u.json"))
    interim = eos_acl.attachments(summary)
    assert "Ethernet2" not in interim          # the summary cannot see it: absent, not None
    slots = eos_acl.attachments_from_blocks(interface_blocks.parse_eos_blocks(
        read("eos_interfaces_section_veos_pe9u.txt")))
    lists = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_veos_pe9u.json"))
    record = eos_acl.attachment_records(summary, lists, slots["ipv4"])["Ethernet2"]
    assert (record["in_acl"], record["in_active"], record["in_defined"]) == (
        "CONVERG_ACL_UNDEFINED", None, False)
    summary6 = eos_acl.parse_ipv6_summary(read("eos_acl_ipv6_summary_veos_pe9u.json"))
    lists6 = eos_acl.parse_ipv6_lists(read("eos_acl_ipv6_veos_pe9u.json"))
    record6 = eos_acl.attachment_records(summary6, lists6, slots["ipv6"])["Ethernet2"]
    assert (record6["out_acl"], record6["out_active"], record6["out_defined"]) == (
        "CONVERG_ACL_UNDEF6", None, False)


def test_the_join_refuses_a_summary_binding_the_block_read_does_not_show():
    summary = eos_acl.parse_ipv4_summary(read("eos_acl_ipv4_summary_veos_pe9.json"))
    lists = eos_acl.parse_ipv4_lists(read("eos_acl_ipv4_veos_pe9.json"))
    slots = eos_acl.attachments_from_blocks(interface_blocks.parse_eos_blocks(
        read("eos_interfaces_section_veos_base.txt")))
    with pytest.raises(PackError, match="the summary binds CONVERG_ACL_V4 in on Ethernet1"):
        eos_acl.attachment_records(summary, lists, slots["ipv4"])


def test_a_layer_2_port_attachment_reads():
    points = eos_acl.attachments(eos_acl.parse_ipv4_summary(
        read("eos_acl_ipv4_summary_veos_pe9s.json")))
    assert points["Ethernet2"]["in_active"] == "active"


def test_the_vxlan_block_reads():
    blocks = interface_blocks.parse_eos_blocks(read("eos_interfaces_section_veos_vxlan.txt"))
    assert blocks["Vxlan1"] == interface_blocks.empty_record()
    assert blocks["Ethernet2"] == interface_blocks.empty_record()


@pytest.mark.parametrize(("text", "reason"), [
    ("interface Ethernet1\n   ip access-group A sideways\n", "unreadable attachment line"),
    ("interface Ethernet1\n   ip access-group A in\n   ip access-group B in\n",
     "duplicate projected field"),
])
def test_eos_attachment_hostile_blocks_refuse_the_read(text, reason):
    parsed = interface_blocks.parse_eos_blocks(text)
    assert parsed.unreadable
    assert reason in parsed.unreadable[0].text
    assert parsed.unreadable[0].fields <= interface_blocks.FIELDS
