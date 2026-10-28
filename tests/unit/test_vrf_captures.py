"""The VRF parsers re-run byte for byte on the 2026-09-28 lab captures.

Every file under `fixtures/vrf-captures-2026-09-28/` and
`fixtures/veos-vxlan-2026-09-28/` is real device output or a real module result,
copied unedited (CAPTURE-NOTES.md, "VRF captures, 2026-09-28"). ios-01 is a c8000v
on IOS XE 17.06.05, eos-01 is cEOS 4.32.0F, the Vxlan probe is vEOS-lab 4.36.1F.
Inputs named SYNTHETIC are one named edit of a capture, never device output.
"""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_vrf,
    ios_vrf,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
VRF = FIXTURES / "vrf-captures-2026-09-28"
VXLAN = FIXTURES / "veos-vxlan-2026-09-28"
FAMILIES = {"ipv4 unicast", "ipv6 unicast", "ipv4 multicast", "ipv6 multicast"}

# The declared read each committed capture is, by the command in its file name.
PARSERS = {
    "-vrf-detail": ios_vrf.parse_detail,
    "-vrf-detail-CV_A": ios_vrf.parse_detail,
    "-vrf-detail-cv-a": ios_vrf.parse_detail,
    "-vrf-detail-cv-c": ios_vrf.parse_detail,
    "-show-ip-vrf-interfaces": ios_vrf.parse_interfaces,
    "-show-ip-route-vrf-cv-a-connected": ios_vrf.parse_connected,
    "-show-ipv6-route-vrf-cv-a-connected": ios_vrf.parse_connected6,
    "-show-ip-interface": ios_vrf.parse_ip_interface,
    "-show-ipv6-interface": ios_vrf.parse_ipv6_interface,
    "-show-vrf-json": eos_vrf.parse_table,
    "-show-ip-interface-json": eos_vrf.parse_interfaces,
    "-show-ip-route-vrf-cv-a-connected-json": eos_vrf.parse_connected,
    "-show-ip-route-vrf-all-connected-json": eos_vrf.parse_connected,
    "-show-ipv6-route-vrf-cv-a-connected-json": eos_vrf.parse_connected6,
    # The wide configuration forms: VRF definition blocks verbatim, other blocks dropped.
    "-show-running-config-vrf-cv-a": ios_vrf.parse_config,
    "-show-running-config-vrf": ios_vrf.parse_config,
    "-show-running-config-section-vrf": eos_vrf.parse_config,
}
# Captures that are not a parser's read: text reads that certify interface abbreviations,
# module results and the configuration transcript.
NOT_PARSED = ("-show-ip-interface-brief", "LE1-02-show-vrf.txt", ".result.json", "config-log.txt")


def capture(name: str) -> str:
    return (VRF / name).read_bytes().decode("utf-8")


def parser_of(name: str):
    stem = name.rsplit(".", 1)[0]
    matches = [parser for suffix, parser in PARSERS.items() if stem.endswith(suffix)]
    assert len(matches) == 1, name
    return matches[0]


def declared_captures():
    return sorted(path.name for path in VRF.iterdir()
                  if not any(marker in path.name for marker in NOT_PARSED))


@pytest.mark.parametrize("name", declared_captures())
def test_every_committed_capture_of_a_declared_read_parses(name):
    assert parser_of(name)(capture(name))


def test_every_committed_capture_is_parsed_or_named_as_not_a_read():
    names = {path.name for path in VRF.iterdir()}
    parsed = set(declared_captures())
    assert len(parsed) >= 35
    assert names - parsed == {n for n in names if any(m in n for m in NOT_PARSED)}


def result(name: str) -> dict:
    return json.loads(capture(name))


# show vrf detail on 17.06


def test_the_management_vrf_is_an_ordinary_vrf_and_default_is_never_listed():
    parsed = ios_vrf.parse_detail(capture("ios-pre__ios__005__LI0-02-show-vrf-detail.txt"))
    assert list(parsed["vrfs"]) == ["clab-mgmt"]
    assert parsed["vrfs"]["clab-mgmt"]["description"] == \
        ios_vrf.f.description_digest("Containerlab management VRF (DO NOT DELETE)")
    assert parsed["interfaces"] == {"GigabitEthernet1": "clab-mgmt"}


@pytest.mark.parametrize("name", [n for n in declared_captures()
                                  if parser_of(n) is ios_vrf.parse_detail])
def test_17_06_prints_all_four_families_of_every_vrf(name):
    parsed = ios_vrf.parse_detail(capture(name))
    assert all(set(families) == FAMILIES for families in parsed["address_families"].values())
    active = [family for families in parsed["address_families"].values()
              for family in families.values() if family["active"]]
    assert all(family["import_form"] in ios_vrf.IMPORT_FORMS for family in active)


def test_active_reads_from_the_family_lines():
    both = ios_vrf.parse_detail(capture("LI1__ios__036__LI1-extra-01-show-vrf-detail-cv-c.txt"))
    assert {k for k, v in both["address_families"]["CV_C"].items() if v["active"]} == {
        "ipv4 unicast", "ipv6 unicast"}
    one = ios_vrf.parse_detail(capture("LI5__ios__002__LI5-a-vrf-detail-CV_A.txt"))
    assert {k for k, v in one["address_families"]["CV_A"].items() if v["active"]} == {
        "ipv4 unicast"}
    none = ios_vrf.parse_detail(capture("LI4__ios__004__LI4-a-02-show-vrf-detail.txt"))
    assert not any(v["active"] for v in none["address_families"]["CV_B"].values())
    assert none["vrfs"]["CV_B"]["interfaces"] == ("Loopback102",)


def test_one_import_route_map_slot_per_family():
    # LI5: `import map CV_MAP` then `import ipv4 unicast map CV_MAP2`; the device kept
    # only the later one, in the read and in the configuration.
    before = ios_vrf.parse_detail(capture("LI5__ios__003__LI5-b-00-show-vrf-detail-cv-a.txt"))
    record = before["address_families"]["CV_A"]["ipv4 unicast"]
    assert record["import_ipv4_unicast"] is None and record["import_form"] == "none"
    after = ios_vrf.parse_detail(capture("LI5__ios__006__LI5-c-00-show-vrf-detail-cv-a.txt"))
    record = after["address_families"]["CV_A"]["ipv4 unicast"]
    assert record["import_ipv4_unicast"] == {"map": "CV_MAP2", "limit_or_prefix": 1000}
    assert record["import_form"] == "for_family"
    assert "import_map" not in record and "import_from_global" not in record
    assert after["address_families"]["CV_A"]["ipv6 unicast"]["import_ipv6_unicast"] is None
    config = capture("LI5__ios__007__LI5-c-01-show-running-config-vrf-cv-a.txt")
    assert "  import ipv4 unicast map CV_MAP2\n" in config and "import map" not in config


def test_the_task_side_folds_both_spellings_into_the_same_value():
    parsed = ios_vrf.parse_detail(capture("LI5__ios__006__LI5-c-00-show-vrf-detail-cv-a.txt"))
    device = parsed["address_families"]["CV_A"]["ipv4 unicast"]["import_ipv4_unicast"]
    intent = f.ipv4_unicast_import({"ipv4": {"unicast": {"map": "CV_MAP2"}}})
    assert intent == {"map": "CV_MAP2"}
    assert all(device[key] == value for key, value in intent.items())
    assert f.ipv4_unicast_import({"map": "CV_MAP2"}) == intent
    with pytest.raises(f.ImportSlotConflict, match="IOS keeps one import route-map per "
                                                  "address family; the task names CV_MAP "
                                                  "and CV_MAP2"):
        f.ipv4_unicast_import({"map": "CV_MAP", "ipv4": {"unicast": {"map": "CV_MAP2"}}})


def test_vrf_level_route_targets_are_inherited_only_where_a_family_has_none():
    # LI6: `route-target export 65000:1` at the VRF level shows under ipv6 unicast (no
    # own RTs), not under ipv4 unicast (own RTs); the configuration prints it once.
    parsed = ios_vrf.parse_detail(capture("LI6__ios__002__LI6-00-show-vrf-detail-cv-a.txt"))
    families = parsed["address_families"]["CV_A"]
    assert families["ipv4 unicast"]["rt_export"] == ("65001:101",)
    assert families["ipv6 unicast"]["rt_export"] == ("65000:1",)
    assert families["ipv6 unicast"]["rt_import"] == ()
    assert "rt_export_configured" not in families["ipv4 unicast"]
    # Import: an active family with no import RT proves no VRF-level import RT.
    # Export: every active family prints one, so this read cannot tell; absent.
    assert ios_vrf.vrf_level_route_targets(parsed, "CV_A") == {"rt_import": frozenset()}
    config = capture("LI6__ios__003__LI6-01-show-running-config-vrf-cv-a.txt")
    assert config.count("route-target export 65000:1") == 1
    assert "\n route-target export 65000:1\n" in config


def test_v1_replaced_left_the_expressed_export_rt_in_no_family():
    run = result("LI8-0__ios_vrf_address_family-replaced-CV_A.result.json")
    assert run["changed"] is True and run["commands"][2:] == [
        "route-target export 65001:101", "no route-target export 65001:101",
        "no route-target import 65001:102"]
    parsed = ios_vrf.parse_detail(capture(
        "LI8-0__ios__004__ios_vrf_address_family-replaced-CV_A-iread-02-show-vrf-detail.txt"))
    families = parsed["address_families"]["CV_A"]
    # Effective sets: only the inherited VRF-level RT is left in either family.
    assert families["ipv4 unicast"]["rt_export"] == ("65000:1",)
    assert all("65001:101" not in family["rt_export"] for family in families.values())
    assert families["ipv4 unicast"]["rt_import"] == ()


def test_v2_global_merged_sent_nothing_and_the_import_half_is_proven_empty():
    run = result("LI8-1__ios_vrf_global-merged-both-rt.result.json")
    assert run["changed"] is True and run["commands"] == ["vrf definition CV_A"]
    parsed = ios_vrf.parse_detail(capture(
        "LI8-1__ios__004__ios_vrf_global-merged-both-rt-iread-02-show-vrf-detail.txt"))
    level = ios_vrf.vrf_level_route_targets(parsed, "CV_A")
    assert level == {"rt_import": frozenset()}
    assert "65001:198" not in level["rt_import"]
    # The export half stays unknown: 65000:1 is inherited into both families.
    assert "rt_export" not in level
    config = capture(
        "LI8-1__ios__008__ios_vrf_global-merged-both-rt-iread-06-show-running-config-vrf.txt")
    assert "65001:198" not in config


def test_v3_bare_ipv6_multicast_sent_nothing_and_the_family_is_not_active():
    run = result("LI8-2__ios_vrf_address_family-merged-bare-ipv6-multicast.result.json")
    assert run["changed"] is False and run["commands"] == []
    parsed = ios_vrf.parse_detail(capture("LI8-2__ios__004__ios_vrf_address_family-merged-"
                                          "bare-ipv6-multicast-iread-02-show-vrf-detail.txt"))
    assert parsed["address_families"]["CV_A"]["ipv6 multicast"]["active"] is False


def test_v4_deleted_failed_and_the_family_is_still_active():
    run = result("LI8-3__ios_vrf_address_family-deleted-CV_B.result.json")
    assert run["failed"] is True and "no no address-family ipv4 unicast" in run["msg"]
    parsed = ios_vrf.parse_detail(capture(
        "LI8-3__ios__004__ios_vrf_address_family-deleted-CV_B-iread-02-show-vrf-detail.txt"))
    assert parsed["address_families"]["CV_B"]["ipv4 unicast"]["active"] is True


@pytest.mark.parametrize("name", ["LI7del__ios__006__LI7del-r001-1-show-vrf-detail.txt",
                                  "LI7del__ios__014__LI7del-r005-1-show-vrf-detail.txt"])
def test_being_deleted_on_the_vrf_line_and_the_family_line(name):
    raw = capture(name)
    assert raw.endswith("\n* Being deleted\n")
    parsed = ios_vrf.parse_detail(raw)
    assert parsed["vrfs"]["CV_B"]["being_deleted"] is True
    assert parsed["address_families"]["CV_B"]["ipv4 unicast"]["being_deleted"] is True
    assert not parsed["vrfs"]["CV_A"]["being_deleted"]
    # SYNTHETIC: the capture without its footer.
    with pytest.raises(PackError, match="footer is missing"):
        ios_vrf.parse_detail(raw.replace("* Being deleted\n", ""))


def test_before_and_after_the_delete():
    before = ios_vrf.parse_detail(capture("LI7del__ios__002__LI7del-before-vrf-detail.txt"))
    assert not before["vrfs"]["CV_B"]["being_deleted"]
    after = ios_vrf.parse_detail(capture("LI7del__ios__064__LI7del-r030-1-show-vrf-detail.txt"))
    assert "CV_B" not in after["vrfs"]


# show ip vrf interfaces, show ip interface, show ipv6 interface


def test_vasileft1_is_accepted_into_a_vrf_and_printed_as_vl1():
    members = ios_vrf.parse_interfaces(capture("LI10__ios__002__LI10-00-show-ip-vrf-interfaces.txt"))
    assert members["vasileft1"] == {"vrf": "CV_A", "ipv4_address": None, "has_ipv4": False,
                                    "protocol": "down"}
    assert members["GigabitEthernet1"]["vrf"] == "clab-mgmt"
    brief = capture("LI10__ios__003__LI10-01-show-ip-interface-brief.txt")
    assert "vasileft1              unassigned" in brief
    reverted = ios_vrf.parse_interfaces(
        capture("LI10__ios__006__LI10-reverted-01-show-ip-vrf-interfaces.txt"))
    assert "vasileft1" not in reverted


def test_the_membership_list_omits_a_member_of_a_vrf_with_no_ipv4_family():
    # One `LI4__` read set: Loopback102 in CV_B, which has no address family.
    detail = ios_vrf.parse_detail(capture("LI4__ios__004__LI4-a-02-show-vrf-detail.txt"))
    assert detail["interfaces"]["Loopback102"] == "CV_B"
    listed = ios_vrf.parse_interfaces(capture("LI4__ios__006__LI4-a-04-show-ip-vrf-interfaces.txt"))
    assert "Loopback102" not in listed
    ip = ios_vrf.parse_ip_interface(capture("LI4__ios__018__LI4-a-16-show-ip-interface.txt"))
    assert ip["Loopback102"]["ipv4_source"] == "disabled"
    assert ip["Loopback102"]["has_ipv4"] is False and ip["Loopback102"]["vrf"] is None
    brief = capture("LI4__ios__015__LI4-a-13-show-ip-interface-brief.txt")
    assert "Loopback102            unassigned" in brief


def test_show_ip_interface_names_the_vrf_of_members_only():
    ip = ios_vrf.parse_ip_interface(capture("LI4__ios__018__LI4-a-16-show-ip-interface.txt"))
    assert ip["GigabitEthernet1"]["vrf"] == "clab-mgmt"
    assert ip["Loopback101"]["vrf"] == "CV_A" and ip["Loopback101"]["ipv4"] == "10.201.1.1/24"
    assert ip["Loopback0"]["vrf"] is None and ip["GigabitEthernet2"]["vrf"] is None


def test_show_ipv6_interface_lists_only_interfaces_with_ipv6():
    six = ios_vrf.parse_ipv6_interface(capture("LI4__ios__019__LI4-a-17-show-ipv6-interface.txt"))
    assert list(six) == ["GigabitEthernet1"]
    assert six["GigabitEthernet1"]["vrf"] == "clab-mgmt" and six["GigabitEthernet1"]["has_ipv6"]


# IOS connected reads


def test_ios_connected_table_present_empty_and_missing():
    present = ios_vrf.parse_connected(
        capture("LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt"))
    assert present["routes"] == {
        "10.201.1.0/24": {"code": "C", "type": "connected", "interface": "Loopback101"},
        "10.201.1.1/32": {"code": "L", "type": "local", "interface": "Loopback101"}}
    first_second = ios_vrf.parse_connected(
        capture("LI1__ios__003__LI1-settle-t01-show-ip-route-vrf-cv-a-connected.txt"))
    assert "10.201.1.0/24" in first_second["routes"]
    down = ios_vrf.parse_connected(
        capture("LI3__ios__024__LI3-down-08-show-ip-route-vrf-cv-a-connected.txt"))
    assert down["table_exists"] is True and down["routes"] == {}
    missing = ios_vrf.parse_connected(
        capture("ios-pre__ios__011__LI0-08-show-ip-route-vrf-cv-a-connected.txt"))
    assert missing == {"vrf": "CV_A", "table_exists": False, "missing_form": "with_vrf",
                       "gateway": None, "routes": {}}


def test_ios_ipv6_connected_missing_and_empty():
    missing = ios_vrf.parse_connected6(
        capture("ios-pre__ios__014__LI0-11-show-ipv6-route-vrf-cv-a-connected.txt"))
    assert missing == {"vrf": "CV_A", "table_exists": False, "entries": None, "routes": {}}
    empty = ios_vrf.parse_connected6(
        capture("LI5__ios__004__LI5-b-01-show-ipv6-route-vrf-cv-a-connected.txt"))
    # The count is the whole table; the connected filter printed no route.
    assert empty == {"vrf": "CV_A", "table_exists": True, "entries": 1, "routes": {}}
    # SYNTHETIC: text after the missing-table line.
    with pytest.raises(PackError, match="text after the missing-table line"):
        ios_vrf.parse_connected6("% IPv6 routing table CV_A does not exist\nC  x\n")


# EOS


def test_eos_vrf_table_state_routing_and_rd():
    pre = eos_vrf.parse_table(capture("eos-pre__eos__004__LE0-01-show-vrf-json.txt"))
    assert list(pre["vrfs"]) == ["default"]
    created = eos_vrf.parse_table(capture("LE1__eos__003__LE1-vrf-r000-1-show-vrf-json.txt"))
    assert created["vrfs"]["CV_A"]["state"] == "up"
    assert eos_vrf.routing_ipv4(created["vrfs"]["CV_A"]) == "no routing"
    routed = eos_vrf.parse_table(capture("LE2__eos__059__LE2-01-show-vrf-json.txt"))
    assert eos_vrf.routing_ipv4(routed["vrfs"]["CV_A"]) == "routing"
    assert routed["vrfs"]["CV_A"]["rd"] is None
    with_rd = eos_vrf.parse_table(capture("LE3__eos__003__LE3-01-show-vrf-json.txt"))
    assert with_rd["vrfs"]["CV_A"]["rd"] == "65002:101"
    assert with_rd["interfaces"]["Loopback101"] == "CV_A"
    assert with_rd["interfaces"]["Management0"] == "default"


def test_v7_name_only_merged_sent_nothing_and_the_vrf_is_absent():
    run = result("LE6__eos_vrf_global-merged-CV_C.result.json")
    assert run["changed"] is False and run["commands"] == []
    parsed = eos_vrf.parse_table(capture("LE6__eos__002__LE6-00-show-vrf-json.txt"))
    assert set(parsed["vrfs"]) == {"CV_A", "CV_B", "default"}


def test_eos_description_prints_only_in_the_configuration():
    config = capture("LE2__eos__062__LE2-04-show-running-config-section-vrf.txt")
    assert "description converg vrf lane" in config
    assert "description" not in capture("LE2__eos__059__LE2-01-show-vrf-json.txt")


def test_eos_ip_interface_carries_the_vrf_of_every_interface():
    records = eos_vrf.parse_interfaces(capture("LE1__eos__072__LE1-14-show-ip-interface-json.txt"))
    assert records["Loopback101"]["vrf"] == "CV_A"
    assert records["Loopback101"]["ipv4"] == "10.202.1.1/24"
    assert records["Ethernet1"]["vrf"] == "default"


def test_eos_connected_route_is_listed_while_routing_is_disabled():
    off = eos_vrf.parse_connected(
        capture("LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt"))["CV_A"]
    assert off["table_exists"] and off["routing_disabled"] is True
    assert off["routes"]["10.202.1.0/24"]["interface"] == "Loopback101"
    first_second = eos_vrf.parse_connected(
        capture("LE1__eos__045__LE1-settle-t01-show-ip-route-vrf-cv-a-connected-json.txt"))
    assert "10.202.1.0/24" in first_second["CV_A"]["routes"]
    on = eos_vrf.parse_connected(
        capture("LE2__eos__064__LE2-06-show-ip-route-vrf-cv-a-connected-json.txt"))["CV_A"]
    assert on["routing_disabled"] is False
    down = eos_vrf.parse_connected(
        capture("LE4__eos__022__LE4-down-06-show-ip-route-vrf-cv-a-connected-json.txt"))
    assert down["CV_A"]["routes"] == {}
    every = eos_vrf.parse_connected(
        capture("LE1__eos__067__LE1-09-show-ip-route-vrf-all-connected-json.txt"))
    assert {"default", "CV_A"} <= set(every)


def test_eos_missing_tables_are_the_refuting_value():
    missing = eos_vrf.parse_connected(
        capture("eos-pre__eos__009__LE0-06-show-ip-route-vrf-cv-a-connected-json.txt"))
    assert missing == {"CV_A": {"table_exists": False, "routing_disabled": None,
                                "all_programmed_hardware": None, "all_programmed_kernel": None,
                                "routes": {}}}
    missing6 = eos_vrf.parse_connected6(
        capture("eos-pre__eos__018__LE0-15-show-ipv6-route-vrf-cv-a-connected-json.txt"))
    assert missing6["CV_A"]["table_exists"] is False
    empty6 = eos_vrf.parse_connected6(
        capture("LE1__eos__073__LE1-15-show-ipv6-route-vrf-cv-a-connected-json.txt"))
    assert empty6["CV_A"]["table_exists"] and empty6["CV_A"]["routes"] == {}


@pytest.mark.parametrize(("raw", "reason"), [
    # SYNTHETIC: each is one edit of the eos-pre missing-table capture.
    ('{"errors": ["IP Routing table for VRF CV_A does not exist."]}', None),
    ('{"errors": ["IP Routing table for VRF CV_A is busy."]}', "returned the error"),
    ('{"errors": ["IP Routing table for VRF CV_A does not exist.", "x"]}', "returned errors"),
    ('{"errors": [], "vrfs": {}}', "returned errors"),
    ('{"errors": "IP Routing table for VRF CV_A does not exist."}', "wrong type"),
])
def test_eos_error_payloads_other_than_the_missing_table_are_refused(raw, reason):
    if reason is None:
        assert eos_vrf.parse_connected(raw)["CV_A"]["table_exists"] is False
        with pytest.raises(PackError, match="returned the error"):
            eos_vrf.parse_connected6(raw)
        return
    with pytest.raises(PackError, match=reason):
        eos_vrf.parse_connected(raw)


def test_eos_connected_reads_refuse_a_prefix_of_the_other_family():
    # SYNTHETIC: the `LE1__` capture with its IPv4 route read as the IPv6 table.
    raw = capture("LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt")
    with pytest.raises(PackError, match="is not an IPv6 prefix"):
        eos_vrf.parse_connected6(raw)


# The Vxlan capture, vEOS-lab 4.36.1F


def test_a_vni_bound_vrf_lists_its_dynamic_vlan_and_never_vxlan1():
    table = eos_vrf.parse_table((VXLAN / "applied" / "show-vrf.json").read_text())
    assert table["vrfs"]["CV_V"]["interfaces"] == ("Vlan4097",)
    assert table["interfaces"]["Management1"] == "default"
    records = eos_vrf.parse_interfaces((VXLAN / "applied" / "show-ip-interface.json").read_text())
    assert records["Vlan4097"]["vrf"] == "CV_V" and records["Vlan4097"]["ipv4"] is None
    assert "Vxlan1" not in records
    assert (VXLAN / "pre" / "show-interfaces-vxlan1.json").read_text() == \
        "% Interface does not exist\n"


# The unknown interface type: a part, never a refused read


def test_an_unknown_type_in_a_vrf_member_list_names_the_vrf_and_its_field():
    # SYNTHETIC: the `LI1__` capture with member `Lo101` renamed to an undeclared type.
    raw = capture("LI1__ios__018__LI1-02-show-vrf-detail.txt").replace("    Lo101 ", "    Nve1  ")
    parsed = ios_vrf.parse_detail(raw)
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == ("CV_A", frozenset({"interfaces"}),
                                                    "uncertified_name")
    assert part.text == "Nve1" and part.closes == f.UNKNOWN_TYPE_CLOSES
    assert "interfaces" not in parsed["vrfs"]["CV_A"]
    assert parsed["vrfs"]["CV_A"]["rd"] == "65001:101"
    assert parsed["vrfs"]["clab-mgmt"]["interfaces"] == ("GigabitEthernet1",)
    assert "Nve1" not in parsed["interfaces"]


def test_an_unknown_type_as_the_subject_key_leaves_the_whole_record_unread():
    # SYNTHETIC: the vEOS capture with the dynamic VLAN renamed to an undeclared type.
    raw = (VXLAN / "applied" / "show-ip-interface.json").read_text().replace("Vlan4097", "Nve1")
    parsed = eos_vrf.parse_interfaces(raw)
    assert [(p.key, p.fields) for p in parsed.unreadable] == [("Nve1", None)]
    assert "Nve1" not in parsed and parsed["Management1"]["vrf"] == "default"
    table = (VXLAN / "applied" / "show-vrf.json").read_text().replace("Vlan4097", "Nve1")
    parsed = eos_vrf.parse_table(table)
    assert [(p.key, p.fields) for p in parsed.unreadable] == [
        ("CV_V", frozenset({"interfaces", "interfaces_v4", "interfaces_v6"}))]
    assert not {"interfaces", "interfaces_v4", "interfaces_v6"} & set(parsed["vrfs"]["CV_V"])
    assert parsed["vrfs"]["CV_V"]["state"] == "up" and "Nve1" not in parsed["interfaces"]


def test_an_unknown_type_on_a_route_names_the_prefix():
    # SYNTHETIC: the `LI1__` connected capture with the via interface renamed.
    raw = capture("LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt").replace(
        "Loopback101", "Nve101")
    parsed = ios_vrf.parse_connected(raw)
    assert {(p.key, p.fields) for p in parsed.unreadable} == {
        ("10.201.1.0/24", frozenset({"interface"})), ("10.201.1.1/32", frozenset({"interface"}))}
    assert parsed["routes"]["10.201.1.0/24"] == {"code": "C", "type": "connected"}


def test_a_malformed_name_of_a_known_type_stays_a_plain_refusal():
    # SYNTHETIC: a leading zero, which the device never prints.
    raw = capture("LI1__ios__018__LI1-02-show-vrf-detail.txt").replace("    Lo101 ", "    Lo0101")
    with pytest.raises(PackError, match="invalid Loopback number") as caught:
        ios_vrf.parse_detail(raw)
    assert not isinstance(caught.value, f.UnknownInterfacePart)
