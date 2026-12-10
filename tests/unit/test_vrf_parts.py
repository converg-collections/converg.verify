"""VRF reads return parts, not refusals, for a value outside the certified tables.

Each test runs one hostile input that used to refuse the whole read. Most are one
named edit of a committed capture (`fixtures/vrf-captures-2026-09-28/`, c8000v IOS
XE 17.06.05 and cEOS 4.32.0F; `fixtures/veos-vxlan-2026-09-28/`, vEOS-lab
4.36.1F); the rest are built in the test. Every input named SYNTHETIC is never
device output. Each part is also run through `contract.Read`, whose normaliser
refuses a part keyed outside the read's key domain, and structural breaks are
shown to stay whole-read refusals.
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_vrf,
    ios_vrf,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
VRF = FIXTURES / "vrf-captures-2026-09-28"
VXLAN = FIXTURES / "veos-vxlan-2026-09-28"

DETAIL = "LI4__ios__004__LI4-a-02-show-vrf-detail.txt"
MEMBERS = "LI4__ios__006__LI4-a-04-show-ip-vrf-interfaces.txt"
IP_INTERFACE = "LI4__ios__018__LI4-a-16-show-ip-interface.txt"
IPV6_INTERFACE = "LI4__ios__019__LI4-a-17-show-ipv6-interface.txt"
IMPORT_FAMILY = "LI5__ios__006__LI5-c-00-show-vrf-detail-cv-a.txt"
EOS_TABLE = "LE1__eos__059__LE1-01-show-vrf-json.txt"
EOS_INTERFACES = "LE1__eos__072__LE1-14-show-ip-interface-json.txt"
EOS_ROUTES = "LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt"


def capture(name: str) -> str:
    return (VRF / name).read_bytes().decode("utf-8")


def declared(module, read_id: str) -> c.Read:
    """The read as a declaration will register it: parser and key domain."""
    return c.Read(read_id, c.Cell(), "probe", module.PARSERS[read_id], False,
                  key_domain=module.KEY_DOMAINS[read_id], enumerates=True)


def parts(module, read_id: str, raw: str) -> tuple[c.ParseResult, list]:
    """Parse through the normaliser, so every part must be keyed in the read's domain."""
    result = declared(module, read_id).parse(raw)
    return result, [(p.key, p.fields, p.reason) for p in result.unreadable]


def test_every_vrf_read_declares_a_parser_and_a_key_domain():
    assert set(ios_vrf.PARSERS) == set(ios_vrf.KEY_DOMAINS) == {
        f.DETAIL_READ, f.INTERFACES_READ, f.CONNECTED_READ, f.CONNECTED6_READ,
        f.IP_INTERFACE_READ, f.IP_INTERFACE6_READ, f.CONFIG_READ, f.IPV6_CONFIG_READ}
    assert set(eos_vrf.PARSERS) == set(eos_vrf.KEY_DOMAINS) == {
        f.TABLE_READ, f.INTERFACES_READ, f.CONNECTED_READ, f.CONNECTED6_READ, f.CONFIG_READ}


@pytest.mark.parametrize(("domain", "good", "bad"), [
    (f.vrf_key, ["CV_A", "clab-mgmt", "default"], ["", "CV A", " CV_A", None, 7]),
    (f.interface_key, ["Loopback101", "Lo101", "Nve1", "vasileft110", "Gi0/0/0.110"],
     ["", "Nve 1", "Loopback", "101", None]),
    (f.prefix_key, ["10.201.1.0/24", "2001:db8::/64"],
     ["10.201.1.1/24", "10.201.1.0", "2001:DB8::/64", "", None]),
])
def test_the_key_domains_admit_printed_keys_and_refuse_malformed_ones(domain, good, bad):
    assert all(domain(key) for key in good)
    assert not any(domain(key) for key in bad)


def test_a_part_keyed_outside_the_domain_is_refused_by_the_normaliser():
    read = c.Read(f.DETAIL_READ, c.Cell(), "probe", lambda raw: c.ParseResult(
        {}, (f.part("CV A", ("interfaces",), f.UNCERTIFIED_NAME, "x", "y"),)), False,
        key_domain=f.vrf_key, enumerates=True)
    with pytest.raises(PackError, match="no key in the read domain"):
        read.parse("")


# show vrf detail


def test_a_member_of_an_unknown_type_is_a_part_on_its_vrf_and_the_rest_is_read():
    # SYNTHETIC: the membership capture with CV_B's member `Lo102` renamed to `Nve102`.
    raw = capture(DETAIL).replace("    Lo102 ", "    Nve102")
    result, found = parts(ios_vrf, f.DETAIL_READ, raw)
    assert found == [("CV_B", frozenset({"interfaces"}), "uncertified_name")]
    assert result.unreadable[0].text == "Nve102"
    assert "interfaces" not in result["vrfs"]["CV_B"]
    assert result["vrfs"]["CV_B"]["rd"] == "65001:102"
    assert result["vrfs"]["CV_A"]["interfaces"] == ("Loopback101",)
    assert result["interfaces"] == {"Loopback101": "CV_A", "GigabitEthernet1": "clab-mgmt"}
    assert set(result["address_families"]["CV_B"]) == {
        "ipv4 unicast", "ipv6 unicast", "ipv4 multicast", "ipv6 multicast"}


def test_a_known_member_beside_an_unknown_one_stays_in_the_member_map():
    # SYNTHETIC: `Nve1` added on CV_A's member line.
    raw = capture(DETAIL).replace("    Lo101 ", "    Lo101 Nve1")
    result, found = parts(ios_vrf, f.DETAIL_READ, raw)
    assert found == [("CV_A", frozenset({"interfaces"}), "uncertified_name")]
    assert result["interfaces"]["Loopback101"] == "CV_A"
    assert "interfaces" not in result["vrfs"]["CV_A"]


@pytest.mark.parametrize(("edit", "reason"), [
    # One printed name in two VRFs, known type or not, is still refused.
    (lambda raw: raw.replace("    Lo101 ", "    Nve1").replace("    Lo102 ", "    Nve1"),
     "interface Nve1 is also listed in VRF CV_A"),
    # A name that fails the shape rule is not a name of an unknown type.
    (lambda raw: raw.replace("    Lo101 ", "    Lo0101"), "invalid Loopback number"),
    # A cut output is refused as before.
    (lambda raw: raw[:raw.index("  Import VPN route-target communities")],
     "states no import route-target line"),
])
def test_structural_breaks_in_the_detail_read_stay_refusals(edit, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_detail(edit(capture(DETAIL)))


def test_a_member_list_of_unknown_names_only_is_still_a_listed_heading():
    # SYNTHETIC: CV_A's only member renamed; the heading lists one name, so it is not empty.
    raw = capture(DETAIL).replace("    Lo101 ", "    Nve1 ")
    result = ios_vrf.parse_detail(raw)
    assert "interfaces" not in result["vrfs"]["CV_A"]
    assert [p.key for p in result.unreadable] == ["CV_A"]


# The export route-map slot (one per family, mirroring the import slot)


def test_every_active_family_captured_has_an_empty_export_slot():
    for name in sorted(p.name for p in VRF.iterdir() if "vrf-detail" in p.name):
        parsed = ios_vrf.parse_detail(capture(name))
        for families in parsed["address_families"].values():
            for key, family in families.items():
                slot = ios_vrf.export_field(*key.split())
                assert family[slot] is None
                assert family["export_form"] == ("none" if family["active"] else None)
                assert not {"export_map", "export_to_global"} & set(family)


def _with_export(global_line: str, plain_line: str) -> str:
    return capture(IMPORT_FAMILY).replace("  No global export route-map", global_line, 1) \
        .replace("  No export route-map", plain_line, 1)


@pytest.mark.parametrize(("global_line", "plain_line", "value", "form"), [
    ("  Global export route-map for ipv4 unicast: CV_OUT (prefix limit: 1000)",
     "  No export route-map", {"map": "CV_OUT", "limit_or_prefix": 1000}, "for_family"),
    ("  Global export route-map for ipv4 unicast: CV_OUT", "  No export route-map",
     {"map": "CV_OUT", "limit_or_prefix": None}, "for_family"),
    ("  No global export route-map", "  Export route-map: CV_OUT",
     {"map": "CV_OUT", "limit_or_prefix": None}, "plain"),
])
def test_either_export_spelling_fills_the_one_slot(global_line, plain_line, value, form):
    # SYNTHETIC: the import slot capture with one export line naming a route-map.
    family = ios_vrf.parse_detail(_with_export(global_line, plain_line))[
        "address_families"]["CV_A"]["ipv4 unicast"]
    assert (family["export_ipv4_unicast"], family["export_form"]) == (value, form)
    assert form in ios_vrf.EXPORT_FORMS


def test_two_export_route_maps_in_one_family_are_a_part_not_a_guess():
    # SYNTHETIC: both export lines name a route-map. One slot is modelled; how 17.06
    # keeps two waits for the capture of both spellings on one family.
    raw = _with_export("  Global export route-map for ipv4 unicast: A (prefix limit: 1000)",
                       "  Export route-map: B")
    result, found = parts(ios_vrf, f.DETAIL_READ, raw)
    assert found == [("CV_A", frozenset({"export_ipv4_unicast"}), "unmodelled_kind")]
    assert result.unreadable[0].text == "Export route-map: B"
    assert "both export spellings" in result.unreadable[0].closes
    family = result["address_families"]["CV_A"]["ipv4 unicast"]
    assert not {"export_ipv4_unicast", "export_form"} & set(family)
    assert family["import_ipv4_unicast"] == {"map": "CV_MAP2", "limit_or_prefix": 1000}
    assert ios_vrf.af_unreadable(result.unreadable[0].fields, "ipv4", "unicast") == {
        "export", "export_form"}
    assert ios_vrf.af_unreadable(result.unreadable[0].fields, "ipv6", "unicast") == frozenset()


@pytest.mark.parametrize("extra", ["  Export route-map: B", "  No export route-map",
                                   "  No global export route-map",
                                   "  Global export route-map for ipv4 unicast: A"])
def test_a_repeated_export_line_is_refused(extra):
    raw = capture(IMPORT_FAMILY).replace("  No export route-map",
                                         "  No export route-map\n" + extra, 1)
    with pytest.raises(PackError, match="repeats the (global )?export route-map line"):
        ios_vrf.parse_detail(raw)


def test_the_task_side_folds_both_export_spellings_into_one_value():
    assert f.ipv4_unicast_export({"map": "A"}) == {"map": "A"}
    assert f.ipv4_unicast_export({"ipv4": {"unicast": {"map": "A", "prefix": 1000}}}) == {
        "map": "A", "limit_or_prefix": 1000}
    assert f.ipv4_unicast_export({"map": "A", "ipv4": {"unicast": {"map": "A"}}}) == {"map": "A"}
    assert f.ipv4_unicast_export(None) is None and f.ipv4_unicast_export({}) is None
    with pytest.raises(f.ExportSlotConflict,
                       match="one export route-map per address family; the task names A and B"):
        f.ipv4_unicast_export({"map": "A", "ipv4": {"unicast": {"map": "B"}}})
    assert issubclass(f.ExportSlotConflict, f.SlotConflict)
    assert issubclass(f.ImportSlotConflict, f.SlotConflict)


def test_the_vrf_af_record_places_each_slot_as_the_cells_one_field():
    parsed = ios_vrf.parse_detail(capture(IMPORT_FAMILY))
    record = ios_vrf.af_record(parsed, "CV_A", "ipv4", "unicast")
    assert record["import"] == {"map": "CV_MAP2", "limit_or_prefix": 1000}
    assert record["export"] is None and record["export_form"] == "none"
    assert not [key for key in record if key.startswith(("import_i", "export_e", "export_i"))]
    assert ios_vrf.af_record(parsed, "CV_A", "ipv6", "multicast")["import"] is None
    genie = ios_vrf.parse_detail((FIXTURES / "published_genie_ios_vrf_detail_1.txt").read_text())
    assert ios_vrf.af_record(genie, "Mgmt-intf", "ipv6", "unicast") is None
    with pytest.raises(KeyError):
        ios_vrf.af_record(parsed, "CV_Z", "ipv4", "unicast")


# show ip vrf interfaces


def test_a_membership_row_of_an_unknown_type_is_a_whole_record_part():
    # SYNTHETIC: the membership capture with `Lo101` renamed to `Nve101`.
    raw = capture(MEMBERS).replace("Lo101    ", "Nve101   ")
    result, found = parts(ios_vrf, f.INTERFACES_READ, raw)
    assert found == [("Nve101", None, "uncertified_name")]
    assert set(result) == {"GigabitEthernet1"}


def test_an_unknown_membership_protocol_word_is_a_part_on_that_field():
    # SYNTHETIC: Lo101's protocol column set to a word outside `up` and `down`.
    raw = capture(MEMBERS).replace("CV_A                             up",
                                   "CV_A                             testing")
    result, found = parts(ios_vrf, f.INTERFACES_READ, raw)
    assert found == [("Loopback101", frozenset({"protocol"}), "unknown_word")]
    assert result["Loopback101"] == {"vrf": "CV_A", "ipv4_address": "10.201.1.1",
                                     "has_ipv4": True}
    assert result["GigabitEthernet1"]["protocol"] == "up"


# show ip route vrf NAME connected and show ipv6 route vrf NAME connected


def test_an_ipv6_route_via_an_unknown_type_is_a_part_on_its_prefix():
    lines = ["IPv6 Routing Table - CV_A - 2 entries",
             "Codes: C - Connected, L - Local, S - Static, U - Per-user Static route",
             "C   2001:DB8:201:2::/64 [0/0]", "     via Nve102, directly connected",
             "L   2001:DB8:201:2::1/128 [0/0]", "     via Loopback102, receive"]
    raw = "".join(line + "\n" for line in lines)
    result, found = parts(ios_vrf, f.CONNECTED6_READ, raw)
    assert found == [("2001:db8:201:2::/64", frozenset({"interface"}), "uncertified_name")]
    assert result["routes"]["2001:db8:201:2::/64"] == {"code": "C", "type": "connected"}
    assert result["routes"]["2001:db8:201:2::1/128"]["interface"] == "Loopback102"


def test_an_ipv4_route_part_passes_the_normaliser():
    raw = capture("LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt").replace(
        "L        10.201.1.1/32 is directly connected, Loopback101",
        "L        10.201.1.1/32 is directly connected, Nve101")
    result, found = parts(ios_vrf, f.CONNECTED_READ, raw)
    assert found == [("10.201.1.1/32", frozenset({"interface"}), "uncertified_name")]
    assert result["routes"]["10.201.1.0/24"]["interface"] == "Loopback101"


# show ip interface and show ipv6 interface


def test_a_block_of_an_unknown_type_is_a_whole_record_part_keyed_by_its_printed_name():
    # SYNTHETIC: the membership capture's Loopback102 block header renamed to `NVI0`.
    raw = capture(IP_INTERFACE).replace("Loopback102 is up", "NVI0 is up")
    result, found = parts(ios_vrf, f.IP_INTERFACE_READ, raw)
    assert found == [("NVI0", None, "uncertified_name")]
    assert result.unreadable[0].text == "NVI0 is up, line protocol is up"
    assert "NVI0" not in result and result["Loopback101"]["vrf"] == "CV_A"
    assert len(result) == len(ios_vrf.parse_ip_interface(capture(IP_INTERFACE))) - 1


@pytest.mark.parametrize(("old", "new", "field"), [
    ("Loopback101 is up, line", "Loopback101 is testing, line", "status"),
    ("Loopback101 is up, line protocol is up",
     "Loopback101 is up, line protocol is up (looped)", "protocol"),
])
def test_an_unknown_header_word_is_a_part_on_that_field(old, new, field):
    # SYNTHETIC: one header word of the membership capture outside its vocabulary.
    result, found = parts(ios_vrf, f.IP_INTERFACE_READ, capture(IP_INTERFACE).replace(old, new))
    assert found == [("Loopback101", frozenset({field}), "unknown_word")]
    assert field not in result["Loopback101"]
    assert result["Loopback101"]["ipv4"] == "10.201.1.1/24"


def test_an_unnumbered_source_of_an_unknown_type_is_a_part_and_still_unnumbered():
    # SYNTHETIC: Loopback102's disabled line replaced by an unnumbered line.
    raw = capture(IP_INTERFACE).replace(
        "Loopback102 is up, line protocol is up\n  Internet protocol processing disabled",
        "Loopback102 is up, line protocol is up\n"
        "  Interface is unnumbered. Using address of Nve0 (10.0.0.1)")
    result, found = parts(ios_vrf, f.IP_INTERFACE_READ, raw)
    assert found == [("Loopback102", frozenset({"unnumbered_from"}), "uncertified_name")]
    assert result["Loopback102"]["ipv4_source"] == "unnumbered"
    assert "unnumbered_from" not in result["Loopback102"]


def test_a_known_type_in_a_short_form_header_is_still_refused():
    raw = capture(IP_INTERFACE).replace("Loopback102 is up", "Lo102 is up")
    with pytest.raises(PackError, match='header name \\(type str\\) is not in canonical form'):
        ios_vrf.parse_ip_interface(raw)


def test_ipv6_parts_on_the_header_and_on_each_kind_of_address_flag():
    raw = capture(IPV6_INTERFACE)
    # SYNTHETIC: the header renamed, then separately a global and a link-local flag added.
    result, found = parts(ios_vrf, f.IP_INTERFACE6_READ,
                          raw.replace("GigabitEthernet1 is up", "NVI1 is up"))
    assert found == [("NVI1", None, "uncertified_name")] and dict(result) == {}
    result, found = parts(ios_vrf, f.IP_INTERFACE6_READ, raw.replace(
        "2001:DB8::2, subnet is 2001:DB8::/64 ", "2001:DB8::2, subnet is 2001:DB8::/64 [OOD]"))
    assert found == [("GigabitEthernet1", frozenset({"ipv6", "has_ipv6", "ipv6_flags"}),
                      "unknown_word")]
    assert result["GigabitEthernet1"]["link_local"] == "fe80::e00:b8ff:fef6:8f00"
    assert not {"ipv6", "has_ipv6", "ipv6_flags"} & set(result["GigabitEthernet1"])
    result, found = parts(ios_vrf, f.IP_INTERFACE6_READ, raw.replace(
        "FE80::E00:B8FF:FEF6:8F00 ", "FE80::E00:B8FF:FEF6:8F00 [DUP]"))
    assert found == [("GigabitEthernet1", frozenset({"link_local_flags"}), "unknown_word")]
    assert result["GigabitEthernet1"]["ipv6"] == ("2001:db8::2/64",)


def test_an_unknown_flag_does_not_hide_a_cut_address_list():
    # SYNTHETIC: an unknown flag, then the list ends without its closing line.
    raw = capture(IPV6_INTERFACE).replace(
        "2001:DB8::2, subnet is 2001:DB8::/64 ", "2001:DB8::2, subnet is 2001:DB8::/64 [OOD]")
    cut = raw[:raw.index("  Joined group address(es):")]
    with pytest.raises(PackError, match="ends without 'Joined group address"):
        ios_vrf.parse_ipv6_interface(cut)


# The membership join: vrf.table is the membership read; the IPv4 reads cross-check it


def _values(**raws) -> tuple[dict, dict]:
    raw = {f.DETAIL_READ: capture(DETAIL), f.INTERFACES_READ: capture(MEMBERS),
           f.IP_INTERFACE_READ: capture(IP_INTERFACE)}
    raw.update({getattr(f, key): value for key, value in raws.items()})
    parsed = {read: ios_vrf.PARSERS[read](text) for read, text in raw.items()}
    return ({read: getattr(value, "value", value) for read, value in parsed.items()},
            {read: getattr(value, "unreadable", ()) for read, value in parsed.items()})


def test_the_membership_capture_joins_with_the_member_the_ipv4_read_omits():
    values, unreadable = _values()
    joined = ios_vrf.membership(values, unreadable)
    assert joined == {"members": {"Loopback101": "CV_A", "Loopback102": "CV_B",
                                  "GigabitEthernet1": "clab-mgmt"},
                      "undetermined": frozenset()}
    assert "Loopback102" not in values[f.INTERFACES_READ]


@pytest.mark.parametrize(("edits", "reason"), [
    # The IPv4 read puts a member in another VRF.
    ({"INTERFACES_READ": ("CV_A                             up",
                          "CV_B                             up")},
     "vrf.interfaces puts Loopback101 in VRF CV_B; vrf.table lists it in VRF CV_A"),
    # The IPv4 read lists an interface the membership read does not.
    ({"INTERFACES_READ": ("Gi1 ", "Gi2 ")},
     "vrf.interfaces puts GigabitEthernet2 in VRF clab-mgmt; vrf.table lists it in no VRF"),
    # A member the IPv4 read omits must print processing disabled.
    ({"IP_INTERFACE_READ": (("Loopback102 is up, line protocol is up\n"
                             "  Internet protocol processing disabled"),
                            ("Loopback102 is up, line protocol is up\n"
                             "  Internet address is 10.202.1.1/24"))},
     "vrf.table lists Loopback102 in VRF CV_B and vrf.interfaces omits it"),
    # The address read names a VRF the membership read does not hold for it.
    ({"IP_INTERFACE_READ": ('VPN Routing/Forwarding "CV_A"', 'VPN Routing/Forwarding "CV_C"')},
     "vrf.ip_interface puts Loopback101 in VRF CV_C"),
])
def test_a_disagreement_between_the_membership_reads_is_refused(edits, reason):
    values, unreadable = _values(**{
        read: capture({"INTERFACES_READ": MEMBERS, "IP_INTERFACE_READ": IP_INTERFACE}[read])
        .replace(*edit) for read, edit in edits.items()})
    with pytest.raises(ios_vrf.MembershipDisagreement, match=reason):
        ios_vrf.membership(values, unreadable)


def test_an_unread_member_list_leaves_the_other_reads_membership_undetermined():
    # SYNTHETIC: CV_A's member printed with an undeclared type in the membership read.
    values, unreadable = _values(DETAIL_READ=capture(DETAIL).replace("    Lo101 ", "    Nve1 "))
    joined = ios_vrf.membership(values, unreadable)
    assert joined["undetermined"] == {"Loopback101"}
    assert "Loopback101" not in joined["members"]
    # Without the parts the same values are a disagreement, never a silent pass.
    with pytest.raises(ios_vrf.MembershipDisagreement):
        ios_vrf.membership(values)


# show vrf | json


def _eos_table(edit) -> str:
    payload = json.loads(capture(EOS_TABLE))
    edit(payload["vrfs"]["CV_A"])
    return json.dumps(payload)


def test_eos_vrf_words_outside_the_vocabulary_are_parts_on_that_vrf():
    def edit(vrf):
        vrf["vrfState"] = "initializing"
        vrf["protocols"]["ipv4"]["routingState"] = "starting"
        vrf["protocols"]["mpls"] = {"supported": True}
    result, found = parts(eos_vrf, f.TABLE_READ, _eos_table(edit))
    assert set(found) == {
        ("CV_A", frozenset({"protocols.ipv4.routing_state"}), "unknown_word"),
        ("CV_A", frozenset({"protocols.mpls"}), "unmodelled_kind"),
        ("CV_A", frozenset({"state"}), "unknown_word")}
    record = result["vrfs"]["CV_A"]
    assert "state" not in record and "routing_state" not in record["protocols"]["ipv4"]
    assert record["protocols"]["ipv4"]["protocol_state"] == "up"
    assert result["vrfs"]["default"]["state"] == "up"
    with pytest.raises(KeyError):
        eos_vrf.routing_ipv4(record)


def test_eos_members_of_an_unknown_type_are_parts_and_the_family_lists_still_checked():
    def edit(vrf):
        vrf["interfaces"] = [*vrf["interfaces"], "Nve1"]
        vrf["interfacesV4"] = [*vrf["interfacesV4"], "Nve1"]
    result, found = parts(eos_vrf, f.TABLE_READ, _eos_table(edit))
    assert found == [("CV_A", frozenset({"interfaces", "interfaces_v4"}), "uncertified_name")]
    assert result["vrfs"]["CV_A"]["interfaces_v6"] == ()
    assert "Nve1" not in result["interfaces"]

    def stray(vrf):
        vrf["interfacesV4"] = [*vrf["interfacesV4"], "Nve1"]
    with pytest.raises(PackError, match=r"lists \['Nve1'\] per family but not in interfaces"):
        eos_vrf.parse_table(_eos_table(stray))

    def twice(vrf):
        vrf["interfaces"] = [*vrf["interfaces"], "Nve1"]
    payload = json.loads(_eos_table(twice))
    payload["vrfs"]["default"]["interfaces"].append("Nve1")
    with pytest.raises(PackError, match="interface Nve1 is also in VRF"):
        eos_vrf.parse_table(json.dumps(payload))


# show ip interface | json


def test_an_eos_line_protocol_word_outside_rfc_2863_is_a_part():
    payload = json.loads(capture(EOS_INTERFACES))
    name = next(iter(payload["interfaces"]))
    payload["interfaces"][name]["lineProtocolStatus"] = "adminDown"
    result, found = parts(eos_vrf, f.INTERFACES_READ, json.dumps(payload))
    assert found == [(name, frozenset({"protocol", "raw_protocol"}), "unknown_word")]
    assert result.unreadable[0].text == "adminDown"
    assert not {"protocol", "raw_protocol"} & set(result[name])
    assert "vrf" in result[name]


def test_an_eos_interface_key_of_an_unknown_type_passes_the_normaliser():
    raw = (VXLAN / "applied" / "show-ip-interface.json").read_text().replace("Vlan4097", "Nve1")
    _, found = parts(eos_vrf, f.INTERFACES_READ, raw)
    assert found == [("Nve1", None, "uncertified_name")]


# show ip route vrf NAME connected | json


def test_an_eos_route_via_an_unknown_type_is_a_part_on_its_prefix():
    raw = capture(EOS_ROUTES).replace('"interface": "Loopback101"', '"interface": "Nve101"')
    result, found = parts(eos_vrf, f.CONNECTED_READ, raw)
    assert found == [("10.202.1.0/24", frozenset({"interface"}), "uncertified_name")]
    route = result["CV_A"]["routes"]["10.202.1.0/24"]
    assert "interface" not in route and route["hw_programmed"] is True


# What the engine does with a VRF part


def test_a_vrf_part_makes_its_field_unknown_and_its_key_present():
    # A probe category, test only: the part attaches to its record, the row on the
    # unread field is UNKNOWN, the key still proves presence, and every other VRF
    # reads. A whole-record part becomes a stub whose only proof is presence.
    fields = (c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
              c.FactField("present", c.Role.CONFIG, lambda v: v is True),
              c.FactField("rd", c.Role.CONFIG, lambda v: v is None or isinstance(v, str)),
              c.FactField("interfaces", c.Role.CONFIG, lambda v: isinstance(v, tuple),
                          optional=True))
    probe = SimpleNamespace(name="vrf", fields=fields)
    parsed = ios_vrf.parse_detail(capture(DETAIL).replace("    Lo102 ", "    Nve102"))
    cell = c.Cell()
    records = tuple(
        c.FactRecord(c.SubjectKey("ios-01", cell, name), fields,
                     {"key": name, "present": True, "rd": vrf["rd"],
                      **({"interfaces": vrf["interfaces"]} if "interfaces" in vrf else {})})
        for name, vrf in parsed["vrfs"].items())
    family = FactIndex._attach(c.FamilyFacts(records), probe, "ios-01", cell,
                               {f.DETAIL_READ: parsed.unreadable,
                                f.IP_INTERFACE_READ: (f.part("NVI0", None, f.UNCERTIFIED_NAME,
                                                             "NVI0 is up", "probe"),)},
                               frozenset({f.DETAIL_READ, f.IP_INTERFACE_READ}))

    def row(key, field, expected):
        return c.Row(c.SubjectKey("ios-01", cell, key), field, c.Equals(expected),
                     c.Polarity.ASSERTED, "point", "point", "probe")

    def status(key, field, expected):
        return engine.evaluate_row(row(key, field, expected),
                                   family.get(c.SubjectKey("ios-01", cell, key))).status

    assert status("CV_B", "interfaces", ()) is c.RowStatus.UNKNOWN
    assert status("CV_B", "present", True) is c.RowStatus.PROVEN
    assert status("CV_B", "rd", "65001:102") is c.RowStatus.PROVEN
    assert status("CV_A", "interfaces", ("Loopback101",)) is c.RowStatus.PROVEN
    assert status("NVI0", "present", True) is c.RowStatus.PROVEN
    assert status("NVI0", "rd", None) is c.RowStatus.UNKNOWN
