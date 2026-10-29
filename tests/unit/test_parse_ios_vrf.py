"""IOS-XE VRF draft parsers against published samples and hostile inputs.

Fixtures named `published_*` are third-party published samples, never converg lab
captures (CAPTURE-NOTES.md). Inputs named SYNTHETIC are built in the test, either
from a published sample by the one edit the test names or from scratch; they are
never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def family(key="ipv4 unicast", **changes):
    slot = "import_" + key.replace(" ", "_")
    export = "export_" + key.replace(" ", "_")
    record = {"active": False, "table_id": None, "being_deleted": False,
              "rt_export": (), "rt_import": (), slot: None, "import_form": None,
              export: None, "export_form": None,
              "route_limit": None, "route_count": None, "label_protocol": None,
              "label_mode": None}
    if changes.get("active"):
        record.update(label_protocol="not configured", label_mode="per-prefix",
                      import_form="none", export_form="none")
    if "import_map" in changes:
        changes[slot] = changes.pop("import_map")
    if "export_map" in changes:
        changes[export] = changes.pop("export_map")
    record.update(changes)
    return record


def inactive(key):
    return family(key)


def vrf(**changes):
    record = {"vrf_id": 1, "rd": None, "vpn_id": None, "description": None,
              "cli_format": "new", "vnid": None, "being_deleted": False, "interfaces": ()}
    record.update(changes)
    return record


INACTIVE = family()
FAMILIES = ("ipv4 unicast", "ipv6 unicast", "ipv4 multicast", "ipv6 multicast")


# show vrf detail: published samples that parse


def test_cat8000v_capture_with_no_interfaces():
    assert ios_vrf.parse_detail(read("published_pyats_c8000v_vrf_detail.txt")) == {
        "vrfs": {"Mgmt-vrf": vrf(vrf_id=9)},
        "address_families": {"Mgmt-vrf": {
            "ipv4 unicast": family(active=True, table_id="0x9"),
            "ipv6 unicast": family("ipv6 unicast", active=True, table_id="0x1E000001"),
            "ipv4 multicast": inactive("ipv4 multicast"),
            "ipv6 multicast": inactive("ipv6 multicast"),
        }},
        "interfaces": {},
    }


def test_genie_sample_with_one_abbreviated_member_and_one_family():
    # This sample prints a single address family; nothing is inferred for the others.
    assert ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_1.txt")) == {
        "vrfs": {"Mgmt-intf": vrf(interfaces=("GigabitEthernet1",))},
        "address_families": {"Mgmt-intf": {
            "ipv4 unicast": family(active=True, table_id="0x1")}},
        "interfaces": {"GigabitEthernet1": "Mgmt-intf"},
    }


def test_genie_sample_being_deleted_keeps_the_flag_and_needs_its_footer():
    raw = read("published_genie_ios_vrf_detail_4.txt")
    parsed = ios_vrf.parse_detail(raw)
    assert parsed["vrfs"]["DEMO"] == vrf(vrf_id=12, rd="65001:1", description=ios_vrf.f.description_digest("demo"),
                                        being_deleted=True)
    assert parsed["address_families"]["DEMO"]["ipv4 unicast"] == family(
        active=True, table_id="0xC", being_deleted=True)
    # SYNTHETIC: the published sample with its footer line removed.
    with pytest.raises(PackError, match="being deleted but the footer is missing"):
        ios_vrf.parse_detail(raw.replace("* Being deleted", ""))


def test_genie_sample_with_old_cli_format_route_maps_and_several_targets_per_line():
    parsed = ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_5.txt"))
    assert parsed["vrfs"] == {"TEST4": vrf(vrf_id=19, rd="9999:4120", cli_format="old",
                                           interfaces=("Loopback239",))}
    assert parsed["address_families"]["TEST4"]["ipv4 unicast"] == family(
        active=True, table_id="0x13", rt_export=("9999:1391", "9999:4120"),
        rt_import=("9999:200", "9999:1390", "9999:4120"),
        import_map={"map": "import-test-map", "limit_or_prefix": None}, import_form="plain",
        export_map={"map": "export-test-map", "limit_or_prefix": None}, export_form="plain")
    assert parsed["interfaces"] == {"Loopback239": "TEST4"}


def test_genie_sample_with_vnid_and_every_family_inactive():
    parsed = ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_7.txt"))
    assert parsed["vrfs"]["TESTINGVNI"] == vrf(
        vrf_id=4, vnid={"vnid": 30022, "evpn_vni": 4096, "core_vlan": 300},
        interfaces=("Vlan300",))
    families = parsed["address_families"]["TESTINGVNI"]
    assert len(families) == 4 and all(record == inactive(key) for key, record in families.items())


def test_genie_sample_with_a_vasileft_member_printed_in_lower_case():
    parsed = ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_2.txt"))
    assert parsed["vrfs"]["GENIE"]["interfaces"] == (
        "GigabitEthernet0/0/0.110", "TenGigabitEthernet0/1/2.1042", "vasileft110")
    assert parsed["interfaces"]["vasileft110"] == "GENIE"


def test_genie_unindented_sample_with_bdi_and_vasiright_members():
    parsed = ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_3.txt"))
    assert parsed["interfaces"] == {
        "GigabitEthernet0/0/0.110": "GENIE-PROD", "TenGigabitEthernet0/1/2.1042": "GENIE-PROD",
        "vasileft110": "GENIE-PROD", "TenGigabitEthernet0/1/1.11": "GENIE-LAB",
        "vasiright92": "GENIE-LAB", "vasiright110": "GENIE-LAB", "BDI106": "GENIE-BACKUP"}
    assert all(set(families) == {"ipv4 unicast", "ipv6 unicast", "ipv4 multicast",
                                 "ipv6 multicast"}
               for families in parsed["address_families"].values())


def test_being_deleted_is_a_plain_boolean_on_every_vrf_and_family():
    for name in ("published_genie_ios_vrf_detail_3.txt", "published_genie_ios_vrf_detail_4.txt",
                 "published_pyats_c8000v_vrf_detail.txt"):
        parsed = ios_vrf.parse_detail(read(name))
        records = [*parsed["vrfs"].values(),
                   *(r for families in parsed["address_families"].values()
                     for r in families.values())]
        assert all(type(record["being_deleted"]) is bool for record in records)


# show vrf detail: published samples that are refused


def test_genie_sample_listing_one_member_in_two_vrfs_is_refused():
    with pytest.raises(PackError, match="VRF Mgmt-vrf: interface GigabitEthernet0/0 is also "
                                        "listed in VRF VRF1"):
        ios_vrf.parse_detail(read("published_genie_ios_vrf_detail_two_vrfs.txt"))


def test_two_vrf_sample_with_distinct_members_reads_global_maps_and_route_limits():
    # SYNTHETIC: the Genie sample lists Gi0/0 in both VRFs, which one device cannot
    # hold. The one edit renames the second VRF's member to Gi0/1.
    raw = read("published_genie_ios_vrf_detail_two_vrfs.txt")
    head, tail = raw.split("VRF Mgmt-vrf", 1)
    parsed = ios_vrf.parse_detail(head + "VRF Mgmt-vrf" + tail.replace("Gi0/0", "Gi0/1", 1))
    assert parsed["interfaces"] == {"GigabitEthernet0/0": "VRF1",
                                    "GigabitEthernet0/1": "Mgmt-vrf"}
    families = parsed["address_families"]["VRF1"]
    assert families["ipv4 unicast"] == family(
        active=True, table_id="0x1", rt_export=("100:1", "200:1"), rt_import=("100:1", "200:1"),
        import_map={"map": "import_from_global_map", "limit_or_prefix": 1000},
        import_form="for_family",
        export_map={"map": "export_to_global_map", "limit_or_prefix": 1000},
        export_form="for_family",
        route_limit={"limit": 10000, "warning_only": True, "warning_percent": None},
        route_count=0)
    assert families["ipv6 unicast"] == family(
        "ipv6 unicast", active=True, table_id="0x1E000001", rt_export=("100:1", "300:1"),
        rt_import=("200:1", "400:1"),
        export_map={"map": "export_to_global_map", "limit_or_prefix": 1000},
        export_form="for_family",
        route_limit={"limit": 10000, "warning_only": False, "warning_percent": 70},
        route_count=1)
    assert set(families) == {"ipv4 unicast", "ipv6 unicast", "ipv4 multicast"}
    assert parsed["vrfs"]["VRF1"]["rd"] == "100:1"


# show vrf detail: hostile inputs

HEAD = "VRF CV_A (VRF Id = 2); default RD 65001:101; default VPNID <not set>"
BODY = ["  New CLI format, supports multiple address-families", "  Flags: 0x180C",
        "  Interfaces:", "    Lo101"]
AF = ["Address family ipv4 unicast (Table ID = 0x2):", "  Flags: 0x0",
      "  Export VPN route-target communities", "    RT:65001:101             RT:65001:111",
      "  Import VPN route-target communities", "    RT:65001:102",
      "  No import route-map", "  No global export route-map", "  No export route-map",
      "  VRF label distribution protocol: not configured",
      "  VRF label allocation mode: per-prefix",
      "Address family ipv6 unicast not active"]


def synthetic(head=HEAD, body=None, af=None, extra=()):
    lines = [head, *(BODY if body is None else body), *(AF if af is None else af), *extra]
    return "\n".join(lines) + "\n"


def test_synthetic_lab_shaped_vrf_parses():
    parsed = ios_vrf.parse_detail(synthetic())
    assert parsed["vrfs"]["CV_A"] == vrf(vrf_id=2, rd="65001:101", interfaces=("Loopback101",))
    assert parsed["address_families"]["CV_A"]["ipv4 unicast"]["rt_export"] == (
        "65001:101", "65001:111")


def replace(lines, old, new):
    return [new if line == old else line for line in lines]


@pytest.mark.parametrize(("raw", "reason"), [
    (synthetic(body=[*BODY[:2], "  Surprise line", *BODY[2:]]), 'unrecognized line \\(type str\\)'),
    (synthetic(af=[*AF[:2], "  Connected addresses are not in global routing table", *AF[2:]]),
     'unrecognized line \\(type str\\)'),
    (synthetic(body=[*BODY, "    Loopback101"]), "Loopback101 is also listed in VRF CV_A"),
    (synthetic(body=["  Description: a", "  Description: b", *BODY]),
     "repeats the description line"),
    (synthetic(body=[*BODY[:1], *BODY]), "repeats the CLI format line"),
    (synthetic(body=[*BODY[:2], "  No interfaces", *BODY[2:]]), "repeats the interfaces line"),
    (synthetic(body=BODY[:3]), "the interfaces heading lists no interface"),
    (synthetic(body=BODY[:2]), "states no interfaces line"),
    (synthetic(body=[BODY[0], *BODY[2:]][1:]), "has no CLI format line"),
    (synthetic(extra=[HEAD, *BODY]), "duplicate VRF CV_A"),
    (synthetic(extra=AF[:1]), "duplicate address family ipv4 unicast"),
    (synthetic(af=replace(AF, AF[3], "    RT:65001:101             RT:65001:101")),
     "duplicate export route target 65001:101"),
    (synthetic(af=replace(AF, AF[3], "    RT:65001:1x1")), 'route target \\(type str\\)'),
    (synthetic(af=[a for a in AF if a != AF[3]]), "export route-target heading lists no value"),
    (synthetic(af=AF[:2] + AF[4:]), "states no export route-target line"),
    (synthetic(af=[*AF[:6], "  No Import VPN route-target communities", *AF[6:]]),
     "repeats the import route-target line"),
    (synthetic(af=[a for a in AF if a != "  No export route-map"]),
     "states no export route-map line"),
    (synthetic(af=[*AF[:7], "  Import route-map: X", *AF[7:]]),
     "repeats the import route-map line"),
    (synthetic(af=[*AF[:7], "  Import route-map for ipv4 unicast: G", *AF[7:]]),
     "repeats the import route-map line"),
    (synthetic(af=[*AF[:6], "  Import route-map: X", "  Import route-map: Y", *AF[7:]]),
     "repeats the import route-map line"),
    (synthetic(af=[*AF[:6], "  Import route-map for ipv4 unicast: G",
                   "  Import route-map for ipv4 unicast: H", *AF[7:]]),
     "repeats the import route-map line"),
    (synthetic(af=[a for a in AF if a != "  No import route-map"]),
     "states no import route-map line"),
    (synthetic(af=[*AF[:7], *AF[6:]]), "repeats the import route-map line"),
    (synthetic(af=replace(AF, "  No import route-map",
                          "  Import route-map for ipv6 unicast: G")),
     "names another address family"),
    (synthetic(af=replace(AF, "  No global export route-map",
                          "  Global export route-map for ipv6 unicast: M")),
     "names another address family"),
    (synthetic(af=[*AF, "Address family ipv6 unicast not active"]),
     "duplicate address family ipv6 unicast"),
    (synthetic(af=[*AF, "  Flags: 0x0"]), 'unrecognized line \\(type str\\)'),
    (synthetic(af=[*AF[:-1], "  VRF label allocation mode: per-vrf", AF[-1]]),
     "repeats the label allocation mode line"),
    (synthetic(head=HEAD.replace("65001:101", "65001:0101")), "route distinguisher"),
    (synthetic(head=HEAD + "; frozen"), "text before the first VRF"),
    ("Flags: 0x0\n" + synthetic(), "text before the first VRF"),
    ("Address family ipv4 unicast not active\n" + synthetic(), "before the first VRF"),
    (synthetic(extra=["* Being deleted"]), "footer with no VRF being deleted"),
    (synthetic(head=HEAD + "; being deleted", extra=["* Being deleted", "Flags: 0x0"]),
     "text after the being-deleted footer"),
    (synthetic(body=[*BODY[:3], "    Lo101 Nve1 Nve1"]), "Nve1 is also listed in VRF CV_A"),
    (synthetic(body=[*BODY[:3], "    Lo101 Lo0102"]), "invalid Loopback number"),
])
def test_synthetic_hostile_detail_is_refused_with_a_named_reason(raw, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_detail(raw)


def test_both_import_spellings_fill_one_slot_and_two_lines_are_refused():
    # SYNTHETIC: the plain line alone fills the same slot as the family line; the
    # device keeps one import route-map per family (the import route-map
    # captures), so it never prints two.
    af = replace(AF, "  No import route-map", "  Import route-map: CV_MAP")
    record = ios_vrf.parse_detail(synthetic(af=af))["address_families"]["CV_A"]["ipv4 unicast"]
    assert record["import_ipv4_unicast"] == {"map": "CV_MAP", "limit_or_prefix": None}
    assert record["import_form"] == "plain" and "import_map" not in record
    af.insert(7, "  Import route-map for ipv4 unicast: CV_MAP2 (prefix limit: 1000)")
    with pytest.raises(PackError, match="repeats the import route-map line"):
        ios_vrf.parse_detail(synthetic(af=af))


@pytest.mark.parametrize("raw", ["", "\n", "   \n\n", None, b"VRF"])
def test_detail_has_no_documented_empty_rendering(raw):
    with pytest.raises(PackError):
        ios_vrf.parse_detail(raw)


def test_a_cut_after_a_route_target_heading_is_refused():
    # SYNTHETIC: the output stops right after a heading that promises values.
    with pytest.raises(PackError, match="heading lists no value"):
        ios_vrf.parse_detail(synthetic(af=AF[:3]))


# show ip vrf interfaces


def test_ntc_iosxe_sample_parses_with_abbreviated_names_expanded():
    assert ios_vrf.parse_interfaces(read("published_ntc_ios_ip_vrf_interfaces.txt")) == {
        "Vlan1100": {"vrf": "BYOD-Guest", "ipv4_address": "192.168.100.1", "has_ipv4": True,
                     "protocol": "up"},
        "Vlan1200": {"vrf": "BYOD-Guest", "ipv4_address": "192.168.200.1", "has_ipv4": True,
                     "protocol": "up"},
        "Vlan1832": {"vrf": "BYOD-Guest", "ipv4_address": "10.255.0.10", "has_ipv4": True,
                     "protocol": "up"},
        "GigabitEthernet0/0": {"vrf": "Mgmt-vrf", "ipv4_address": None, "has_ipv4": False,
                               "protocol": "down"},
        "Vlan520": {"vrf": "SP-INET", "ipv4_address": "172.31.2.253", "has_ipv4": True,
                    "protocol": "up"},
        "Vlan1836": {"vrf": "SP-INET", "ipv4_address": "10.255.0.18", "has_ipv4": True,
                     "protocol": "up"},
    }


def test_ntc_header_only_sample_is_the_empty_enumeration():
    raw = read("published_ntc_ios_ip_vrf_interfaces_empty.txt")
    assert not raw.endswith("\n")
    assert ios_vrf.parse_interfaces(raw) == {}
    assert ios_vrf.parse_interfaces(raw + "\n\n") == {}


V_HEADER = "Interface              IP-Address      VRF                              Protocol"


@pytest.mark.parametrize(("rows", "reason"), [
    (["Lo101                  10.201.1.1      CV_A"], "unrecognized line"),
    (["Lo101                  10.201.1.1      CV_A      up   extra"], "unrecognized line"),
    (["Lo101                  10.201.1.256    CV_A      up"], "invalid IP-Address"),
    (["Lo101                  10.201.1.1/24   CV_A      up"], "invalid IP-Address"),
    (["Lo101                  10.201.1.1      CV_A      up",
      "Loopback101            10.201.1.1      CV_A      up"], "duplicate interface Loopback101"),
    (["Nve101                 10.201.1.1      CV_A      up",
      "Nve101                 10.201.1.1      CV_A      up"], "duplicate interface Nve101"),
    ([V_HEADER], '\\(type str\\) is not recognised'),
])
def test_synthetic_hostile_membership_rows_are_refused(rows, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_interfaces("\n".join([V_HEADER, *rows]) + "\n")


@pytest.mark.parametrize("raw", ["", "\n", "Lo101  10.201.1.1  CV_A  up\n", None])
def test_membership_output_without_its_header_is_refused(raw):
    with pytest.raises(PackError):
        ios_vrf.parse_interfaces(raw)


# show ip route vrf NAME connected


def test_cat8000v_empty_vrf_table_is_an_empty_enumeration():
    assert ios_vrf.parse_connected(read("published_pyats_c8000v_route_vrf_empty.txt")) == {
        "vrf": "Mgmt-vrf", "table_exists": True, "missing_form": None, "gateway": None,
        "routes": {}}


def test_csr_capture_with_one_connected_loopback_under_a_single_mask_heading():
    assert ios_vrf.parse_connected(read("published_batfish_csr_route_vrf_connected.txt")) == {
        "vrf": "vrf1", "table_exists": True, "missing_form": None, "gateway": None,
        "routes": {"192.168.123.1/32": {"code": "C", "type": "connected",
                                        "interface": "Loopback1231"}}}


def test_csr_missing_table_line_is_a_refuting_value():
    assert ios_vrf.parse_connected(read("published_batfish_csr_route_vrf_missing.txt")) == {
        "vrf": "Gi1", "table_exists": False, "missing_form": "with_vrf", "gateway": None,
        "routes": {}}


def test_the_schema_wording_without_vrf_is_the_same_refuting_value():
    # SYNTHETIC: the schema's wording; a 17.06 baseline capture shows which it prints.
    assert ios_vrf.parse_connected("% IP routing table CV_A does not exist\n") == {
        "vrf": "CV_A", "table_exists": False, "missing_form": "without_vrf", "gateway": None,
        "routes": {}}
    assert ios_vrf.parse_connected("% IP routing table vrf does not exist\n")["vrf"] == "vrf"


@pytest.mark.parametrize("line", [
    "% IP routing table vrf CV_A does not exist.",
    "% IP routing table vrf  CV_A does not exist",
    "% IP routing table vrf CV A does not exist",
    "% IP Routing table CV_A does not exist",
    "% IP routing table CV_A does not exist here",
    "% VRF CV_A does not exist",
])
def test_missing_table_wordings_match_exactly(line):
    with pytest.raises(PackError):
        ios_vrf.parse_connected(line + "\n")


@pytest.mark.parametrize(("name", "reason"), [
    ("published_batfish_csr_route_vrf_bgp.txt", 'route code \\(type str\\) is not a connected'),
    ("published_batfish_csr_route_vrf_eigrp.txt", 'route code \\(type str\\) is not a connected'),
])
def test_full_tables_with_other_protocols_are_not_a_connected_read(name, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_connected(read(name))


def test_csr_connected_and_local_routes_under_variable_headings():
    # SYNTHETIC: the published vrf2 table cut before its first BGP heading.
    raw = read("published_batfish_csr_route_vrf_bgp.txt")
    cut = raw[:raw.index("      192.168.123.0/32 is subnetted")]
    assert ios_vrf.parse_connected(cut)["routes"] == {
        "10.12.11.0/30": {"code": "C", "type": "connected", "interface": "GigabitEthernet1"},
        "10.12.11.1/32": {"code": "L", "type": "local", "interface": "GigabitEthernet1"},
        "10.14.21.0/30": {"code": "C", "type": "connected", "interface": "GigabitEthernet2"},
        "10.14.21.1/32": {"code": "L", "type": "local", "interface": "GigabitEthernet2"},
        "192.168.122.0/24": {"code": "C", "type": "connected",
                             "interface": "GigabitEthernet10"},
        "192.168.122.2/32": {"code": "L", "type": "local", "interface": "GigabitEthernet10"},
    }


def test_csr_single_mask_child_after_a_variable_heading():
    # SYNTHETIC: the published vrf_100 table with its one EIGRP line removed.
    raw = read("published_batfish_csr_route_vrf_eigrp.txt")
    lines = [line for line in raw.splitlines(keepends=True) if not line.startswith("D ")]
    assert ios_vrf.parse_connected("".join(lines))["routes"] == {
        "10.12.44.0/24": {"code": "C", "type": "connected", "interface": "GigabitEthernet4"},
        "10.12.44.1/32": {"code": "L", "type": "local", "interface": "GigabitEthernet4"},
        "172.16.44.1/32": {"code": "C", "type": "connected", "interface": "Loopback44"},
    }


ROUTE_HEAD = ["Routing Table: CV_A",
              "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP",
              "       + - replicated route, % - next hop override, p - overrides from PfR",
              "", "Gateway of last resort is not set", ""]


def routes(*lines, head=None):
    return "\n".join([*(ROUTE_HEAD if head is None else head), *lines]) + "\n"


def test_synthetic_lab_shaped_connected_table():
    parsed = ios_vrf.parse_connected(routes(
        "      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks",
        "C        10.201.1.0/24 is directly connected, Loopback101",
        "L        10.201.1.1/32 is directly connected, Loopback101"))
    assert parsed["routes"]["10.201.1.0/24"]["interface"] == "Loopback101"
    line = "Gateway of last resort is 10.50.15.1 to network 0.0.0.0"
    gateway = routes(head=[*ROUTE_HEAD[:4], line, ""])
    assert ios_vrf.parse_connected(gateway)["gateway"] == {"gateway": "10.50.15.1",
                                                           "network": "0.0.0.0"}


@pytest.mark.parametrize(("raw", "reason"), [
    (routes("C        10.201.1.0 is directly connected, Loopback101"),
     "has no length and no single-mask heading"),
    (routes("      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks",
            "C        10.201.1.0 is directly connected, Loopback101"),
     "has no length and no single-mask heading"),
    (routes("      10.0.0.0/24 is subnetted, 1 subnets",
            "C        11.201.1.0 is directly connected, Loopback101"), "outside its heading"),
    (routes("      10.1.0.0/24 is subnetted, 1 subnets",
            "C        10.1.1.0 is directly connected, Loopback101"), "outside its heading"),
    (routes("      10.0.0.256/24 is subnetted, 1 subnets"), "invalid network"),
    (routes("C        10.201.1.0/24 is directly connected, Loopback101",
            "C        10.201.1.0/24 is directly connected, Loopback102"), "duplicate route"),
    (routes("C        10.201.1.1/24 is directly connected, Loopback101"), "not a network"),
    (routes("C        10.201.1.0/24 is directly connected, 00:01:02, Loopback101"),
     "unrecognized route line"),
    (routes("C +      10.201.1.0/24 is directly connected, Loopback101"),
     'route code \\(type str\\) is not'),
    (routes("S*       0.0.0.0/0 [1/0] via 10.50.15.1"), 'route code \\(type str\\) is not'),
    (routes("C        10.201.1.0/24 is directly connected, Lo0101"),
     "invalid Loopback number"),
    (routes("                      [110/20] via 10.1.1.2"), "unrecognized line"),
    (routes(head=[*ROUTE_HEAD[:2], "       nonsense here", *ROUTE_HEAD[3:]]),
     "unrecognized legend line"),
    (routes(head=ROUTE_HEAD[:3]), "not followed by the gateway line"),
    (routes(head=[ROUTE_HEAD[0], *ROUTE_HEAD[3:]]), "not followed by the codes legend"),
    (routes(head=ROUTE_HEAD[1:]), "does not start with the table line"),
    ("% IP routing table vrf CV_A does not exist\nRouting Table: CV_A\n",
     "text after the missing-table line"),
    ("% IP routing table CV_A does not exist\nRouting Table: CV_A\n",
     "text after the missing-table line"),
    ("", "output is empty"),
])
def test_synthetic_hostile_connected_tables_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_connected(raw)


# show ipv6 route vrf NAME connected


def test_genie_ipv6_table_with_neighbour_discovery_routes_is_refused():
    with pytest.raises(PackError, match='route code \\(type str\\) is not a connected'):
        ios_vrf.parse_connected6(read("published_genie_ios_ipv6_route_vrf.txt"))


def test_genie_ipv6_local_routes_parse_once_other_routes_are_removed():
    # SYNTHETIC: the published h11 table with its ND and NDp routes (and their via
    # lines) removed.
    lines = read("published_genie_ios_ipv6_route_vrf.txt").splitlines()
    header = next(i for i, line in enumerate(lines) if line.startswith("ND "))
    start = next(i for i, line in enumerate(lines) if line.startswith("L   "))
    parsed = ios_vrf.parse_connected6("\n".join(lines[:header] + lines[start:]) + "\n")
    assert parsed == {"vrf": "h11", "table_exists": True, "entries": 5, "routes": {
        "2001:103::a8bb:1ff:fe03:11/128": {"code": "L", "type": "local",
                                           "interface": "Ethernet0/0.103"},
        "2001:103::d1e7:7861:541d:7e5/128": {"code": "LC", "type": "local",
                                             "interface": "Ethernet0/0.103"},
        "ff00::/8": {"code": "L", "type": "local", "interface": "Null0"},
    }}


SIX_HEAD = ["IPv6 Routing Table - CV_A - 2 entries",
            "Codes: C - Connected, L - Local, S - Static, U - Per-user Static route",
            "       lA - LISP away, le - LISP extranet-policy, lp - LISP publications"]


def six(*lines):
    return "\n".join([*SIX_HEAD, *lines]) + "\n"


def test_synthetic_lab_shaped_ipv6_connected_table():
    parsed = ios_vrf.parse_connected6(six(
        "C   2001:DB8:201:2::/64 [0/0]", "     via Loopback102, directly connected",
        "L   2001:DB8:201:2::1/128 [0/0]", "     via Loopback102, receive"))
    assert parsed["routes"] == {
        "2001:db8:201:2::/64": {"code": "C", "type": "connected", "interface": "Loopback102"},
        "2001:db8:201:2::1/128": {"code": "L", "type": "local", "interface": "Loopback102"}}


@pytest.mark.parametrize(("raw", "reason"), [
    (six("C   2001:DB8::/64 [0/0]", "     via Lo1, receive"), "is 'receive'"),
    (six("L   2001:DB8::1/128 [0/0]", "     via Lo1, directly connected"),
     "is 'directly connected'"),
    (six("C   2001:DB8::/64 [0/0]"), "has no via line"),
    (six("C   2001:DB8::/64 [0/0]", "C   2001:DB8:1::/64 [0/0]"), "has no via line"),
    (six("     via Lo1, directly connected"), "unrecognized legend line"),
    (six("C   2001:DB8::/64 [0/0]", "     via Lo1, directly connected",
         "     via Lo2, directly connected"), "unrecognized line"),
    (six("C   2001:DB8::/64 [0/0], tag 1", "     via Lo1, directly connected"),
     "unrecognized route line"),
    (six("B   2001:DB8::/64 [20/0]", "     via Lo1, directly connected"),
     'route code \\(type str\\) is not'),
    (six("C   2001:DB8::/64 [0/0]", "     via Lo1, directly connected",
         "C   2001:db8::/64 [0/0]", "     via Lo1, directly connected"), "duplicate route"),
    (six("C   2001:DB8::1/64 [0/0]", "     via Lo1, directly connected"), "not a network"),
    ("Codes: C - Connected\nC   2001:DB8::/64 [0/0]\n", "does not start with the table line"),
    ("IPv6 Routing Table - CV_A - 1 entries\nC   2001:DB8::/64 [0/0]\n",
     "not followed by the codes legend"),
])
def test_synthetic_hostile_ipv6_tables_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_connected6(raw)


def test_ipv6_header_with_no_route_is_an_empty_table():
    assert ios_vrf.parse_connected6(six())["routes"] == {}
