"""IOS-XE `show ip interface` and `show ipv6 interface` draft parsers.

The IOS address and line-protocol reads. Fixtures named `published_*` are
third-party published samples, never converg lab captures (CAPTURE-NOTES.md). Inputs
named SYNTHETIC are built in the test, either from a published sample by the one
edit the test names or from scratch; they are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def ip(**changes):
    record = {"status": "up", "protocol": "up", "vrf": None, "unnumbered_from": None,
              "ipv4": None, "ipv4_secondary": (), "negotiated_by": None,
              "ipv4_source": "address", "has_ipv4": True}
    record.update(changes)
    return record


DISABLED = {"ipv4_source": "disabled", "has_ipv4": False}


# show ip interface: published samples


def test_genie_sample_with_a_vrf_a_secondary_and_a_disabled_interface():
    assert ios_vrf.parse_ip_interface(read("published_genie_ios_ip_interface.txt")) == {
        "Vlan211": ip(ipv4="192.168.76.1/24"),
        "GigabitEthernet0/0": ip(ipv4="10.1.8.134/24", vrf="Mgmt-vrf"),
        "GigabitEthernet1/0/1": ip(status="administratively down", protocol="down",
                                   ipv4="10.1.1.1/24", ipv4_secondary=("10.2.2.2/24",)),
        "GigabitEthernet2": ip(status="administratively down", protocol="down", **DISABLED),
    }


@pytest.mark.parametrize(("name", "interface", "method", "status", "protocol"), [
    ("published_genie_ios_ip_interface_dhcp.txt", "GigabitEthernet1", "DHCP",
     "administratively down", "down"),
    ("published_ntc_ios_ip_interface_ikev2.txt", "Tunnel500", "IKEv2 Modeconfig", "up", "down"),
])
def test_a_negotiated_address_has_no_address_and_no_has_ipv4_value(
        name, interface, method, status, protocol):
    assert ios_vrf.parse_ip_interface(read(name)) == {interface: ip(
        status=status, protocol=protocol, ipv4_source="negotiated", has_ipv4=None,
        negotiated_by=method)}


def test_ntc_sample_with_many_vrfs_deleted_subinterfaces_and_vasi_pairs():
    parsed = ios_vrf.parse_ip_interface(read("published_ntc_ios_ip_interface_vrfs.txt"))
    assert len(parsed) == 83
    assert parsed["GigabitEthernet0"] == ip(ipv4="172.21.2.3/24", vrf="Mgmt-intf")
    assert parsed["vasileft1"] == ip(ipv4="88.16.254.10/31")
    assert parsed["Port-channel1.502"] == ip(status="deleted", protocol="down", **DISABLED)
    assert sum(record["status"] == "deleted" for record in parsed.values()) == 15
    # This sample prints no VPN line on any interface with IP processing disabled,
    # which is why `vrf` is None there and never read as `default`.
    disabled = [record for record in parsed.values() if record["ipv4_source"] == "disabled"]
    assert len(disabled) == 25 and all(record["vrf"] is None for record in disabled)
    assert len({record["vrf"] for record in parsed.values()} - {None}) > 5


def test_ntc_sample_with_an_unnumbered_tunnel_once_its_cut_blocks_are_removed():
    raw = read("published_ntc_ios_ip_interface_unnumbered.txt")
    # The published file opens with blocks its authors cut (a header with one
    # detail line, a bare header); the whole read is refused on the first one.
    with pytest.raises(PackError, match="GigabitEthernet2/23 must state exactly one IPv4 "
                                        "address line; it states none"):
        ios_vrf.parse_ip_interface(raw)
    # SYNTHETIC: the published sample with its first three lines removed.
    parsed = ios_vrf.parse_ip_interface(raw.split("\n", 3)[3])
    assert parsed["Tunnel0"] == ip(ipv4_source="unnumbered", has_ipv4=None,
                                   unnumbered_from="Loopback0")
    assert [name for name, record in parsed.items() if record["ipv4_secondary"]] == ["Vlan1"]


def test_ntc_sample_with_other_vpn_lines_and_a_cut_virtual_access_block():
    raw = read("published_ntc_ios_ip_interface_downstream.txt")
    with pytest.raises(PackError, match="Virtual-Access2 must state exactly one IPv4"):
        ios_vrf.parse_ip_interface(raw)
    # SYNTHETIC: the published sample with the cut Virtual-Access2 block removed.
    head, tail = raw.split("Virtual-Access2 is up", 1)
    parsed = ios_vrf.parse_ip_interface(head + tail[tail.index("Serial0/0/0:0"):])
    assert parsed["Serial0/0/0:0"] == ip(ipv4="172.1.1.110/30")
    assert parsed["Virtual-Access1"] == ip(**DISABLED)


# show ip interface: hostile inputs

LAB = ["Loopback101 is up, line protocol is up",
       "  Internet address is 10.201.1.1/24",
       "  Broadcast address is 255.255.255.255",
       "  MTU is 1514 bytes",
       '  VPN Routing/Forwarding "CV_A"',
       "  Associated unicast routing topologies:",
       '        Topology "base", operation state is UP']


def lab(*lines, body=None):
    return "\n".join([*(LAB if body is None else body), *lines]) + "\n"


def test_synthetic_lab_shaped_vrf_member_parses_and_other_detail_is_placed():
    parsed = ios_vrf.parse_ip_interface(lab("  Frobnication is enabled",
                                            '  Tunnel VPN Routing/Forwarding "CV_B"',
                                            "  Downstream VPN Routing/Forwarding"))
    assert parsed == {"Loopback101": ip(ipv4="10.201.1.1/24", vrf="CV_A")}


def with_line(old, new):
    return [new if line == old else line for line in LAB]


@pytest.mark.parametrize(("raw", "reason"), [
    ("ios-01#show ip interface\n" + lab(), "text before the first interface"),
    (lab("% Invalid input detected at '^' marker."), "the device printed an error"),
    (lab(*LAB), "duplicate interface Loopback101"),
    (lab(body=with_line(LAB[0], "Lo101 is up, line protocol is up")),
     'header name \\(type str\\) is not in canonical form'),
    (lab(body=with_line(LAB[0], "loopback101 is up, line protocol is up")),
     "not in canonical form"),
    (lab(body=with_line(LAB[0], "Loopback0101 is up, line protocol is up")),
     "invalid Loopback number"),
    (lab("NVI0 is up, line protocol is up",
         body=with_line(LAB[0], "NVI0 is up, line protocol is up")),
     "duplicate interface NVI0"),
    (lab("  Internet protocol processing disabled"),
     "exactly one IPv4 address line; it states address, disabled"),
    (lab(body=[LAB[0], *LAB[2:]]), "exactly one IPv4 address line; it states none"),
    (lab("  Internet address is 10.201.1.2/24"),
     "exactly one IPv4 address line; it states address, address"),
    (lab(body=with_line(LAB[1], "  Internet address is 10.201.1.1/33")), "invalid address"),
    (lab(body=with_line(LAB[1], "  Internet address is 10.201.1.1/024")), "invalid address"),
    (lab(body=with_line(LAB[1], "  Internet address is 10.201.01.1/24")), "invalid address"),
    (lab(body=with_line(LAB[1], "  Internet address is 10.201.1.1 255.255.255.0")),
     'unrecognized line \\(type str\\)'),
    (lab(body=with_line(LAB[1], "  Internet address will be negotiated using PPP")),
     "unrecognized line"),
    (lab("  Secondary address 10.9.9.9 255.0.0.0"), 'unrecognized line \\(type str\\)'),
    (lab("  Secondary address 10.9.9.9/24", "  Secondary address 10.9.9.9/24"),
     "repeats the secondary address 10.9.9.9/24"),
    (lab("  Secondary address 10.201.1.1/24"), "lists its primary address as a secondary"),
    (lab(body=[*with_line(LAB[1], "  Internet protocol processing disabled"),
               "  Secondary address 10.9.9.9/24"]), "secondary address but no primary"),
    (lab('  VPN Routing/Forwarding "CV_B"'), "repeats the VPN Routing/Forwarding line"),
    (lab(body=with_line(LAB[4], '  VPN Routing/Forwarding "CV A"')),
     "unrecognized VPN Routing/Forwarding line"),
    (lab(body=with_line(LAB[4], "  VPN Routing/Forwarding CV_A")),
     "unrecognized VPN Routing/Forwarding line"),
    (lab(body=with_line(LAB[4], '  VPN Routing/Forwarding "CV_A" (inactive)')),
     "unrecognized VPN Routing/Forwarding line"),
    (lab("  Interface is unnumbered. Using address of Loopback0 (10.0.0.1)"),
     "exactly one IPv4 address line; it states address, unnumbered"),
    (lab(body=[*with_line(LAB[1], "  Interface is unnumbered. Using address of Lo0 (10.0.0.1)"),
               "  Interface is unnumbered. Using address of Lo0 (10.0.0.1)"]),
     "repeats the unnumbered line"),
    (lab(body=with_line(LAB[1], "  Interface is unnumbered. Using address of Lo00 (10.0.0.1)")),
     "invalid Loopback number"),
    (lab(body=with_line(LAB[1],
                        "  Interface is unnumbered. Using address of Loopback0 (10.0.0.01)")),
     "invalid unnumbered address"),
    (lab(body=with_line(LAB[1], "  Interface is unnumbered, using Loopback0")),
     "unrecognized line"),
])
def test_synthetic_hostile_ip_interface_reads_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_ip_interface(raw)


def test_an_unnumbered_interface_from_an_abbreviated_name_is_canonical():
    raw = lab(body=with_line(LAB[1], "  Interface is unnumbered. Using address of Lo0 "
                                     "(10.0.0.1)"))
    assert ios_vrf.parse_ip_interface(raw)["Loopback101"]["unnumbered_from"] == "Loopback0"


@pytest.mark.parametrize("raw", ["", "\n\n", None, b"Loopback0 is up"])
def test_ip_interface_has_no_documented_empty_rendering(raw):
    with pytest.raises(PackError):
        ios_vrf.parse_ip_interface(raw)


# show ipv6 interface: published samples


def six(**changes):
    record = {"status": "up", "protocol": "up", "vrf": None, "unnumbered_from": None,
              "ipv6_state": "enabled", "link_local": None, "link_local_flags": (),
              "ipv6": (), "ipv6_flags": {}, "has_ipv6": True}
    record.update(changes)
    return record


def test_genie_ipv6_sample_with_flags_and_an_unnumbered_interface():
    assert ios_vrf.parse_ipv6_interface(read("published_genie_ios_ipv6_interface.txt")) == {
        "Vlan211": six(link_local="fe80::257:d2ff:fe28:1a71", ipv6=("2001:10::14:1/112",),
                       ipv6_flags={"2001:10::14:1/112": ()}),
        "GigabitEthernet1/0/1": six(
            status="administratively down", protocol="down", ipv6_state="tentative",
            link_local="fe80::257:d2ff:feff:428c", link_local_flags=("TEN",),
            ipv6=("2001:db8:400::1/126", "2001:db8:1:1::1/64", "2001:db8:2:2::2/64",
                  "2001:db8:3:3::3/64", "2001:db8:4:4:257:d2ff:feff:428c/64"),
            ipv6_flags={"2001:db8:400::1/126": ("TEN",), "2001:db8:1:1::1/64": ("TEN",),
                        "2001:db8:2:2::2/64": ("TEN",), "2001:db8:3:3::3/64": ("ANY", "TEN"),
                        "2001:db8:4:4:257:d2ff:feff:428c/64": ("EUI", "TEN")}),
        "GigabitEthernet3": six(link_local="fe80::5054:ff:fe1e:4f2",
                                unnumbered_from="Loopback0", has_ipv6=None),
    }


def test_genie_ipv6_sample_with_no_global_address():
    raw = read("published_genie_ios_ipv6_interface_no_global.txt")
    assert not raw.endswith("\n")
    assert ios_vrf.parse_ipv6_interface(raw) == {"GigabitEthernet0/0/0": six(
        status="administratively down", protocol="down", ipv6_state="tentative",
        link_local="fe80::72ea:1aff:feb5:49b0", link_local_flags=("TEN",), has_ipv6=False)}


def test_csr1kv_ipv6_capture_with_vrf_members():
    raw = read("published_genie_ios_ipv6_interface_vrf.txt")
    # The published capture keeps a blank line and the command echo, which the lab
    # envelope removes; the test removes them the same way.
    lines = raw.split("\n", 2)
    assert lines[:2] == ["", "csr1kv-1#show ipv6 interface "]
    parsed = ios_vrf.parse_ipv6_interface(lines[2])
    assert {name: (record["vrf"], record["ipv6"]) for name, record in parsed.items()} == {
        "GigabitEthernet2": (None, ("2001:db8:8548:1::1/64",)),
        "GigabitEthernet3": ("vrf1", ("2001:db8:888c:1::1/64",)),
        "GigabitEthernet4": (None, ("2001:db8:c56d:1::1/64",)),
        "GigabitEthernet5": ("vrf1", ("2001:db8:c8d1:1::1/64",)),
        "Loopback0": (None, ("2001:1:1::1/128",)),
        "Loopback1": ("vrf1", ("2001:11:11::11/128",)),
    }
    with pytest.raises(PackError, match="text before the first interface"):
        ios_vrf.parse_ipv6_interface(raw)


# show ipv6 interface: hostile inputs

SIX = ["Loopback102 is up, line protocol is up",
       "  IPv6 is enabled, link-local address is FE80::1 ",
       "  No Virtual link-local address(es):",
       "  Global unicast address(es):",
       "    2001:DB8:201:2::1, subnet is 2001:DB8:201:2::/64 ",
       "      valid lifetime 2591911 preferred lifetime 604711",
       "  Joined group address(es):",
       "    FF02::1",
       "  MTU is 1514 bytes",
       '  VPN Routing/Forwarding "CV_A"']


def lab6(*lines, body=None):
    return "\n".join([*(SIX if body is None else body), *lines]) + "\n"


def with6(old, new):
    return [new if line == old else line for line in SIX]


def test_synthetic_lab_shaped_ipv6_vrf_member():
    assert ios_vrf.parse_ipv6_interface(lab6()) == {"Loopback102": six(
        link_local="fe80::1", vrf="CV_A", ipv6=("2001:db8:201:2::1/64",),
        ipv6_flags={"2001:db8:201:2::1/64": ()})}


@pytest.mark.parametrize(("raw", "reason"), [
    (lab6("    2001:DB8:9::1, subnet is 2001:DB8:9::/64"), "global address line outside"),
    (lab6(body=[*SIX[:4], *SIX[6:]]), "the global unicast heading lists no address"),
    (lab6(body=SIX[:4]), "the global unicast heading lists no address"),
    (lab6("  Global unicast address(es):", "    2001:DB8:9::1, subnet is 2001:DB8:9::/64"),
     "states its global unicast addresses twice"),
    (lab6("  No global unicast address is configured"),
     "states its global unicast addresses twice"),
    (lab6(body=[SIX[0], *SIX[2:]]), "states no IPv6 state line"),
    (lab6(body=[*SIX[:3], *SIX[6:]]), "states no global unicast address line"),
    (lab6("  IPv6 is enabled, link-local address is FE80::2"), "repeats the IPv6 state line"),
    (lab6(body=with6(SIX[1], "  IPv6 is disabled")), 'unrecognized line \\(type str\\)'),
    (lab6(body=with6(SIX[1], "  IPv6 is enabled, link-local address is 2001:DB8::1")),
     "is not a link-local address"),
    (lab6(body=with6(SIX[1], "  IPv6 is enabled, link-local address is FE80::1 [TEN/TEN]")),
     'empty or repeated address flags \\(type str\\)'),
    (lab6(body=with6(SIX[4], "    2001:DB8:201:2::1, subnet is 2001:DB8:201:3::/64")),
     "is not in its printed subnet"),
    (lab6(body=with6(SIX[4], "    2001:DB8:201:2::1, subnet is 2001:DB8:201:2::1/64")),
     "invalid address"),
    (lab6(body=with6(SIX[4], "    10.0.0.1, subnet is 10.0.0.0/24")), "invalid address"),
    (lab6(body=with6(SIX[4], "    2001:DB8:201:2::1, subnet is 2001:DB8:201:2::/064")),
     "invalid address"),
    (lab6(body=with6(SIX[4], "    2001:DB8:201:2::1, subnet is 2001:DB8:201:2::/64 [TEN/TEN]")),
     "empty or repeated address flags"),
    (lab6(body=with6(SIX[4], "    2001:DB8:201:2::1, subnet is 2001:DB8:201:2::/64 [TEN/]")),
     "empty or repeated address flags"),
    (lab6(body=[*SIX[:5], "    2001:db8:201:2::1, subnet is 2001:DB8:201:2::/64", *SIX[5:]]),
     "repeats the global address 2001:db8:201:2::1/64"),
    (lab6("  Interface is unnumbered. Using address of Loopback0"),
     "is unnumbered and lists a global address"),
    (lab6(body=with6(SIX[3], "  Global unicast addresses:")), "unrecognized line"),
    (lab6('  VPN Routing/Forwarding "CV_B"'), "repeats the VPN Routing/Forwarding line"),
    ("", "output is empty"),
    ("  IPv6 is enabled, link-local address is FE80::1\n", "text before the first interface"),
])
def test_synthetic_hostile_ipv6_interface_reads_are_refused(raw, reason):
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_ipv6_interface(raw)


def _genie_block(name="GigabitEthernet1/0/1"):
    raw = read("published_genie_ios_ipv6_interface.txt")
    start = raw.index(f"{name} is ")
    end = raw.find("\nGigabitEthernet", start + 1)
    return raw[start:] if end < 0 else raw[start:end + 1]


def test_a_cut_global_address_list_is_refused_not_read_as_a_shorter_one():
    # SYNTHETIC, the merge wave 1 review probe `vrf_ipv6_partial_address.txt`: the
    # published block kept to its first complete global address, then cut right
    # after `subnet is 2001:DB8:1:1::/` on the second.
    block = _genie_block()
    cut = block[:block.index("2001:DB8:1:1::/") + len("2001:DB8:1:1::/")]
    with pytest.raises(PackError, match="not closed by 'Joined group address"):
        ios_vrf.parse_ipv6_interface(cut)
    # The same cut at the end of a complete address line: the list never closes.
    whole_line = block[:block.index("\n", block.index("2001:DB8:1:1::/")) + 1]
    with pytest.raises(PackError, match="ends without 'Joined group address"):
        ios_vrf.parse_ipv6_interface(whole_line)


def test_an_unknown_address_flag_is_named_not_dropped():
    # SYNTHETIC, the merge wave 1 review probe `vrf_ipv6_unknown_flag.txt`: the
    # last global address's `[EUI/TEN]` replaced with `[BOGUS-FLAG]`. The flag is a
    # part on the addresses of that interface; test_vrf_parts.py covers the part.
    block = _genie_block().replace("[EUI/TEN]", "[BOGUS-FLAG]")
    parsed = ios_vrf.parse_ipv6_interface(block)
    [part] = parsed.unreadable
    assert (part.key, part.reason, part.text) == (
        "GigabitEthernet1/0/1", "unknown_word",
        "2001:DB8:4:4:257:D2FF:FEFF:428C, subnet is 2001:DB8:4:4::/64 [BOGUS-FLAG]")
    assert "ipv6" not in parsed["GigabitEthernet1/0/1"]
    # An empty flag is no word: the read is refused.
    with pytest.raises(PackError, match='empty or repeated address flags \\(type str\\)'):
        ios_vrf.parse_ipv6_interface(_genie_block().replace("[EUI/TEN]", "[]"))
    parsed = ios_vrf.parse_ipv6_interface(lab6(body=with6(
        SIX[1], "  IPv6 is enabled, link-local address is FE80::1 [TEN-X]")))
    assert [p.fields for p in parsed.unreadable] == [frozenset({"link_local_flags"})]


@pytest.mark.parametrize(("body", "reason"), [
    ([*SIX[:6], "  MTU is 1514 bytes"], "not closed by 'Joined group address"),
    ([*SIX[:6], "    2001:DB8:201:3::1, subnet is 2001:DB8:201:3::"],
     "not closed by 'Joined group address"),
    ([*SIX[:5], "    2001:DB8:201:3::1 subnet is 2001:DB8:201:3::/64", *SIX[6:]],
     "not closed by 'Joined group address"),
    (SIX[:5], "ends without 'Joined group address"),
    (SIX[:6], "ends without 'Joined group address"),
])
def test_the_global_address_list_needs_its_closing_line(body, reason):
    # SYNTHETIC: lab-shaped blocks whose address list is cut or runs into other text.
    with pytest.raises(PackError, match=reason):
        ios_vrf.parse_ipv6_interface(lab6(body=body))
