# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS-XE interface name table.

Every type and abbreviation is harvested from the `generic` table of genieparser's
`Common.convert_intf_name` (`src/genie/libs/parser/utils/common.py` at commit
`9a2df6a`), the table genieparser's IOS-XE parsers use. `EXCLUDED` lists the keys
of that table not taken, each with the reason; the test suite checks that every
key of the committed extract is either declared here or excluded.

Three abbreviations are certified by one VRF capture session on c8000v 17.06.05:
`show ip vrf interfaces` prints `Gi1`, `Lo101` and `vl1`, and `show ip interface
brief` in the same session prints `GigabitEthernet1`, `Loopback101` and
`vasileft1`. The canonical spelling of GigabitEthernet is also certified by the
committed OSPF capture, and Loopback by the day 0 `show ip interface brief`
capture. Each other entry names the capture that would certify it.
"""
from ansible_collections.converg.verify.plugins.plugin_utils.interface_types import (
    BUNDLE_NUMBER,
    LOGICAL_NUMBER,
    InterfaceType,
    NameTable,
    slot_number,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_PHYSICAL = slot_number(3)
_GENIE = "genieparser Common.convert_intf_name generic table at 9a2df6a"
_NO_PORTS = "a platform with ports of this type; the c8000v lab has none"
_NO_LAB = "a platform that has this interface type; the c8000v lab has none"
_BRIEF = "tests/unit/fixtures/ios_ip_interface_brief_day0.txt"
_VRF = "tests/unit/fixtures/vrf-captures-2026-09-28/"
# One VRF capture session: the short forms, then the canonical names.
_SHORT_CAPTURE = _VRF + "LI10__ios__002__LI10-00-show-ip-vrf-interfaces.txt"
_CANONICAL_CAPTURE = _VRF + "LI10__ios__003__LI10-01-show-ip-interface-brief.txt"


def _genie(canonical, abbreviations, number, certifies=_NO_PORTS, **captures):
    return InterfaceType(canonical, abbreviations, number, certifies=certifies,
                         source=_GENIE, **captures)


TABLE = NameTable(
    platform=PLATFORM.platform,
    types=(
        _genie("GigabitEthernet", ("Gi", "Gig", "GE"), _PHYSICAL,
               spelling_capture="tests/unit/fixtures/ios_ospf_neighbor_full.txt",
               abbreviation_capture=_SHORT_CAPTURE, abbreviation_pair=_CANONICAL_CAPTURE,
               certifies="`Gig` and `GE`: a read that prints them; c8000v prints `Gi`"),
        _genie("FastEthernet", ("Fa", "Fas"), _PHYSICAL),
        _genie("Ethernet", ("Et", "Eth"), _PHYSICAL),
        _genie("Service-Ethernet", ("SEth",), _PHYSICAL),
        _genie("TwoGigabitEthernet", ("Tw", "Two"), _PHYSICAL),
        _genie("FiveGigabitEthernet", ("Fi", "Fiv"), _PHYSICAL),
        _genie("TenGigabitEthernet", ("Te", "Ten"), _PHYSICAL),
        _genie("TwentyFiveGigE", ("Twe",), _PHYSICAL),
        _genie("FortyGigabitEthernet", ("Fo", "For"), _PHYSICAL),
        _genie("FiftyGigE", ("Fif",), _PHYSICAL),
        _genie("FiftyGigabitEthernet", ("Fifty",), _PHYSICAL),
        _genie("HundredGigE", ("Hu", "Hun"), _PHYSICAL),
        _genie("TwoHundredGigabitEthernet", ("TwoH",), _PHYSICAL),
        _genie("FourHundredGigE", ("Fou",), _PHYSICAL),
        _genie("Wlan-GigabitEthernet", ("Wl",), _PHYSICAL),
        _genie("Port-channel", ("Po", "PO"), BUNDLE_NUMBER,
               certifies="a bundle capture: `show etherchannel summary` (Po5) in the same "
                         "session as `show running-config interface Port-channel5`"),
        _genie("Loopback", ("Lo", "lo"), LOGICAL_NUMBER, spelling_capture=_BRIEF,
               abbreviation_capture=_SHORT_CAPTURE, abbreviation_pair=_CANONICAL_CAPTURE,
               certifies="`lo`: a read that prints it; c8000v prints `Lo`"),
        _genie("Vlan", ("Vl",), LOGICAL_NUMBER,
               certifies="an SVI on a switching platform; the c8000v lab has none"),
        _genie("Tunnel", ("Tu", "tu"), LOGICAL_NUMBER,
               certifies="a tunnel interface printed by `show vrf detail` and "
                         "`show ip interface`"),
        _genie("Null", (), LOGICAL_NUMBER,
               certifies="a VRF IPv6 capture: `show ipv6 route vrf CV_A connected`, if it prints "
                         "FF00::/8 via Null0"),
        _genie("BDI", ("BD",), LOGICAL_NUMBER,
               certifies="a bridge-domain interface printed by `show vrf detail`; "
                         "the Genie sample prints `BD106`"),
        _genie("vasileft", ("vl",), LOGICAL_NUMBER, spelling_capture=_CANONICAL_CAPTURE,
               abbreviation_capture=_SHORT_CAPTURE, abbreviation_pair=_CANONICAL_CAPTURE,
               certifies="certified by one c8000v VRF capture session (`vl1` beside "
                         "`vasileft1`)"),
        _genie("vasiright", ("vr",), LOGICAL_NUMBER,
               certifies="the vasileft capture with a vasiright pair, if the platform accepts it"),
        _genie("Serial", ("Se", "Ser"), slot_number(3, channel=True), certifies=_NO_LAB),
        _genie("ATM", ("AT",), _PHYSICAL, certifies=_NO_LAB),
        _genie("HSSI", ("Hs",), _PHYSICAL, certifies=_NO_LAB),
        _genie("Cellular", ("Ce",), _PHYSICAL, certifies=_NO_LAB),
        _genie("Dialer", ("Di",), LOGICAL_NUMBER, certifies=_NO_LAB),
        _genie("Virtual-Access", ("Vi",), BUNDLE_NUMBER, certifies=_NO_LAB),
        _genie("Virtual-PPP", ("Vp",), LOGICAL_NUMBER, certifies=_NO_LAB),
        _genie("pseudowire", ("pw",), LOGICAL_NUMBER, certifies=_NO_LAB),
        _genie("mgmt", (), LOGICAL_NUMBER, certifies=_NO_LAB),
    ),
)

# Keys of the genieparser generic table that are not IOS-XE interface types.
EXCLUDED = {
    "BE": "Bundle-Ether is an IOS-XR type; genieparser's own iosxr table declares it",
    "M-E": "M-Ethernet is a Comware type (the source comment says comware)",
    "BAGG": "Bridge-Aggregation is a Comware type (the source comment says comware)",
    "Ten-GigabitEthernet": "an HP spelling of TenGigabitEthernet (the source comment says "
                           "HP); IOS-XE prints TenGigabitEthernet, which is declared",
}
