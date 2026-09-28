# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS interface name table.

genieparser has no EOS table. The EOS types it shares with its generic table
(Ethernet, Port-Channel, Loopback, Vlan, Tunnel) are declared here with the short
forms EOS prints in its text reads; Management comes from published cEOS output.
A Cisco-only short form in the genieparser table (`Eth`, `PO`) is not an EOS
rendering and is not declared. Tunnel has no short form until a capture shows one.

No abbreviation is certified: no committed capture prints one interface in both
forms yet. The canonical spelling of Ethernet is certified by the committed OSPF
capture, and Loopback and Management by the day 0 `show ip interface brief`
capture. Each entry names the capture that would certify the rest.
"""
from ansible_collections.converg.verify.plugins.plugin_utils.interface_types import (
    BUNDLE_NUMBER,
    LOGICAL_NUMBER,
    InterfaceType,
    NameTable,
    slot_number,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_GENIE = ("type in genieparser Common.convert_intf_name generic table at 9a2df6a; "
          "short form from EOS text reads")
_BRIEF = "tests/unit/fixtures/eos_ip_interface_brief_day0.txt"

TABLE = NameTable(
    platform=PLATFORM.platform,
    types=(
        InterfaceType("Ethernet", ("Et",), slot_number(2),
                      spelling_capture="tests/unit/fixtures/eos_ospf_neighbor_full.json",
                      certifies="a bundle capture: `show lacp neighbor` (Et2) in the same "
                                "session as `show interfaces Ethernet2 | json`",
                      source=_GENIE),
        InterfaceType("Port-Channel", ("Po",), BUNDLE_NUMBER,
                      certifies="a bundle capture: `show port-channel summary` (Po6) in the same "
                                "session as `show interfaces Port-Channel6 | json`",
                      source=_GENIE),
        InterfaceType("Loopback", ("Lo",), LOGICAL_NUMBER, spelling_capture=_BRIEF,
                      certifies="a VRF capture: `show vrf` text (Lo101) in the same session as "
                                "`show vrf | json`",
                      source=_GENIE),
        InterfaceType("Vlan", ("Vl",), LOGICAL_NUMBER,
                      certifies="an SVI printed by `show vrf` text and `show vrf | json`",
                      source=_GENIE),
        InterfaceType("Tunnel", (), LOGICAL_NUMBER,
                      certifies="a tunnel interface printed by `show ip interface | json`",
                      source="type in genieparser Common.convert_intf_name generic table "
                             "at 9a2df6a"),
        InterfaceType("Management", ("Ma",), slot_number(1, subinterface=False),
                      spelling_capture=_BRIEF,
                      certifies="a baseline capture: `show vrf` text (Ma0) in the same session as "
                                "`show vrf | json` (Management0)",
                      source="published cEOS 4.36 `show vrf | json` (batfish lab-validation)"),
    ),
)
