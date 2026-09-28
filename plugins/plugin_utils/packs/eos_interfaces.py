# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS interface name table.

genieparser has no EOS table. The EOS types it shares with its generic table
(Ethernet, Port-Channel, Loopback, Vlan, Tunnel) are declared here with the short
forms EOS prints in its text reads; Management comes from published cEOS output.
A Cisco-only short form in the genieparser table (`Eth`, `PO`) is not an EOS
rendering and is not declared. Tunnel has no short form until a capture shows one.
Vxlan comes from the vEOS-lab 4.36.1F capture of `interface Vxlan1` (2026-09-28):
the device prints `Vxlan1` in every read, and no read prints a short form, so `Vx`
is declared and stays uncertified.

Certified abbreviations: `Et`, `Lo` and `Ma` by one VRF capture session on cEOS
4.32.0F (`show vrf` text prints `Et1, Lo0, Lo101, Ma0`; `show vrf | json` in the same
session prints the canonical names), and `Vl` by the vEOS-lab 4.36.1F Vxlan
capture (`show vrf` text prints `Vl4097` beside `show vrf | json` printing
`Vlan4097`). Canonical spellings: Ethernet by the committed OSPF capture, Loopback
and Management by the day 0 `show ip interface brief` capture, Vlan and Vxlan by
the vEOS Vxlan capture. Each entry names the capture that would certify the rest.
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
# One VRF capture session on cEOS 4.32.0F: `show vrf` text, then `show vrf | json`.
_LE1_SHORT = "tests/unit/fixtures/vrf-captures-2026-09-28/LE1__eos__060__LE1-02-show-vrf.txt"
_LE1_LONG = "tests/unit/fixtures/vrf-captures-2026-09-28/LE1__eos__059__LE1-01-show-vrf-json.txt"
# The Vxlan capture on vEOS-lab 4.36.1F, one session.
_VX = "tests/unit/fixtures/veos-vxlan-2026-09-28/applied/"

TABLE = NameTable(
    platform=PLATFORM.platform,
    types=(
        InterfaceType("Ethernet", ("Et",), slot_number(2),
                      spelling_capture="tests/unit/fixtures/eos_ospf_neighbor_full.json",
                      abbreviation_capture=_LE1_SHORT, abbreviation_pair=_LE1_LONG,
                      certifies="certified by one cEOS VRF capture session (`Et1` beside "
                                "`Ethernet1`)",
                      source=_GENIE),
        InterfaceType("Port-Channel", ("Po",), BUNDLE_NUMBER,
                      certifies="an EOS text read that prints Po6 in the same session as "
                                "`show interfaces Port-Channel6 | json`; `show port-channel "
                                "summary` is not an EOS command",
                      source=_GENIE),
        InterfaceType("Loopback", ("Lo",), LOGICAL_NUMBER, spelling_capture=_BRIEF,
                      abbreviation_capture=_LE1_SHORT, abbreviation_pair=_LE1_LONG,
                      certifies="certified by one cEOS VRF capture session (`Lo101` beside "
                                "`Loopback101`)",
                      source=_GENIE),
        InterfaceType("Vlan", ("Vl",), LOGICAL_NUMBER,
                      spelling_capture=_VX + "show-vrf.json",
                      abbreviation_capture=_VX + "show-vrf.txt",
                      abbreviation_pair=_VX + "show-vrf.json",
                      certifies="certified on vEOS-lab 4.36.1F (`Vl4097` beside `Vlan4097`); "
                                "a cEOS 4.32.0F capture of an SVI adds that version",
                      source=_GENIE),
        InterfaceType("Vxlan", ("Vx",), LOGICAL_NUMBER,
                      spelling_capture=_VX + "show-interfaces-vxlan1.json",
                      certifies="`Vx`: no EOS read printed a short form in the Vxlan capture; "
                                "a read that prints one certifies it",
                      source="vEOS-lab 4.36.1F capture of `interface Vxlan1`, 2026-09-28"),
        InterfaceType("Tunnel", (), LOGICAL_NUMBER,
                      certifies="a tunnel interface printed by `show ip interface | json`",
                      source="type in genieparser Common.convert_intf_name generic table "
                             "at 9a2df6a"),
        InterfaceType("Management", ("Ma",), slot_number(1, subinterface=False),
                      spelling_capture=_BRIEF,
                      abbreviation_capture=_LE1_SHORT, abbreviation_pair=_LE1_LONG,
                      certifies="certified by one cEOS VRF capture session (`Ma0` beside "
                                "`Management0`)",
                      source="published cEOS 4.36 `show vrf | json` (batfish lab-validation)"),
    ),
)
