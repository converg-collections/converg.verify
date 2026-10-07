"""The shared `platform.interfaces` block parser on IOS-XE and EOS.

The two excerpt fixtures are the interface blocks cut from day 0 `show running-config`
captures on ios-01 and eos-01 (see CAPTURE-NOTES.md). They are not the section read's
output: that framing is P-I9 and the eos-01 section capture. Inputs named SYNTHETIC are
written or derived in the test and are never device output.
"""
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, interface_blocks, ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / "fixtures"
IOS_EXCERPT = (FIXTURES / "ios_interfaces_running_config_excerpt.txt").read_text(encoding="utf-8")
EOS_EXCERPT = (FIXTURES / "eos_interfaces_running_config_excerpt.txt").read_text(encoding="utf-8")


def test_the_ios_01_blocks_project_declared_fields():
    blocks = interface_blocks.parse_ios_blocks(IOS_EXCERPT)

    assert len(blocks) == 9
    assert blocks["Loopback9"] == interface_blocks.empty_record()
    assert blocks["GigabitEthernet1"] == {
        **interface_blocks.empty_record(), "vrf_forwarding": "clab-mgmt"}


def test_the_eos_01_blocks_include_empty_ones():
    blocks = interface_blocks.parse_eos_blocks(EOS_EXCERPT)

    assert list(blocks) == ["Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Loopback0",
                            "Loopback1", "Loopback2", "Loopback9", "Management0"]
    assert blocks["Ethernet2"] == interface_blocks.empty_record()
    assert blocks["Ethernet1"] == interface_blocks.empty_record()


def test_blocks_without_separators_parse_the_same():
    # SYNTHETIC: the ios-01 excerpt without its `!` lines, in case the section read
    # drops them (P-I9).
    bare = "\n".join(line for line in IOS_EXCERPT.splitlines() if line != "!")
    assert interface_blocks.parse_ios_blocks(bare) == interface_blocks.parse_ios_blocks(
        IOS_EXCERPT)


def test_sub_mode_lines_never_enter_the_projection():
    # SYNTHETIC: an EOS interface with a sub-mode two levels deep.
    blocks = interface_blocks.parse_eos_blocks(
        "interface Ethernet1\n   description uplink\n   evpn ethernet-segment\n"
        "      identifier 0011:2233:4455:6677:8899\n   no switchport\n!\n")
    assert blocks["Ethernet1"] == interface_blocks.empty_record()


def test_an_ios_serial_subinterface_mode_word_is_not_part_of_the_name():
    blocks = interface_blocks.parse_ios_blocks("interface Serial0/0.1 point-to-point\n"
                                               " ip address 192.0.2.1 255.255.255.252\n")
    assert list(blocks) == ["Serial0/0.1"]
    with pytest.raises(PackError, match="line outside any interface block"):
        interface_blocks.parse_eos_blocks("interface Ethernet1 point-to-point\n")


def test_empty_output_has_no_interfaces():
    assert interface_blocks.parse_ios_blocks("") == {}


@pytest.mark.parametrize("parse", [interface_blocks.parse_ios_blocks,
                                   interface_blocks.parse_eos_blocks])
@pytest.mark.parametrize(("text", "reason"), [
    ("interface Gi2\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 1\n",
     "line outside any interface block"),
    ("interface Gi2\n!\n ip access-group A in\n", "indented line outside any interface block"),
    (" ip access-group A in\n", "indented line outside any interface block"),
    ("interface Gi2\ninterface Gi2\n", "duplicate interface"),
    ("interface Gi2\n   description x\n ip access-group A in\n",
     "line indented less than its first line"),
    ("Building configuration...\ninterface Gi2\n", "line outside any interface block"),
    ("interface\n", "line outside any interface block"),
    ("system control-plane\n   ip access-group CP in\n", "line outside any interface block"),
])
def test_hostile_inputs_refuse_the_read(parse, text, reason):
    with pytest.raises(PackError, match=reason):
        parse(text)


def test_non_text_is_refused():
    with pytest.raises(PackError, match="not text"):
        interface_blocks.parse_eos_blocks(None)


def test_the_parsers_are_listed_by_platform():
    assert interface_blocks.PARSERS == {
        ios.PLATFORM.platform: interface_blocks.parse_ios_blocks,
        eos.PLATFORM.platform: interface_blocks.parse_eos_blocks,
    }
    assert interface_blocks.PLATFORM_INTERFACES == "platform.interfaces"
