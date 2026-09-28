"""The shared interface name canonicalizer and its per-platform tables."""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.interface_types import (
    LOGICAL_NUMBER,
    InterfaceType,
    NameTable,
)
from ansible_collections.converg.verify.plugins.plugin_utils.interfaces import (
    InterfaceNameError,
    canonical,
    certification,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import (
    eos,
    ios,
    ios_interfaces,
)

ROOT = Path(__file__).resolve().parents[2]
IOS = ios.PLATFORM.platform
EOS = eos.PLATFORM.platform


@pytest.mark.parametrize(("platform", "name", "expected"), [
    (IOS, "GigabitEthernet2", "GigabitEthernet2"),
    (IOS, "Gi3", "GigabitEthernet3"),
    (IOS, "Gi0/0/0.110", "GigabitEthernet0/0/0.110"),
    (IOS, "Te0/1/2.1042", "TenGigabitEthernet0/1/2.1042"),
    (IOS, "Twe1/0/13", "TwentyFiveGigE1/0/13"),
    (IOS, "Fo1/0/1", "FortyGigabitEthernet1/0/1"),
    (IOS, "Hu0/0/1", "HundredGigE0/0/1"),
    (IOS, "Po5", "Port-channel5"),
    (IOS, "Port-Channel5", "Port-channel5"),
    (IOS, "Lo239", "Loopback239"),
    (IOS, "lo101", "Loopback101"),
    (IOS, "Vl300", "Vlan300"),
    (IOS, "Tu1", "Tunnel1"),
    (IOS, "Null0", "Null0"),
    (IOS, "GigabitEthernet 2", "GigabitEthernet2"),
    (IOS, "Gig2", "GigabitEthernet2"),
    (IOS, "GE2", "GigabitEthernet2"),
    (IOS, "vl110", "vasileft110"),
    (IOS, "vr92", "vasiright92"),
    (IOS, "vasileft110", "vasileft110"),
    (IOS, "BD106", "BDI106"),
    (IOS, "BDI106", "BDI106"),
    (IOS, "Fa0/0", "FastEthernet0/0"),
    (IOS, "FastEthernet0/0", "FastEthernet0/0"),
    (IOS, "Et0/0.103", "Ethernet0/0.103"),
    (IOS, "Eth1/1", "Ethernet1/1"),
    (IOS, "Se0/0/0:0", "Serial0/0/0:0"),
    (IOS, "Serial1/0/2:0", "Serial1/0/2:0"),
    (IOS, "Vi2.1", "Virtual-Access2.1"),
    (IOS, "TwoH1/0/1", "TwoHundredGigabitEthernet1/0/1"),
    (IOS, "Fif1/0/1", "FiftyGigE1/0/1"),
    (IOS, "Fifty1/0/1", "FiftyGigabitEthernet1/0/1"),
    (IOS, "pw1", "pseudowire1"),
    (IOS, "mgmt0", "mgmt0"),
    (IOS, "tu5", "Tunnel5"),
    (IOS, "PO5", "Port-channel5"),
    (EOS, "Ethernet1", "Ethernet1"),
    (EOS, "ethernet1", "Ethernet1"),
    (EOS, "Et2", "Ethernet2"),
    (EOS, "Ethernet3/1", "Ethernet3/1"),
    (EOS, "Po6", "Port-Channel6"),
    (EOS, "port-channel6", "Port-Channel6"),
    (EOS, "Ma0", "Management0"),
    (EOS, "Management1/1", "Management1/1"),
    (EOS, "Tunnel1", "Tunnel1"),
    (EOS, "Vxlan1", "Vxlan1"),
    (EOS, "Vx1", "Vxlan1"),
    (EOS, "vxlan1", "Vxlan1"),
    (EOS, "Vl4097", "Vlan4097"),
    (EOS, "Management1", "Management1"),
    ("ios", "Gi2", "GigabitEthernet2"),
    ("eos", "Lo0", "Loopback0"),
])
def test_each_declared_form_reaches_the_canonical_name(platform, name, expected):
    assert canonical(platform, name) == expected


@pytest.mark.parametrize(("platform", "name", "reason"), [
    (IOS, "VL110", "not recognised"),
    (IOS, "GI2", "not recognised"),
    (IOS, "Vl0/1", "invalid Vlan number"),
    (IOS, "Bundle-Ether1", "not recognised"),
    (IOS, "BE1", "not recognised"),
    (IOS, "Ten-GigabitEthernet1/0/1", "not recognised"),
    (IOS, "BAGG1", "not recognised"),
    (IOS, "Giga2", "not recognised"),
    (IOS, "Serial0/0/0:00", "invalid Serial number"),
    (IOS, "Gi0/0/0:0", "invalid GigabitEthernet number"),
    (IOS, "Tunnel1.1", "invalid Tunnel number"),
    (IOS, "Loopback01", "invalid Loopback number"),
    (IOS, "Loopback1/0", "invalid Loopback number"),
    (IOS, "Gi2 ", "invalid GigabitEthernet number"),
    (IOS, "Gi0/0/0/0/1", "invalid GigabitEthernet number"),
    (IOS, "GigabitEthernet  2", "not recognised"),
    (EOS, "Gi2", "not recognised"),
    (EOS, "Eth1", "not recognised"),
    (EOS, "PO6", "not recognised"),
    (EOS, "pO6", "not recognised"),
    (EOS, "Tu1", "not recognised"),
    (EOS, "Nve1", "not recognised"),
    (EOS, "Management0.1", "invalid Management number"),
    (EOS, "eth1", "not recognised"),
    (EOS, "", "not recognised"),
    (EOS, "Ethernet", "not recognised"),
    (EOS, "1", "not recognised"),
])
def test_unrecognised_or_ambiguous_forms_are_refused(platform, name, reason):
    with pytest.raises(InterfaceNameError, match=reason):
        canonical(platform, name)


@pytest.mark.parametrize(("platform", "name"), [
    ("junos", "ge-0/0/0"), (None, "Gi2"), (IOS, None), (IOS, 2), (EOS, b"Ethernet1"),
])
def test_unknown_platforms_and_non_text_names_are_refused(platform, name):
    with pytest.raises(InterfaceNameError):
        canonical(platform, name)


def test_only_committed_captures_certify_a_form():
    spelled = certification(IOS, "GigabitEthernet2")
    assert spelled.certified and spelled.canonical == "GigabitEthernet2"
    assert (ROOT / spelled.capture).is_file()
    assert "GigabitEthernet2" in (ROOT / spelled.capture).read_text()
    eos_spelled = certification(EOS, "Ethernet1")
    assert eos_spelled.certified and "Ethernet1" in (ROOT / eos_spelled.capture).read_text()
    for platform, name in ((IOS, "Loopback0"), (EOS, "Loopback0"), (EOS, "Management0")):
        result = certification(platform, name)
        assert result.certified and name in (ROOT / result.capture).read_text().split()

    uncertified = certification(IOS, "Gig2")
    assert not uncertified.certified and uncertified.capture is None and uncertified.pair is None
    assert "`Gig` and `GE`" in uncertified.needs
    assert not certification(IOS, "Te0/1/2").certified
    assert not certification(EOS, "Vx1").certified


@pytest.mark.parametrize(("platform", "short", "long"), [
    (IOS, "Gi1", "GigabitEthernet1"),
    (IOS, "Lo101", "Loopback101"),
    (IOS, "vl1", "vasileft1"),
    (EOS, "Et1", "Ethernet1"),
    (EOS, "Lo101", "Loopback101"),
    (EOS, "Ma0", "Management0"),
    (EOS, "Vl4097", "Vlan4097"),
])
def test_a_certified_abbreviation_names_both_captures_of_one_session(platform, short, long):
    result = certification(platform, short)
    assert result.certified and result.canonical == long
    printed = (ROOT / result.capture).read_text().replace(",", " ").split()
    assert short in printed and long not in printed
    assert f'"{long}"' in (ROOT / result.pair).read_text() or \
        long in (ROOT / result.pair).read_text().split()


@pytest.mark.parametrize(("platform", "name"), [
    (IOS, "vasileft1"), (EOS, "Vxlan1"), (EOS, "Vlan4097"),
])
def test_capture_certified_spellings(platform, name):
    result = certification(platform, name)
    assert result.certified and name in (ROOT / result.capture).read_text()


def test_vxlan_is_printed_in_full_in_every_read_of_the_capture():
    captures = ROOT / "tests" / "unit" / "fixtures" / "veos-vxlan-2026-09-28" / "applied"
    detail = json.loads((captures / "show-interfaces-vxlan1.json").read_text())
    assert list(detail["interfaces"]) == ["Vxlan1"]
    assert detail["interfaces"]["Vxlan1"]["hardware"] == "vxlan"
    assert (captures / "show-interfaces-vxlan1.txt").read_text().startswith(
        "Vxlan1 is up, line protocol is up (connected)\n  Hardware is Vxlan\n")
    assert "interface Vxlan1\n" in (captures / "rc-section-interface-anchored.txt").read_text()
    printed = "".join(path.read_text() for path in captures.iterdir())
    assert "Vx1" not in printed.replace("Vxlan1", "")


def test_an_unknown_type_is_told_apart_from_a_malformed_name():
    with pytest.raises(interfaces.UnknownInterfaceType) as caught:
        canonical(EOS, "Nve1")
    assert (caught.value.kind, caught.value.name) == ("Nve", "Nve1")
    for platform, name in ((EOS, "Management0.1"), (IOS, "Loopback01"), (IOS, "1"),
                           (IOS, None), ("junos", "ge-0/0/0")):
        with pytest.raises(InterfaceNameError) as caught:
            canonical(platform, name)
        assert not isinstance(caught.value, interfaces.UnknownInterfaceType)


@pytest.mark.parametrize("name", ["ethernet1", "ETHERNET1", "Ethernet 1", "et1"])
def test_intake_forms_are_never_certified_by_a_read_capture(name):
    result = certification(EOS, name)
    assert result.canonical == "Ethernet1" and not result.certified
    assert "module run" in result.needs


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_every_table_entry_is_certified_or_names_its_capture(platform):
    for entry in interfaces.table(platform).types:
        for capture in (entry.spelling_capture, entry.abbreviation_capture,
                        entry.abbreviation_pair):
            assert capture is None or (ROOT / capture).is_file()
        assert (entry.abbreviation_capture is None) == (entry.abbreviation_pair is None)
        assert entry.certifies and entry.source


def test_an_abbreviation_capture_needs_its_same_session_pair():
    with pytest.raises(ValueError, match="canonical pair"):
        InterfaceType("Loopback", ("Lo",), LOGICAL_NUMBER, abbreviation_capture="x")
    with pytest.raises(ValueError, match="no abbreviation"):
        InterfaceType("Null", (), LOGICAL_NUMBER, abbreviation_capture="x",
                      abbreviation_pair="y")


FIXTURES = ROOT / "tests" / "unit" / "fixtures"


def test_every_genie_generic_key_is_declared_for_ios_or_excluded_with_a_reason():
    harvested = json.loads(
        (FIXTURES / "published_genie_intf_abbreviations_generic.json").read_text())
    declared = {entry.canonical: entry for entry in interfaces.table(IOS).types}
    for key, full in harvested.items():
        if key in ios_interfaces.EXCLUDED:
            assert ios_interfaces.EXCLUDED[key]
            continue
        entry = declared[full]
        assert key == entry.canonical or key in entry.abbreviations, key
    expected = {full for key, full in harvested.items() if key not in ios_interfaces.EXCLUDED}
    assert set(declared) == expected, "every IOS type comes from the harvested table"
    assert set(ios_interfaces.EXCLUDED) <= set(harvested)


def _table(*types):
    return NameTable("example.os", types)


@pytest.mark.parametrize(("tables", "reason"), [
    ((_table(InterfaceType("Loop", ("Lo",), LOGICAL_NUMBER)),
      _table(InterfaceType("Tun", ("Tu",), LOGICAL_NUMBER))), "duplicate interface name table"),
    ((_table(InterfaceType("Loop", (), LOGICAL_NUMBER),
             InterfaceType("LOOP", (), LOGICAL_NUMBER)),), "collide ignoring case"),
    ((_table(InterfaceType("Loop", ("Lo",), LOGICAL_NUMBER),
             InterfaceType("Local", ("Lo",), LOGICAL_NUMBER)),), "abbreviations collide"),
    ((_table(InterfaceType("Loop", ("Tun",), LOGICAL_NUMBER),
             InterfaceType("Tun", (), LOGICAL_NUMBER)),), "another type's canonical name"),
])
def test_table_declarations_that_could_match_two_types_are_refused(tables, reason):
    with pytest.raises(ValueError, match=reason):
        interfaces._build(tables)


def test_an_exact_form_wins_over_a_fold_and_a_shared_fold_is_refused(monkeypatch):
    assert canonical(IOS, "Vl5") == "Vlan5" and canonical(IOS, "vl5") == "vasileft5"
    # SYNTHETIC table: two types whose abbreviations fold to the same spelling.
    registry = interfaces._build((NameTable(IOS, (
        InterfaceType("Vlan", ("Vl",), LOGICAL_NUMBER),
        InterfaceType("Virtual", ("VL",), LOGICAL_NUMBER))),))
    monkeypatch.setattr(interfaces, "_REGISTRY", registry)
    assert canonical(IOS, "Vl5") == "Vlan5" and canonical(IOS, "VL5") == "Virtual5"
    with pytest.raises(InterfaceNameError, match="ambiguous: Vlan, Virtual"):
        canonical(IOS, "vl5")
