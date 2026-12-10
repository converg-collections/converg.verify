# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS IPv6 address slots read what was configured, not what the device generated.

`show ipv6 interface` prints the addresses an interface uses. IOS gives every IPv6
interface an automatic link-local address, and prints the address it builds from an
`eui-64` prefix in the global list. Neither was configured. The link-local slot is
read from the configuration (`vrf.ipv6_config`), and an address printed with the
`EUI` flag is not an explicit address. The captures are from the lab session of
2026-12-09 (fixtures/ios-ipv6-2026-12-09/README.md).
"""
import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest
import vrf_address_support
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_seal_logic import HOSTVARS
from test_vrf_routed import details
from vrf_address_support import ADDRESS, address_fields, l3_task, run_addresses

IOS = 'cisco.ios.ios'
LAB = Path(__file__).parent / 'fixtures/ios-ipv6-2026-12-09'
OLDER = Path(__file__).parent / 'fixtures/vrf-captures-2026-10-07'
CONFIG_READ = 'vrf.ipv6_config'
CONFIG = 'show running-config | include ^interface|ipv6 address'
# SHA-256 of each capture file in the lab records, which is the fixture without its first line.
SOURCES = {
    'pre-config.txt': 'fa68af4f3f0863e2bed5c1770aada09b47071a091820dbc2efe839c872c00cb2',
    'generated-config.txt': '362309dd433275b895a23712a3d511e7eb832fb8e6bb8cfc2c7ea3c1e607e684',
    'explicit-config.txt': '4763e3006576dfd830597d74faf16b98f6b01e0b1fa737091a4bde29663b2f0d',
    'link-local-config.txt': 'eba1bb2d069f3322dad1082b82aa40495e629853cf8c50537aa1015461a8260e',
    'generated-ipv6-interface.txt': '016704d40934d967aa4bccfefb723da9f4a9b4dfe1368be1399566ad04754d56',
    'explicit-ipv6-interface.txt': '3890cb339157449ba8b7d5ea2dbefe36747d425d97f1783f0a33e4b96c8d9dde',
    'link-local-ipv6-interface.txt': '65f9f27b3d2db4c56a08de0a55c3ce9c8f007953175cd4f91b62366a873b2f14',
}
INTERFACES = {'Loopback0', 'Loopback106', *(f'GigabitEthernet{n}' for n in range(1, 6))}
RUNS = ('generated', 'explicit', 'link-local')
# Stands in for the device output of the two reads the replay takes from the recorded run.
RECORDED = '<the value converg recorded in this run>'


def capture(name):
    """The device output of one capture: the lines after its `# ----` header line."""
    header, mark, body = (LAB / name).read_text().partition('# ----\n')
    assert mark and header.startswith('# source: lab session 2026-12-09, capture '), name
    return body


def parse(raw):
    """The read as converg observes it: the records and the parts, always a ParseResult."""
    read = bindings.declared_read(IOS, CONFIG_READ)
    assert read is not None, 'the IOS IPv6 configuration read is not declared'
    return read.parse(raw)


def with_line(text, after, line):
    """Insert `line` after the first line equal to `after`."""
    lines = text.splitlines(keepends=True)
    index = lines.index(after + '\n') + 1
    return ''.join(lines[:index] + [line + '\n'] + lines[index:])


def test_fixtures_are_the_lab_captures():
    for name, digest in SOURCES.items():
        source = (LAB / name).read_bytes().split(b'\n', 1)[1]
        assert hashlib.sha256(source).hexdigest() == digest, name


def test_the_older_capture_set_has_the_lines_the_include_filter_prints():
    # The September capture set has no include read; its stand-in keeps the lines of the
    # interface blocks that the filter prints, so it must stay exactly that.
    blocks = (OLDER / 'interfaces-ios.txt').read_text().splitlines(keepends=True)
    kept = ''.join(line for line in blocks if line.startswith('interface') or 'ipv6 address' in line)
    assert (OLDER / 'ipv6-config-ios.txt').read_text() == kept
    assert parse(kept).value == {name: {'key': name, 'present': True, 'ipv6_link_local': None}
                                 for name in ('Loopback101', 'Loopback102', 'GigabitEthernet1')}


# The configuration read


@pytest.mark.parametrize('run,link_local', [('generated', None), ('explicit', None), ('link-local', 'fe80::206')])
def test_link_local_is_the_configured_address(run, link_local):
    result = parse(capture(f'{run}-config.txt'))
    parsed = result.value
    # The capture prints FE80::206 in upper case; the value is compressed lower case,
    # as the operational read writes it.
    assert result.unreadable == ()
    assert set(parsed) == INTERFACES
    assert parsed['Loopback106'] == {'key': 'Loopback106', 'present': True, 'ipv6_link_local': link_local}
    assert {name: record['ipv6_link_local'] for name, record in parsed.items() if name != 'Loopback106'} == dict.fromkeys(
        INTERFACES - {'Loopback106'})
    bindings.declared_read(IOS, CONFIG_READ).schema(json.loads(json.dumps(parsed)))


def test_an_interface_the_read_does_not_print_is_absent():
    result = parse(capture('pre-config.txt'))
    assert set(result.value) == INTERFACES - {'Loopback106'} and result.unreadable == ()


@pytest.mark.parametrize('line', [
    # SYNTHETIC: each line added to Loopback106 of the link-local capture. Each is a form of
    # `ipv6 address` the grammar does not model, or a line that is not one.
    ' ipv6 address autoconfig',
    ' ipv6 address autoconfig default',
    ' ipv6 address dhcp',
    ' ipv6 address GENERAL-PREFIX-A ::1:0:0:0:1/64',
    ' ipv6 address 2001:DB8:206::20/64 anycast',
    ' ipv6 address 2001:DB8:206::21/64 cga',
    ' ipv6 address FE80::207 link-local',
    ' ipv6 address 2001:DB8:206::22 link-local',
    ' ipv6 address FE80::207/64 link-local',
    ' ipv6 address 2001:DB8:206::23/129',
    '  ipv6 address FE80::208 link-local',
    ' description was ipv6 address FE80::209 link-local',
])
def test_an_unmodelled_line_leaves_the_link_local_unread(line):
    parsed = parse(with_line(capture('link-local-config.txt'), ' ipv6 address 2001:DB8:206::10/64', line))
    assert isinstance(parsed, c.ParseResult)
    assert parsed.value['Loopback106'] == {'key': 'Loopback106', 'present': True}
    assert parsed.value['GigabitEthernet1']['ipv6_link_local'] is None
    (part,) = parsed.unreadable
    assert (part.key, part.fields, part.reason) == ('Loopback106', frozenset({'ipv6_link_local'}), 'unmodelled_kind')
    # The part names line numbers only; no configuration text is kept.
    assert part.text == 'an interface line this read does not model, block 2 line 5'
    bindings.declared_read(IOS, CONFIG_READ).schema(json.loads(json.dumps(parsed.value)))


def test_a_link_local_line_outside_fe80_is_not_modelled():
    # SYNTHETIC: the only link-local line of Loopback106 names a global address.
    parsed = parse(with_line(capture('explicit-config.txt'), ' ipv6 address 2001:DB8:206::10/64',
                             ' ipv6 address 2001:DB8:206::22 link-local'))
    assert parsed.value['Loopback106'] == {'key': 'Loopback106', 'present': True}
    assert [part.text for part in parsed.unreadable] == ['an interface line this read does not model, block 2 line 4']


def test_a_link_local_line_after_an_unmodelled_line_stays_unread():
    # SYNTHETIC: `ipv6 address dhcp` added above the link-local line of Loopback106.
    parsed = parse(with_line(capture('link-local-config.txt'), 'interface Loopback106', ' ipv6 address dhcp'))
    assert parsed.value['Loopback106'] == {'key': 'Loopback106', 'present': True}
    assert [part.text for part in parsed.unreadable] == ['an interface line this read does not model, block 2 line 3']


def test_a_line_before_the_first_interface_belongs_to_no_interface():
    # SYNTHETIC: an indented line before the first header, as an earlier section would print it.
    raw = ' ipv6 address FE80::210 link-local\n' + capture('link-local-config.txt')
    result, unchanged = parse(raw), parse(capture('link-local-config.txt'))
    assert (result.value, result.unreadable) == (unchanged.value, ())


def test_an_undeclared_interface_type_is_a_part_of_its_own():
    # SYNTHETIC: an interface of a type no table declares, with a link-local line.
    raw = capture('link-local-config.txt') + 'interface Fabric7\n ipv6 address FE80::211 link-local\n'
    parsed = parse(raw)
    assert parsed.value['Loopback106']['ipv6_link_local'] == 'fe80::206'
    (part,) = parsed.unreadable
    assert (part.key, part.fields, part.reason) == ('Fabric7', None, 'uncertified_name')
    assert 'FE80' not in part.text


@pytest.mark.parametrize('raw', [
    '',
    '% Invalid input detected at \'^\' marker.\n',
    # SYNTHETIC: each a change to the generated capture.
    capture('generated-config.txt') + 'interface Loopback106\n',
    capture('generated-config.txt') + 'ipv6 address FE80::212 link-local\n',
    capture('generated-config.txt').replace('interface Loopback106', 'interface Lo106'),
    capture('generated-config.txt').replace('interface Loopback106', 'interface 106'),
    None,
])
def test_a_read_the_grammar_cannot_frame_is_refused(raw):
    with pytest.raises(PackError) as error:
        parse(raw)
    assert 'FE80' not in str(error.value) and 'Lo106' not in str(error.value)


# The operational read


@pytest.mark.parametrize('run,addresses,prefixes', [
    ('generated', (), ('2001:db8:206::/64',)),
    ('explicit', ('2001:db8:206::10/64',), ()),
    ('link-local', ('2001:db8:206::10/64',), ()),
])
def test_an_eui_address_is_not_an_explicit_address(run, addresses, prefixes):
    parsed = ios_vrf.parse_ipv6_interface_evidence(capture(f'{run}-ipv6-interface.txt'))
    record = parsed.value['Loopback106']
    assert (record['has_ipv6'], record['ipv6_addresses'], record['ipv6_eui_prefixes']) == (True, addresses, prefixes)


def test_the_link_local_slot_reads_the_configuration():
    assert ios_vrf.ADDRESS_READS['ipv6_link_local'] == CONFIG_READ
    read = bindings.declared_read(IOS, CONFIG_READ)
    assert (read.command, read.enumerates, read.cell) == (CONFIG, True, c.Cell())
    assert read in ios_vrf.INTERFACE_BINDING.reads
    assert CONFIG_READ in ios_vrf.INTERFACE_BINDING.kind_reads[ADDRESS]


# The lab runs, replayed through the current code


def replay(monkeypatch, tmp_path, run, *, task=None, config=None, ipv6=None):
    """Plan the recorded task, observe and decide with the current code.

    The two IPv6 reads are parsed from the run's captures. The two reads this fix does not
    change take the values converg recorded in the run; their raw output was not captured.
    """
    recorded = json.loads((LAB / f'{run}-recorded.json').read_text())
    if task is None or isinstance(task, str):
        record = json.loads((LAB / f'{task or run}-recorded.json').read_text())['task']
    else:
        record = task
    normalize = bindings.normalize

    def replayed(platform, read_id, raw, cell=None):
        if read_id in recorded['values']:
            assert raw == RECORDED
            return deepcopy(recorded['values'][read_id])
        return normalize(platform, read_id, raw, cell)

    monkeypatch.setattr(bindings, 'normalize', replayed)
    monkeypatch.setattr(vrf_address_support, 'HOSTVARS', {**HOSTVARS, 'router-01': {'ansible_network_os': IOS}})
    raw = {'show running-config | section ^interface': RECORDED, 'show ip interface': RECORDED,
           'show ipv6 interface': capture(f'{run}-ipv6-interface.txt') if ipv6 is None else ipv6,
           CONFIG: capture(f'{run}-config.txt') if config is None else config}
    return run_addresses(monkeypatch, tmp_path, [record], raw)


@pytest.mark.parametrize('run', RUNS)
def test_the_lab_runs_pass(monkeypatch, tmp_path, run):
    outcome = replay(monkeypatch, tmp_path, run)
    assert outcome.result.status == 'PASS', outcome.result.summary
    assert CONFIG in outcome.calls
    fields = address_fields(outcome.plan)
    assert fields.expected['comparison'] == 'exact'
    assert fields.expected['ipv6_link_local'] == ('fe80::206' if run == 'link-local' else None)


@pytest.mark.parametrize('address,status', [('FE80::206', 'PASS'), ('fe80::99', 'FAIL')])
def test_a_merged_link_local_is_compared_with_the_configured_one(monkeypatch, tmp_path, address, status):
    task = l3_task('ios', name='Loopback106', ipv6=[{'address': address, 'link_local': True}])
    outcome = replay(monkeypatch, tmp_path, 'link-local', task=task)
    assert outcome.result.status == status, outcome.result.summary
    assert address_fields(outcome.plan).expected == {'ipv6_link_local': address.lower(), 'comparison': 'contains'}
    if status == 'FAIL':
        assert outcome.result.codes == ['STATE_MISMATCH']
        assert details(outcome, ADDRESS).endswith('observed ipv6_link_local: "fe80::206"')


def test_a_configured_link_local_the_task_did_not_set_fails(monkeypatch, tmp_path):
    # The explicit run's task against the device as the link-local run left it.
    outcome = replay(monkeypatch, tmp_path, 'link-local', task='explicit')
    assert CONFIG in outcome.calls
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['STATE_MISMATCH'], outcome.result.summary
    assert details(outcome, ADDRESS) == ('Loopback106 ipv6_link_local differs from the expressed value; '
                                         'observed ipv6_link_local: "fe80::206"')


def test_an_explicit_address_beside_the_eui_address_fails(monkeypatch, tmp_path):
    # SYNTHETIC: the generated run's device state with the explicit run's address added, in
    # both reads, each line as the explicit run's capture prints it.
    ipv6 = with_line(capture('generated-ipv6-interface.txt'),
                     '    2001:DB8:206:0:21E:49FF:FEAC:F400, subnet is 2001:DB8:206::/64 [EUI]',
                     '    2001:DB8:206::10, subnet is 2001:DB8:206::/64 ')
    config = with_line(capture('generated-config.txt'), ' ipv6 address 2001:DB8:206::/64 eui-64',
                       ' ipv6 address 2001:DB8:206::10/64')
    outcome = replay(monkeypatch, tmp_path, 'generated', ipv6=ipv6, config=config)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['STATE_MISMATCH'], outcome.result.summary
    assert details(outcome, ADDRESS) == ('Loopback106 ipv6_addresses differs from the expressed set; '
                                         'observed ipv6_addresses: ["2001:db8:206::10/64"]')


def test_an_interface_the_configuration_read_omits_has_no_link_local_value(monkeypatch, tmp_path):
    # The generated run against the include read taken before Loopback106 existed.
    outcome = replay(monkeypatch, tmp_path, 'generated', config=capture('pre-config.txt'))
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert 'Loopback106 / ipv6_link_local: unreadable (field_unreadable)' in details(outcome, ADDRESS)


def test_an_unmodelled_configuration_line_reaches_the_verdict(monkeypatch, tmp_path):
    # SYNTHETIC: `ipv6 address autoconfig` added to Loopback106 of the link-local capture.
    config = with_line(capture('link-local-config.txt'), ' ipv6 address 2001:DB8:206::10/64', ' ipv6 address autoconfig')
    outcome = replay(monkeypatch, tmp_path, 'link-local', config=config)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert 'Loopback106 / ipv6_link_local: unreadable (unmodelled_kind)' in details(outcome, ADDRESS)
    assert 'autoconfig' not in json.dumps(outcome.fragment)
