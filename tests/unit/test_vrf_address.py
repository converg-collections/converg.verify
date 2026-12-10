# SPDX-License-Identifier: GPL-3.0-or-later
"""Address intake and composition, design sections 2, 3 and 6."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    bindings,
    classify,
    intent,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask, Obligation
from test_seal_logic import HOSTVARS
from test_vrf_categories import FIXTURES, af_args, captures, task
from test_vrf_routed import details, finding, member_task
from vrf_address_support import (
    ADDRESS,
    ADDRESS_NAMES,
    address_fields,
    l3_task,
    run_addresses,
)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('spelling', ['10.1.1.1/24', '10.1.1.1 255.255.255.0'])
def test_primary_mask_and_secondary_select_their_slots(monkeypatch, vendor, spelling):
    monkeypatch.syspath_prepend(str(Path.home() / '.ansible/collections'))
    record = l3_task(vendor, ipv4=[{'address': spelling}, {'address': '10.2.2.2/24', 'secondary': True}])
    assert record['fields']['invalid'] == []
    assert record['fields']['entries'][0]['values'] == {'ipv4': '10.1.1.1/24', 'ipv4_secondary': ['10.2.2.2/24']}
    adapter = adapters.for_action(record['action'])
    assert adapting.may_hold_device_secrets(adapter) is False
    assert adapter.resets == (frozenset(ADDRESS_NAMES) if vendor == 'ios' else frozenset({'ipv4', 'ipv4_secondary'}))
    assert adapter.unclaimed_read == 'platform.interfaces'


@pytest.mark.parametrize('vendor,family,entry,reason', [
    ('ios', 'ipv4', {'address': 'dhcp'}, 'no_admission_for_leaf'),
    ('eos', 'ipv4', {'address': 'DHCP'}, 'no_admission_for_leaf'),
    *[('ios', 'ipv4', {'address': '10.1.1.1/24', key: value}, 'no_admission_for_leaf')
      for key, value in [('dhcp', {'enable': True}), ('dhcp_client', 'Gi1'), ('dhcp_hostname', 'host'), ('pool', 'pool')]],
    ('eos', 'ipv4', {'address': '10.1.1.1/24', 'virtual': True}, 'no_reader_for_leaf'),
    ('eos', 'ipv6', {'address': '2001:db8::1/64'}, 'no_reader_for_leaf'),
    ('ios', 'ipv6', {'address': '2001:db8::1/64', 'cga': True}, 'no_reader_for_leaf'),
    ('ios', 'ipv6', {'address': '2001:db8::1/64', 'segment_routing': {'enable': True}}, 'no_reader_for_leaf'),
])
def test_unsupported_address_forms_are_named_leaf_gaps(vendor, family, entry, reason):
    record = l3_task(vendor, **{family: [entry]})
    adapter = adapters.for_action(record['action'])
    assert record['fields']['invalid'] == []
    path = f'config[0].{family}[0].address'
    assert adapter.unclaimed_reasons(record['fields']).leaf_reasons[path] == reason
    assert all(not item['values'] for item in record['fields']['entries'])
    classified = classify.classify(CapturedTask(**record), {vendor + '-01': adapter.platform})
    coverage = classify.coverage_for(CapturedTask(**record), classified)
    leaf = next(item for item in coverage if item['path'] == path)
    assert (leaf['disposition'], leaf['reason']) == ('unclaimed', reason)


@pytest.mark.parametrize('selector,address,attribute,value', [
    ({}, '2001:DB8::1/64', 'ipv6_addresses', ['2001:db8::1/64']),
    ({'anycast': True}, '2001:db8::1/64', 'ipv6_addresses', ['2001:db8::1/64']),
    ({'eui': True}, '2001:db8::1/64', 'ipv6_eui_prefixes', ['2001:db8::/64']),
    ({'link_local': True}, 'FE80::1', 'ipv6_link_local', 'fe80::1'),
])
def test_ios_ipv6_selectors(selector, address, attribute, value):
    record = l3_task('ios', ipv6=[{'address': address, **selector}])
    assert not record['fields']['invalid']
    assert record['fields']['entries'][0]['values'] == {attribute: value}
    plan = planning.build_plan([record], HOSTVARS)
    assert address_fields(plan).expected == {attribute: value, 'comparison': 'contains'}
    if 'anycast' in selector:
        assert next(item for item in plan.coverage if (item['path'] or '').endswith('.anycast'))['reason'] == 'no_reader_for_leaf'


@pytest.mark.parametrize('family,items,path', [
    ('ipv4', [{'address': 'bad-marker'}], 'config[0].ipv4[0].address'),
    ('ipv4', [{'address': '10.1.1.1'}], 'config[0].ipv4[0].address'),
    ('ipv4', [{'address': '10.1.1.1 0.0.0.255'}], 'config[0].ipv4[0].address'),
    ('ipv4', [{'address': '10.1.1.1/24'}, {'address': '10.2.2.2/24'}], 'config[0].ipv4[1].address'),
    ('ipv6', [{'address': 'bad-marker'}], 'config[0].ipv6[0].address'),
    ('ipv6', [{'address': 'fe80::1', 'link_local': True}, {'address': 'fe80::2', 'link_local': True}], 'config[0].ipv6[1].address'),
])
def test_invalid_addresses_name_the_exact_option_path(family, items, path):
    record = l3_task('ios', **{family: items})
    assert path in record['fields']['invalid']
    assert 'bad-marker' not in json.dumps(record)
    plan = planning.build_plan([record], HOSTVARS)
    assert not plan.obligations


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('state', ['deleted', 'overridden', 'rendered', 'gathered', 'parsed'])
def test_l3_non_claim_states(vendor, state):
    plan = planning.build_plan([l3_task(vendor, state=state, ipv4=[{'address': '10.1.1.1/24'}])], HOSTVARS)
    assert not plan.obligations
    assert plan.coverage[0]['reason'] == 'unsupported_state'


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('order', ['join-address', 'address-join', 'address-replaced-join', 'join-replaced-address',
                                  'replaced-join-address', 'replaced-address-join', 'legacy-address'])
def test_address_and_join_compose_without_resetting_each_other(vendor, order):
    joined = member_task(vendor)
    if order == 'legacy-address':
        joined = task(vendor, 'vrf', {'name': 'CV_A', 'associated_interfaces': ['Loopback101'], 'state': 'present'})
    address_replaced = order in ('join-replaced-address', 'replaced-address-join')
    addressed = l3_task(vendor, state='replaced' if address_replaced else 'merged',
                        ipv4=[{'address': '10.1.1.1/24'}])
    join_replaced = order in ('address-replaced-join', 'replaced-join-address') and vendor == 'ios'
    if join_replaced:
        joined = task('ios', 'vrf_interfaces', {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_A'}], 'state': 'replaced'})
    ordered = [addressed, joined] if order.startswith('address-') or order == 'replaced-address-join' else [joined, addressed]
    records = [CapturedTask(**{**record, 'sequence': index}) for index, record in enumerate(ordered, 1)]
    compiled = next(item for item in intent.compile_intent(records) if item.category == 'vrf_interface')
    values = {item.attribute: item.value for item in compiled.assertions}
    assert values['vrf'] == 'CV_A' and values['ipv4'] == '10.1.1.1/24'
    replaced = address_replaced or join_replaced
    assert compiled.state == ('replaced' if replaced else 'merged')
    if address_replaced:
        assert compiled.resets == (frozenset(ADDRESS_NAMES) if vendor == 'ios' else frozenset({'ipv4', 'ipv4_secondary'}))
        assert values['ipv4_secondary'] == ()
    elif join_replaced:
        assert compiled.resets == frozenset({'vrf'})
        assert set(values) == {'vrf', 'ipv4'}
    assert planning._default_gap_coverage([compiled], records) == []


@pytest.mark.parametrize('secondary', [False, True])
def test_two_address_tasks_keep_last_primary_and_union_secondaries(secondary):
    records = [CapturedTask(**{**l3_task('ios', ipv4=[{'address': address, 'secondary': secondary}]), 'sequence': index})
               for index, address in enumerate(('10.1.1.1/24', '10.2.2.2/24'), 1)]
    (compiled,) = intent.compile_intent(records)
    values = {item.attribute: item.value for item in compiled.assertions}
    assert values == ({'ipv4_secondary': frozenset({'10.1.1.1/24', '10.2.2.2/24'})} if secondary else {'ipv4': '10.2.2.2/24'})


def test_replaced_family_without_targets_keeps_earlier_route_target_claim():
    first = task('ios', 'vrf_address_family', af_args(route_target={'exports': [{'rt_value': '65001:101'}]}))
    second = task('ios', 'vrf_address_family', {**af_args(), 'state': 'replaced'})
    plan = planning.build_plan([first, {**second, 'sequence': 2}], HOSTVARS)
    assert not plan.problems
    item = next(item for item in plan.obligations if item.kind == 'vrf_af.route_targets')
    assert item.to_dict()['expected'] == {'rt_export': ['65001:101'], 'comparison': 'contains'}


@pytest.mark.parametrize('expected', [{}, {'comparison': 'contains'}, {'ipv4': '10.1.1.1/24'},
    {'ipv4': 'bad', 'comparison': 'exact'}, {'vrf': 'CV_A', 'comparison': 'contains'},
    {'ipv6_addresses': ['2001:DB8::1/64'], 'comparison': 'contains'},
    {'ipv4_secondary': ['10.1.1.1/24'], 'comparison': 'wrong'}])
def test_address_rows_refuse_malformed_sealed_expectations(expected):
    item = Obligation('0000000000000001', 'ios-01', ADDRESS, 'Loopback101', expected, cell=c.Cell(), category='vrf_interface')
    with pytest.raises(ValueError):
        vrf.rows_for(item)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('wrong', [False, True])
def test_address_only_uses_no_membership_or_routed_claim(monkeypatch, tmp_path, vendor, wrong):
    address = ('10.201.1.' if vendor == 'ios' else '10.202.1.') + ('9/24' if wrong else '1/24')
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task(vendor, ipv4=[{'address': address}])], captures(vendor))
    assert [item.kind for item in outcome.plan.obligations] == [ADDRESS]
    assert outcome.result.status == ('FAIL' if wrong else 'PASS'), outcome.result.summary
    assert set(address_fields(outcome.plan).rows) == {'ipv4'}
    if wrong:
        assert outcome.result.codes == ['STATE_MISMATCH']
        assert 'ipv4 differs from the expressed value' in details(outcome, ADDRESS)
        assert 'observed ipv4: "10.' in details(outcome, ADDRESS)
    print(outcome.result.summary)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_address_and_membership_pass_on_captures(monkeypatch, tmp_path, vendor):
    address = '10.201.1.1/24' if vendor == 'ios' else '10.202.1.1/24'
    outcome = run_addresses(monkeypatch, tmp_path, [member_task(vendor), l3_task(vendor, ipv4=[{'address': address}])], captures(vendor))
    assert outcome.result.status == 'PASS', outcome.result.summary
    assert {'vrf_interface.member', 'vrf_interface.routed', ADDRESS} <= {item.kind for item in outcome.plan.obligations}
    assert [item.status for item in finding(outcome, ADDRESS)] == ['met']
    print(outcome.result.summary)


@pytest.mark.parametrize('slot,address,options,name,filename', [
    ('ipv4_secondary', '10.2.2.2/24', {'secondary': True}, 'GigabitEthernet1/0/1', 'published_genie_ios_ip_interface.txt'),
    ('ipv6_addresses', '2001:db8::2/64', {}, 'GigabitEthernet1', 'vrf-captures-2026-09-28/LI4__ios__019__LI4-a-17-show-ipv6-interface.txt'),
    ('ipv6_eui_prefixes', '2001:db8:4:4::/64', {'eui': True}, 'GigabitEthernet1/0/1', 'published_genie_ios_ipv6_interface.txt'),
    # ipv6_link_local is read from the configuration: test_ios_ipv6_config.py has its lab captures.
])
@pytest.mark.parametrize('wrong', [False, True])
def test_ios_address_forms_on_published_and_lab_reads(monkeypatch, tmp_path, slot, address, options, name, filename, wrong):
    raw = captures('ios')
    raw['show ip interface'] = (FIXTURES / 'published_genie_ios_ip_interface.txt').read_text()
    family = 'ipv4' if slot == 'ipv4_secondary' else 'ipv6'
    raw['show ip interface' if family == 'ipv4' else 'show ipv6 interface'] = (FIXTURES / filename).read_text()
    if wrong:
        address = {'ipv4_secondary': '10.9.9.9/24', 'ipv6_addresses': '2001:db8:99::1/64',
                   'ipv6_eui_prefixes': '2001:db8:99::/64'}[slot]
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task('ios', name=name, **{family: [{'address': address, **options}]})], raw)
    assert outcome.result.status == ('FAIL' if wrong else 'PASS'), outcome.result.summary
    assert set(address_fields(outcome.plan).rows) == {slot}
    if wrong:
        assert outcome.result.codes == ['STATE_MISMATCH'] and slot in details(outcome, ADDRESS)


def test_replaced_claim_checks_empty_default_slots(monkeypatch, tmp_path):
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task('ios', state='replaced', ipv4=[{'address': '10.201.1.1/24'}])], captures('ios'))
    assert outcome.result.status == 'PASS', outcome.result.summary
    fields = address_fields(outcome.plan)
    assert fields.expected == {'ipv4': '10.201.1.1/24', 'ipv4_secondary': [], 'ipv6_addresses': [],
                               'ipv6_link_local': None, 'ipv6_eui_prefixes': [], 'comparison': 'exact'}
    assert isinstance(fields.rows['ipv4_secondary'].expected, c.OrderedEquals)
    assert not any(item['reason'] == 'no_platform_default' for item in outcome.plan.coverage)


def test_replaced_empty_secondary_refutes_a_device_secondary(monkeypatch, tmp_path):
    raw = captures('ios')
    raw['show ip interface'] = (FIXTURES / 'published_genie_ios_ip_interface.txt').read_text()
    # SYNTHETIC: the published sample has no configuration capture. This include read gives
    # GigabitEthernet1/0/1 no IPv6 address line, so the replaced link-local slot holds.
    raw['show running-config | include ^interface|ipv6 address'] = 'interface GigabitEthernet1/0/1\n'
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task('ios', name='GigabitEthernet1/0/1', state='replaced',
                                                         ipv4=[{'address': '10.1.1.1/24'}])], raw)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['STATE_MISMATCH'], outcome.result.summary
    assert 'ipv4_secondary' in details(outcome, ADDRESS)


def test_eos_cannot_assert_ipv6_before_its_read_exists():
    record = l3_task('eos', ipv6=[{'address': '2001:db8::1/64'}])
    adapter = adapters.for_action(record['action'])
    assert all('ipv6_addresses' not in entry['values'] for entry in record['fields']['entries'])
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    with pytest.raises(ValueError, match='unadmitted attribute'):
        engine.assert_named(vrf.INTERFACE_CATEGORY, bindings.get('vrf_interface', adapter.platform),
                            c.SubjectKey('eos-01', c.Cell(), 'Loopback101'), {'ipv6_addresses': ['2001:db8::1/64']}, 'merged')


def test_address_fact_domains_refuse_noncanonical_forms():
    read = bindings.declared_read(f.IOS, f.IP_INTERFACE_READ)
    value = deepcopy(read.parse(captures('ios')['show ip interface']).value)
    value['Loopback101']['ipv4_secondary'] = ['010.1.1.1/24']
    with pytest.raises(ValueError):
        read.schema(value)


@pytest.mark.parametrize('field,value', [
    ('ipv4_secondary', ['10.2.2.2/24', '10.1.1.1/24']),
    ('ipv4_secondary', ['10.1.1.1/24', '10.1.1.1/24']),
    ('ipv6_addresses', ['fe80::1%GigabitEthernet1/64']),
    ('ipv6_eui_prefixes', ['2001:db8::1/64']),
    ('ipv6_link_local', 'FE80::1'),
])
def test_address_fact_domains_require_sorted_canonical_values(field, value):
    fields = {item.name: item for item in vrf.INTERFACE_FIELDS}
    assert not fields[field].domain(value)


@pytest.mark.parametrize('wrong', [False, True])
def test_eos_secondary_on_published_read(monkeypatch, tmp_path, wrong):
    raw = captures('eos')
    published = json.loads((FIXTURES / 'published_nautobot_eos_onboarding.json').read_text())
    raw['show ip interface | json'] = json.dumps(published['show ip interface | json'])
    address = '2.2.2.9/24' if wrong else '2.2.2.3/24'
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task('eos', name='Ethernet5',
                                                         ipv4=[{'address': address, 'secondary': True}])], raw)
    assert outcome.result.status == ('FAIL' if wrong else 'PASS'), outcome.result.summary
    assert address_fields(outcome.plan).expected == {'ipv4_secondary': [address], 'comparison': 'contains'}


def test_ipv6_projection_keeps_addresses_flags_and_link_local():
    read = bindings.declared_read(f.IOS, f.IP_INTERFACE6_READ)
    parsed = read.parse((FIXTURES / 'published_genie_ios_ipv6_interface.txt').read_text())
    record = parsed.value['GigabitEthernet1/0/1']
    assert record['ipv6_eui_prefixes'] == ('2001:db8:4:4::/64',)
    assert '2001:db8:3:3::3/64' in record['ipv6_addresses']
    assert record['ipv6_link_local'] == 'fe80::257:d2ff:feff:428c'
    borrowed = parsed.value['GigabitEthernet3']
    assert borrowed['has_ipv6'] is False
    assert borrowed['ipv6_addresses'] == borrowed['ipv6_eui_prefixes'] == ()
    read.schema(json.loads(json.dumps(parsed.value)))


def test_projection_parts_name_each_address_slot():
    source = c.ParseResult({'Loopback101': {'ipv6': (), 'ipv6_flags': {}, 'has_ipv6': False, 'link_local': None}},
                            (c.Unreadable('Loopback101', frozenset({'ipv6_flags'}), 'unknown_word', 'unknown flag', 'capture'),))
    parsed = f.ipv6_interface_evidence(source)
    assert parsed.unreadable[0].fields == frozenset({'has_ipv6', 'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes'})
