"""Captured process enumeration, absence, cell isolation, and published rows."""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, obligations
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ospf_set_gate import EOS, FIXTURES, IOS, raw
from test_ospf_category import adapter_for, publish, run_task


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_process_capture_fields(platform):
    module, vendor, extension = (ios_ospf, 'ios', 'txt') if platform == IOS else (eos_ospf, 'eos', 'json')
    captured = raw(f'{vendor}_ospf_process_default.{extension}')
    result = module.parse_process(captured)
    assert result['process']['router_id'] == ('10.100.255.1' if platform == IOS else '10.100.255.2')
    assert result['process']['areas'] == ['0.0.0.0']
    assert not result.unreadable
    assert 'networks' not in result['process'] and 'passive_default' not in result['process']
    if platform == IOS:
        assert 'Start time: 00:04:19.098, Time elapsed: 1w2d' in captured
        assert 'max_lsa' not in result['process']
    else:
        assert result['process']['max_lsa'] == 12000


def process_args(platform, state='merged'):
    process = {'process_id': 1, 'router_id': '10.100.255.1' if platform == IOS else '10.100.255.2',
               'areas': [{'area_id': '0'}]}
    if platform == EOS:
        process['max_lsa'] = {'count': 12000}
    return {'config': {'processes': [process]}, 'state': state}


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('change', ['matching', 'router_id', 'areas', 'absent'])
def test_published_process_rows(tmp_path, platform, state, change):
    vendor, extension, suffix = ('ios', 'txt', '') if platform == IOS else ('eos', 'json', ' | json')
    args = process_args(platform, state)
    process = args['config']['processes'][0]
    if change == 'router_id':
        process['router_id'] = '192.0.2.10'
    if change == 'areas':
        process['areas'] = [{'area_id': '5'}]
    name = 'default' if change != 'absent' else ('vrf' if platform == IOS else 'absent')
    result, plan, observed = run_task(platform, args,
        {'show ip ospf' + suffix: raw(f'{vendor}_ospf_process_{name}.{extension}')}, module='ospfv2')
    assert result.status == ('PASS' if change == 'matching' else 'FAIL'), result.summary
    if change != 'matching':
        assert result.codes == ['STATE_MISMATCH']
    if change == 'absent':
        assert 'OSPF process is absent' in result.summary and 'INTEGRITY_FAILED' not in result.codes
    assert all(item.peer == 'process' for item in plan.obligations)
    assert {read.read_id for read in plan.reads} == {'ospf.process'}
    areas = next(item for item in plan.obligations if item.kind == 'ospf.process.areas')
    assert isinstance(areas.to_dict()['expected']['areas'], list)
    assert areas.expected['exact'] is (state == 'replaced')
    publish(tmp_path, f'{vendor}-process-{state}-{change}', result, plan, observed)


def test_maximum_lsa_mismatch_is_not_hidden(tmp_path):
    args = process_args(EOS)
    args['config']['processes'][0]['max_lsa']['count'] = 99
    result, plan, observed = run_task(EOS, args, {'show ip ospf | json': raw('eos_ospf_process_default.json')}, module='ospfv2')
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH']
    assert 'max_lsa' in result.summary
    publish(tmp_path, 'eos-process-max-lsa-mismatch', result, plan, observed)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_other_process_and_vrf_are_never_default_process_one(platform):
    module, extension = (ios_ospf, 'txt') if platform == IOS else (eos_ospf, 'json')
    vendor = 'ios' if platform == IOS else 'eos'
    captured = raw(f'{vendor}_ospf_process_vrf.{extension}')
    assert module.parse_process(captured) == {}
    selected = module.parse_process(captured, vrf='CV_O', process='2')
    assert selected['process']['router_id'] == ('10.100.4.1' if platform == IOS else '10.100.4.2')
    assert selected['process']['areas'] == ['0.0.0.0']
    assert module.parse_process(captured, vrf='default', process='2') == {}
    assert module.parse_process(captured, vrf='CV_O', process='1') == {}
    assert len(bindings.get('ospf', platform).reads) == 8
    assert all(read.cell == ospf.CELL and not read.parameters for read in bindings.get('ospf', platform).reads[:3])
    assert all(read.cell.to_dict()['protocol'] == 'ospfv3' and not read.parameters
               for read in bindings.get('ospf', platform).reads[6:])
    if platform == IOS:
        assert 'Connected to MPLS VPN Superbackbone, VRF CV_O' in captured
        assert 'It is an area border router' in captured
        # SYNTHETIC concatenation of two complete device blocks tests boundaries.
        combined = captured + raw('ios_ospf_process_default.txt')
        assert module.parse_process(combined)['process']['router_id'] == '10.100.255.1'


def test_empty_process_is_absence_but_malformed_json_is_not():
    assert eos_ospf.parse_process(raw('eos_ospf_process_absent.json')) == {}
    assert raw('eos_ospf_process_absent.txt').strip() == ''
    assert ios_ospf.parse_process('') == {}
    for malformed in ('', '{}', '{"vrfs": []}', '{"vrfs":{"default":{}}}'):
        with pytest.raises(PackError):
            eos_ospf.parse_process(malformed)
    with pytest.raises(PackError):
        ios_ospf.parse_process('Routing Process "ospf 1"')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_process_capture_count_damage_is_refused(platform):
    if platform == IOS:
        damaged = raw('ios_ospf_process_default.txt').replace('router is 1. 1 normal', 'router is 2. 2 normal')
        parse = ios_ospf.parse_process
    else:
        data = json.loads(raw('eos_ospf_process_default.json'))
        data['vrfs']['default']['instList']['1']['numAreas'] = 2
        damaged, parse = json.dumps(data), eos_ospf.parse_process
    with pytest.raises(PackError, match='area count'):
        parse(damaged)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_networks_with_router_id_have_no_assertion_or_row(platform):
    adapter = adapter_for(platform, 'ospfv2')
    args = process_args(platform)
    binding = bindings.get('ospf', platform)
    before = adapter.to_assertions('router', adapter.extract(args), binding)
    key = 'network' if platform == IOS else 'networks'
    address = 'address' if platform == IOS else 'network_address'
    args['config']['processes'][0][key] = [{address: '192.0.2.0', 'wildcard_bits': '0.0.0.255', 'area': '0'}]
    fields = adapter.extract(args)
    after = adapter.to_assertions('router', fields, binding)
    assert after == before
    assert obligations.derive(after) == obligations.derive(before)
    for leaf in (address, 'wildcard_bits', 'area'):
        assert adapter.unclaimed_reasons(fields).leaf_reasons[f'config.processes[0].{key}[0].{leaf}'] == 'no_reader_for_leaf'
    assert not any('network' in assertion.attribute for item in after for assertion in item.assertions)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_process_schema_refuses_unread_fields_and_false_types(platform):
    schema = bindings.get('ospf', platform).read('ospf.process', ospf.CELL).schema
    for bad in ({'router_id': None}, {'max_lsa': True}, {'areas': ['invalid']}, {'networks': ['192.0.2.0/24 0']}):
        with pytest.raises(ValueError):
            schema({'process': bad})


def test_process_fixtures_are_all_exercised():
    assert {p.name for p in FIXTURES.glob('*_ospf_process_*')} == {
        'ios_ospf_process_default.txt', 'ios_ospf_process_vrf.txt',
        'eos_ospf_process_default.json', 'eos_ospf_process_vrf.json',
        'eos_ospf_process_absent.json', 'eos_ospf_process_absent.txt',
    }


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_process_intent_survives_real_vendor_validation(platform):
    from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
        task_module_arguments,
        written_paths,
    )
    adapter = adapter_for(platform, 'ospfv2')
    args = process_args(platform)
    validated = task_module_arguments(adapter, args)
    assert validated is not None
    fields = adapter.extract(validated, written=written_paths(adapter, args))
    assert not adapter.invalid_fields(fields)
    assert not adapter.unclaimed_reasons(fields).leaf_reasons
    intent = adapter.to_assertions('router', fields, bindings.get('ospf', platform))
    assert {a.attribute for item in intent for a in item.assertions} == (
        {'router_id', 'areas'} if platform == IOS else {'router_id', 'areas', 'max_lsa'})


@pytest.mark.parametrize('state,status', [('merged', 'PASS'), ('replaced', 'FAIL')])
def test_extra_process_area_distinguishes_merged_and_replaced(state, status):
    # SYNTHETIC addition to a real capture exercises set comparison, not certification.
    data = json.loads(raw('eos_ospf_process_default.json'))
    instance = data['vrfs']['default']['instList']['1']
    instance['areaList']['0.0.0.1'] = {**instance['areaList']['0.0.0.0'], 'areaId': '0.0.0.1'}
    instance['numAreas'] = 2
    result, _, _ = run_task(EOS, process_args(EOS, state), {'show ip ospf | json': json.dumps(data)}, module='ospfv2')
    assert result.status == status, result.summary
    assert result.codes == ([] if state == 'merged' else ['STATE_MISMATCH'])


def test_unreadable_process_area_keeps_router_id_proof(tmp_path):
    # SYNTHETIC damage must name the unavailable field without losing the readable one.
    damaged = raw('ios_ospf_process_default.txt').replace('Area BACKBONE(0)', 'Area BACKBONE(0) extra')
    result, plan, observed = run_task(IOS, process_args(IOS), {'show ip ospf': damaged}, module='ospfv2')
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE']
    by_id = {item.obligation_id: item.kind for item in plan.obligations}
    assert any(finding.status == 'met' and by_id[finding.obligation_id] == 'ospf.process.router_id'
               for finding in result.findings)
    assert 'unreadable (unplaceable_line)' in result.summary and 'unreadable OSPF area header' in result.summary
    publish(tmp_path, 'ios-process-unreadable-area', result, plan, observed)


@pytest.mark.parametrize('passive,path', [
    ({'passive_interface': 'default'}, 'passive_interface'),
    ({'passive_interfaces': {'interface': {'name': ['Gi3']}}}, 'passive_interfaces.interface.name[0]'),
])
def test_withheld_passive_leaf_does_not_change_process_assertions(passive, path):
    adapter = adapter_for(IOS, 'ospfv2')
    args = process_args(IOS)
    binding = bindings.get('ospf', IOS)
    before = adapter.to_assertions('router', adapter.extract(args), binding)
    args['config']['processes'][0].update(passive)
    fields = adapter.extract(args)
    after = adapter.to_assertions('router', fields, binding)
    assert after == before
    assert obligations.derive(after) == obligations.derive(before)
    assert adapter.unclaimed_reasons(fields).leaf_reasons[f'config.processes[0].{path}'] == 'no_reader_for_leaf'
