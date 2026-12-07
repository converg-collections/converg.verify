"""OSPFv3 reads on IOS and EOS: capture meaning, refusals, intake and verdicts.

Inputs named SYNTHETIC are derived in the test from a real capture by the one
edit the test names. They are never device output.
"""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    classify,
    obligations,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from ospf_set_gate import EOS, IOS, raw
from test_ospf_category import adapter_for, publish, run_task
from test_seal_logic import HOSTVARS

IOS_CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv3', 'process': '1'})
EOS_CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv3', 'process': '0'})
IOS_NEIGHBOR = 'ios_ospfv3_neighbor_detail.txt'
IOS_INTERFACE = 'ios_ospfv3_interface.txt'
EOS_NEIGHBOR = 'eos_ospfv3_neighbor.json'
EOS_INTERFACE = 'eos_ospfv3_interface.json'
IOS_KEY = '10.100.255.2/GigabitEthernet3'
EOS_KEY = '10.100.255.1/Ethernet2'
IOS_COMMANDS = {f.NEIGHBOR_READ: 'show ipv6 ospf neighbor detail', f.INTERFACE_READ: 'show ipv6 ospf interface'}
EOS_COMMANDS = {f.NEIGHBOR_READ: 'show ipv6 ospf neighbor | json', f.INTERFACE_READ: 'show ipv6 ospf interface | json'}


def ios_neighbor(**changes):
    record = {
        'router_id': '10.100.255.2', 'interface': 'GigabitEthernet3', 'address': 'fe80::a8c1:abff:fe5d:2832',
        'area': '0.0.0.0', 'raw_area': '0', 'state': 'FULL', 'raw_state': 'FULL',
        'neighbor_role': 'DR', 'raw_role': 'DR is 10.100.255.2 BDR is 10.100.255.1',
        'priority': 1, 'dr_address': '10.100.255.2', 'bdr_address': '10.100.255.1',
        'uptime': {'seconds': 42, 'semantics': 'neighbor_up_duration', 'granularity_seconds': 1,
                   'certified': True, 'basis': 'ios_duration', 'transition_epoch': None},
        'state_changes': 6,
    }
    record.update(changes)
    return record


def ios_interface(**changes):
    record = {
        'interface': 'GigabitEthernet3', 'line_status': 'up', 'line_protocol': 'up',
        'area': '0.0.0.0', 'raw_area': '0', 'address': 'fe80::e00:64ff:fe14:3802', 'prefix_length': None,
        'process': '1', 'router_id': '10.100.255.1', 'raw_network_type': 'BROADCAST', 'cost': 1,
        'local_role': 'BDR', 'raw_local_state': 'BDR', 'network_type': 'broadcast', 'passive': False,
        'priority': 1, 'dr_router_id': '10.100.255.2', 'bdr_router_id': '10.100.255.1',
        'neighbor_count': 1, 'adjacent_count': 1, 'adjacent_neighbors': ('10.100.255.2',),
    }
    record.update(changes)
    return record


def eos_neighbor(**changes):
    record = {
        'router_id': '10.100.255.1', 'interface': 'Ethernet2', 'area': '0.0.0.0', 'raw_area': '0.0.0.0',
        'state': 'FULL', 'raw_state': 'full', 'neighbor_role': 'BDR', 'raw_role': None, 'priority': 1,
        'dr_address': '10.100.255.2', 'bdr_address': '10.100.255.1',
        'uptime': {'seconds': None, 'semantics': 'since_last_state_change', 'granularity_seconds': None,
                   'certified': False, 'basis': 'eos_epoch', 'transition_epoch': 1791336654.635245},
    }
    record.update(changes)
    return record


def eos_interface(**changes):
    record = {
        'interface': 'Ethernet2', 'area': '0.0.0.0', 'raw_area': '0.0.0.0', 'local_role': 'DR',
        'raw_local_state': 'dr', 'address': 'fe80::a8c1:abff:fe5d:2832', 'prefix_length': None,
        'process': '0', 'router_id': None, 'network_type': 'broadcast', 'raw_network_type': 'broadcast',
        'passive': False, 'priority': 1, 'cost': 10, 'dr_router_id': '10.100.255.2',
        'bdr_router_id': '10.100.255.1', 'neighbor_count': 1, 'adjacent_count': None,
        'adjacent_neighbors': None, 'line_status': None, 'line_protocol': None,
    }
    record.update(changes)
    return record


# ---- capture meaning ---------------------------------------------------------------------


def test_ios_neighbor_capture_meaning():
    parsed = ios_ospf.parse_neighbor_detail_v3(raw(IOS_NEIGHBOR))
    assert dict(parsed) == {IOS_KEY: ios_neighbor()} and not parsed.unreadable
    ospf.schema(f.NEIGHBOR_READ, parsed)


def test_ios_interface_capture_meaning():
    parsed = ios_ospf.parse_interface_v3(raw(IOS_INTERFACE))
    assert dict(parsed) == {'GigabitEthernet3': ios_interface()} and not parsed.unreadable
    ospf.schema(f.INTERFACE_READ, parsed)


def test_eos_neighbor_capture_meaning():
    parsed = eos_ospf.parse_neighbor_v3(raw(EOS_NEIGHBOR))
    assert dict(parsed) == {EOS_KEY: eos_neighbor()} and not parsed.unreadable
    ospf.schema(f.NEIGHBOR_READ, parsed)
    # EOS prints neither the neighbor's address nor a state change count for OSPFv3.
    entry = json.loads(raw(EOS_NEIGHBOR))['vrfs']['default']['instList']['0']['ospf3NeighborEntries'][0]
    assert 'interfaceAddress' not in entry and 'numberOfStateChanges' not in entry['details']


def test_eos_interface_capture_meaning():
    parsed = eos_ospf.parse_interface_v3(raw(EOS_INTERFACE))
    assert dict(parsed) == {'Ethernet2': eos_interface()} and not parsed.unreadable
    ospf.schema(f.INTERFACE_READ, parsed)


def test_ios_uptime_is_certified_at_the_one_second_grain():
    age = ios_ospf.parse_neighbor_detail_v3(raw(IOS_NEIGHBOR))[IOS_KEY]['uptime']
    entry = ios_ospf.UPTIME.entry_for(age, {})
    assert entry is not None and entry.grain == 1
    assert 'Neighbor is up for 00:00:42\n' in raw(IOS_NEIGHBOR)


# ---- refusals ----------------------------------------------------------------------------


@pytest.mark.parametrize('parser,fixture,message', [
    (ios_ospf.parse_neighbor_detail, IOS_NEIGHBOR, 'text before the first block'),
    (ios_ospf.parse_interface, IOS_INTERFACE, 'has no process and router id line'),
    (lambda text: eos_ospf.parse_neighbor_detail(text, process='0'), EOS_NEIGHBOR, 'has no ospfNeighborEntries field'),
    (lambda text: eos_ospf.parse_interface(text, process='0'), EOS_INTERFACE, 'has no interfaces field'),
])
def test_ospfv2_parsers_refuse_ospfv3_captures(parser, fixture, message):
    with pytest.raises(PackError, match=message):
        parser(raw(fixture))


@pytest.mark.parametrize('parser,fixture,message', [
    (ios_ospf.parse_neighbor_detail_v3, 'ios_ospf_neighbor_detail_full.txt', 'has no OSPFv3 process header'),
    (ios_ospf.parse_interface_v3, 'ios_ospf_interface_dr.txt', 'has a malformed internet address line'),
    (ios_ospf.parse_neighbor_detail_v3, 'ios_ospfv3_neighbor_detail_ospfv3_form.txt', 'has a malformed OSPFv3 process header'),
    (eos_ospf.parse_neighbor_v3, 'eos_ospf_neighbor_full.json', 'the OSPFv3 instance must be instance 0'),
    (eos_ospf.parse_interface_v3, 'eos_ospf_interface_bdr.json', 'the OSPFv3 instance must be instance 0'),
    (eos_ospf.parse_neighbor_v3, 'eos_ospfv3_neighbor_ospfv3_form.json', 'the JSON has no OSPFv3 instance map'),
])
def test_ospfv3_parsers_refuse_other_shapes(parser, fixture, message):
    with pytest.raises(PackError, match=message):
        parser(raw(fixture))


def test_ospfv3_parsers_refuse_ospfv2_json_moved_to_instance_zero():
    # SYNTHETIC: the OSPFv2 JSON with its instance key renamed to "0".
    for parser, fixture, message in ((eos_ospf.parse_neighbor_v3, 'eos_ospf_neighbor_full.json', 'has no ospf3NeighborEntries field'),
                                     (eos_ospf.parse_interface_v3, 'eos_ospf_interface_bdr.json', 'has no indices field')):
        payload = json.loads(raw(fixture))
        payload['vrfs']['default']['instList'] = {'0': payload['vrfs']['default']['instList']['1']}
        with pytest.raises(PackError, match=message):
            parser(json.dumps(payload))


def test_ios_header_process_must_be_the_cell_process():
    # SYNTHETIC: the header names process 2.
    text = raw(IOS_NEIGHBOR).replace('(Process ID 1)', '(Process ID 2)')
    with pytest.raises(PackError, match='^converg.verify.ios ospf.neighbor: the OSPFv3 process id differs from the cell process 1$'):
        ios_ospf.parse_neighbor_detail_v3(text)
    assert ios_ospf.parse_neighbor_detail_v3(text, process='2')[IOS_KEY] == ios_neighbor()


def test_ios_second_process_header_is_refused():
    # SYNTHETIC: the capture pasted twice, as two processes would print it.
    with pytest.raises(PackError, match='prints more than one OSPFv3 process header'):
        ios_ospf.parse_neighbor_detail_v3(raw(IOS_NEIGHBOR) + raw(IOS_NEIGHBOR))


def test_ios_header_without_neighbors_is_zero_neighbors():
    # SYNTHETIC: the capture cut after its header. No capture shows this shape.
    header = raw(IOS_NEIGHBOR).split(' Neighbor 10.100.255.2')[0]
    assert ios_ospf.parse_neighbor_detail_v3(header) == {}


@pytest.mark.parametrize('parser,fixture', [
    (eos_ospf.parse_neighbor_v3, EOS_NEIGHBOR),
    (eos_ospf.parse_interface_v3, EOS_INTERFACE),
])
def test_eos_two_vrf_answer_is_refused(parser, fixture):
    # SYNTHETIC: a second VRF section beside the default one.
    payload = json.loads(raw(fixture))
    payload['vrfs']['CV_O'] = payload['vrfs']['default']
    with pytest.raises(PackError, match='the JSON must hold exactly one VRF section, the default VRF$'):
        parser(json.dumps(payload))
    payload['vrfs'] = {'CV_O': payload['vrfs']['default']}
    with pytest.raises(PackError, match='the JSON must hold exactly one VRF section, the default VRF$'):
        parser(json.dumps(payload))


@pytest.mark.parametrize('parser,fixture', [
    (eos_ospf.parse_neighbor_v3, EOS_NEIGHBOR),
    (eos_ospf.parse_interface_v3, EOS_INTERFACE),
])
def test_eos_second_instance_is_refused(parser, fixture):
    # SYNTHETIC: a second instance beside instance 0.
    payload = json.loads(raw(fixture))
    instances = payload['vrfs']['default']['instList']
    instances['1'] = instances['0']
    with pytest.raises(PackError, match='the OSPFv3 instance must be instance 0$'):
        parser(json.dumps(payload))


def test_eos_interface_vrf_must_match_its_section():
    # SYNTHETIC: the interface entry names another VRF.
    payload = json.loads(raw(EOS_INTERFACE))
    payload['vrfs']['default']['instList']['0']['indices']['Ethernet2']['vrf'] = 'CV_O'
    with pytest.raises(PackError, match='names VRF'):
        eos_ospf.parse_interface_v3(json.dumps(payload))


# ---- no process ----------------------------------------------------------------------------


@pytest.mark.parametrize('parser,fixture', [
    (ios_ospf.parse_neighbor_detail_v3, 'ios_ospfv3_neighbor_detail_no_process.txt'),
    (ios_ospf.parse_interface_v3, 'ios_ospfv3_interface_no_process.txt'),
])
def test_ios_empty_output_is_whole_cell_unreadable(parser, fixture):
    assert raw(fixture) == ''
    parsed = parser(raw(fixture))
    assert parsed == {} and len(parsed.unreadable) == 1
    part = parsed.unreadable[0]
    assert (part.key, part.fields, part.reason) == ('', None, 'cell_not_readable')
    assert part.text == 'empty output: IOS prints nothing for a missing OSPFv3 process'


@pytest.mark.parametrize('parser', [eos_ospf.parse_neighbor_v3, eos_ospf.parse_interface_v3])
def test_eos_empty_vrf_map_is_whole_cell_unreadable(parser):
    # The interface form is captured (pr5-eos_5); the neighbor form is not (O5d) and reuses it.
    assert json.loads(raw('eos_ospfv3_interface_no_process.json')) == {'vrfs': {}}
    parsed = parser(raw('eos_ospfv3_interface_no_process.json'))
    assert parsed == {} and len(parsed.unreadable) == 1
    part = parsed.unreadable[0]
    assert (part.key, part.fields, part.reason) == ('', None, 'cell_not_readable')
    assert part.text.startswith('the device returned no OSPFv3 instance in the default VRF')


# ---- roles ---------------------------------------------------------------------------------


def test_neighbor_role_comes_from_the_router_ids():
    # IOS: the neighbor 10.100.255.2 is the DR. EOS: the neighbor 10.100.255.1 is the BDR.
    assert ios_ospf.parse_neighbor_detail_v3(raw(IOS_NEIGHBOR))[IOS_KEY]['neighbor_role'] == 'DR'
    assert eos_ospf.parse_neighbor_v3(raw(EOS_NEIGHBOR))[EOS_KEY]['neighbor_role'] == 'BDR'
    # SYNTHETIC: the elected pair swapped.
    swapped = raw(IOS_NEIGHBOR).replace('DR is 10.100.255.2 BDR is 10.100.255.1', 'DR is 10.100.255.1 BDR is 10.100.255.2')
    assert ios_ospf.parse_neighbor_detail_v3(swapped)[IOS_KEY]['neighbor_role'] == 'BDR'
    payload = json.loads(raw(EOS_NEIGHBOR))
    entry = payload['vrfs']['default']['instList']['0']['ospf3NeighborEntries'][0]
    entry['designatedRouter'], entry['backupDesignatedRouter'] = '10.100.255.1', '10.100.255.2'
    assert eos_ospf.parse_neighbor_v3(json.dumps(payload))[EOS_KEY]['neighbor_role'] == 'DR'
    entry['designatedRouter'], entry['backupDesignatedRouter'] = '10.100.255.3', '10.100.255.4'
    assert eos_ospf.parse_neighbor_v3(json.dumps(payload))[EOS_KEY]['neighbor_role'] == 'DROTHER'
    entry['designatedRouter'], entry['backupDesignatedRouter'] = '0.0.0.0', '0.0.0.0'
    assert eos_ospf.parse_neighbor_v3(json.dumps(payload))[EOS_KEY]['neighbor_role'] is None


def test_ios_interface_role_disagreement_is_refused():
    # SYNTHETIC: the state word says DR, but the DR line names the neighbor.
    with pytest.raises(PackError, match='has State DR but the DR is 10.100.255.2'):
        ios_ospf.parse_interface_v3(raw(IOS_INTERFACE).replace('State BDR,', 'State DR,'))


# ---- unread lines and words stay named parts ------------------------------------------------


def test_ios_damaged_link_local_line_is_a_part():
    # SYNTHETIC: trailing text after the link-local line's last field.
    text = raw(IOS_NEIGHBOR).replace('FE80::A8C1:ABFF:FE5D:2832\n', 'FE80::A8C1:ABFF:FE5D:2832 extra\n')
    parsed = ios_ospf.parse_neighbor_detail_v3(text)
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == (IOS_KEY, frozenset({'address'}), f.UNPLACEABLE_LINE)
    expected = ios_neighbor()
    del expected['address']
    assert parsed[IOS_KEY] == expected


def test_ios_unknown_network_type_reads_only_the_block_identity():
    # SYNTHETIC: a network type word no OSPFv3 capture prints.
    parsed = ios_ospf.parse_interface_v3(raw(IOS_INTERFACE).replace('Network Type BROADCAST', 'Network Type POINT_TO_POINT'))
    [part] = parsed.unreadable
    assert part.reason == f.UNKNOWN_WORD and 'network_type' in part.fields and 'local_role' in part.fields
    record = parsed['GigabitEthernet3']
    assert record['process'] == '1' and record['area'] == '0.0.0.0' and 'local_role' not in record


def test_eos_unknown_state_word_is_a_part():
    # SYNTHETIC: an adjacency state word no capture prints.
    parsed = eos_ospf.parse_neighbor_v3(raw(EOS_NEIGHBOR).replace('"full"', '"loadingSoon"'))
    [part] = parsed.unreadable
    assert (part.key, part.fields, part.reason) == (EOS_KEY, frozenset({'state'}), f.UNKNOWN_WORD)


@pytest.mark.parametrize('text', ['FE80::1%Gi3', '10.0.0.1', '2001:db8::1', 'fe80::zz'])
def test_link_local_domain(text):
    with pytest.raises(PackError):
        f.link_local(text, 'test', 'address')


# ---- declarations and intake ----------------------------------------------------------------


@pytest.mark.parametrize('platform,cell,commands', [(IOS, IOS_CELL, IOS_COMMANDS), (EOS, EOS_CELL, EOS_COMMANDS)])
def test_literal_reads_declared_in_the_ospfv3_cell(platform, cell, commands):
    for read_id, command in commands.items():
        read = bindings.read_for(platform, read_id, cell)
        assert read is not None and read.command == command and not read.parameters
        assert read.certified and read.enumerates
    process = bindings.declared_read(platform, f.PROCESS_READ, cell)
    assert process.command == ('show ipv6 ospf' if platform == IOS else 'show ipv6 ospf | json')
    assert process.certified and process.enumerates
    neighbor = bindings.read_for(platform, f.NEIGHBOR_READ, cell)
    if platform == IOS:
        assert neighbor.witnesses == ('uptime',)
    else:
        assert neighbor.witnesses == () and neighbor.availability_reason == 'uncertified_clock_basis'
    # The OSPFv2 literal reads stay first for callers that name no cell.
    assert bindings.declared_read(platform, f.NEIGHBOR_READ).cell == ospf.CELL
    assert ospf.CATEGORY.describe(cell) == f"OSPF ospfv3 in default VRF, process {cell.to_dict()['process']}"


def interface_task(platform, *, process=1, area=True, extra=None):
    adapter = adapter_for(platform)
    af = {'afi': 'ipv6', 'priority': 1}
    if platform == IOS:
        af['cost'] = {'interface_cost': 1}
        if area:
            af['process'] = {'id': process, 'area_id': '0'}
    else:
        af['cost'] = 10
        if area:
            af['area'] = {'area_id': '0.0.0.0'}
    af.update(extra or {})
    args = {'config': [{'name': 'Gi3' if platform == IOS else 'Ethernet2', 'address_family': [af]}], 'state': 'merged'}
    return CapturedTask(sequence=1, host='ios-01' if platform == IOS else 'eos-01', action=adapter.action,
                        fields=adapter.extract(args)), args


@pytest.mark.parametrize('platform,cell', [(IOS, IOS_CELL), (EOS, EOS_CELL)])
def test_ipv6_interface_entry_plans_the_ospfv3_reads(platform, cell):
    task, _ = interface_task(platform)
    assert {entry['cell']['process'] for entry in task.fields['entries']} == {cell.to_dict()['process']}
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems and plan.obligations
    assert {item.cell for item in plan.obligations} == {cell}
    commands = IOS_COMMANDS if platform == IOS else EOS_COMMANDS
    assert {read.command for read in plan.reads} == set(commands.values())


def test_ios_ipv6_entry_in_another_process_has_no_reader():
    task, _ = interface_task(IOS, process=2)
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.availability_reason == 'no_reader_for_cell'


def ospfv3_task(platform, process):
    adapter = adapter_for(platform, 'ospfv3')
    args = {'config': {'processes': [process]}, 'state': 'merged'}
    return CapturedTask(sequence=1, host='ios-01' if platform == IOS else 'eos-01', action=adapter.action,
                        fields=adapter.extract(args))


@pytest.mark.parametrize('platform,process', [
    (IOS, {'process_id': 1, 'router_id': '10.100.255.1', 'areas': [{'area_id': '0'}]}),
    (EOS, {'vrf': 'default', 'router_id': '10.100.255.2', 'areas': [{'area_id': '0.0.0.0'}]}),
])
def test_ospfv3_process_intent_names_the_measured_fields(platform, process):
    task = ospfv3_task(platform, process)
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.klass == classify.SUPPORTED_CONFIG
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    assert {item.kind for item in plan.obligations} == {'ospf.process.router_id', 'ospf.process.areas'}


@pytest.mark.parametrize('platform,process', [
    (IOS, {'process_id': 1, 'router_id': '10.100.255.1'}),
    (EOS, {'vrf': 'default', 'router_id': '10.100.255.2'}),
])
def test_ospfv3_vaulted_router_id_is_withheld(platform, process):
    adapter = adapter_for(platform, 'ospfv3')
    fields = {**adapter.extract({'config': {'processes': [process]}, 'state': 'merged'}),
              'vaulted_paths': ['config.processes[0].router_id']}
    task = CapturedTask(sequence=1, host='ios-01' if platform == IOS else 'eos-01', action=adapter.action,
                        fields=fields)
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.availability_reason == 'vaulted_value'
    leaves = {record['path']: record['reason'] for record in classify.coverage_for(task, result) if record['path']}
    assert leaves['config.processes[0].router_id'] == 'vaulted_value'


def test_eos_ospfv3_without_vrf_is_invalid():
    # The module itself fails on a process without vrf (KeyError 'vrf'); no intent is derived.
    task = ospfv3_task(EOS, {'router_id': '10.100.255.2'})
    assert list(task.fields['invalid']) == ['config.processes[0].vrf']
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.klass == classify.UNSUPPORTED and 'config.processes[0].vrf' in result.reason
    assert ospfv3_task(EOS, {'vrf': 'default', 'router_id': '10.100.255.2'}).fields['invalid'] == ()


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_ospfv3_adapters_are_bound_with_the_ospfv2_states(platform):
    adapter = adapter_for(platform, 'ospfv3')
    assert adapter is bindings.get('ospf', platform).adapters[adapter.action]
    assert adapter.states == frozenset({'merged', 'replaced'})
    assert {'state', 'config.processes[].router_id', 'config.processes[].areas[].area_id'} <= set(adapter.claimed_fields)


def ospfv3_withheld_cases():
    import importlib
    for platform in (IOS, EOS):
        adapter = adapter_for(platform, 'ospfv3')
        spec = getattr(importlib.import_module(adapter.argspec_module), adapter.argspec_class).argument_spec

        def walk(options, prefix=(), platform=platform, claimed=adapter.claimed_fields):
            for name, node in options.items():
                path = (*prefix, name + ('[]' if node.get('type') == 'list' else ''))
                if node.get('options'):
                    yield from walk(node['options'], path)
                elif path[0].startswith('config') and '.'.join(path) not in claimed:
                    yield pytest.param(platform, path, id=f'{platform}-' + '.'.join(path))
        yield from walk(spec)


@pytest.mark.parametrize('platform,path', list(ospfv3_withheld_cases()))
def test_ospfv3_leaf_has_no_assertion_and_names_its_reason(platform, path):
    adapter = adapter_for(platform, 'ospfv3')
    args = {'config': {'processes': [{'process_id': 1} if platform == IOS else {'vrf': 'default'}]}, 'state': 'merged'}
    node = args
    for part in path[:-1]:
        name = part.removesuffix('[]')
        node = node.setdefault(name, [{}])[0] if part.endswith('[]') else node.setdefault(name, {})
    node[path[-1].removesuffix('[]')] = ['unused'] if path[-1].endswith('[]') else 'unused'
    fields = adapter.extract(args)
    assert adapter.to_assertions('router', fields, bindings.get('ospf', platform)) == []
    assert obligations.derive([]) == []
    indexed = '.'.join(p.replace('[]', '[0]') for p in path)
    assert adapter.unclaimed_reasons(fields).leaf_reasons[indexed] == 'no_reader_for_leaf'


# ---- verdicts through plan, observe and reconcile --------------------------------------------


def sources(platform, neighbor=None, interface=None):
    commands = IOS_COMMANDS if platform == IOS else EOS_COMMANDS
    names = (IOS_NEIGHBOR, IOS_INTERFACE) if platform == IOS else (EOS_NEIGHBOR, EOS_INTERFACE)
    return {commands[f.NEIGHBOR_READ]: raw(names[0]) if neighbor is None else neighbor,
            commands[f.INTERFACE_READ]: raw(names[1]) if interface is None else interface}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_adjacency_and_interface_rows_pass(tmp_path, platform):
    extra = {'passive_interface': False} if platform == EOS else {}
    _, args = interface_task(platform, extra=extra)
    result, plan, observed = run_task(platform, args, sources(platform))
    assert result.status == 'PASS', result.summary
    kinds = {item.kind for item in plan.obligations}
    assert kinds == {ospf.KIND, 'ospf.interface.area', 'ospf.interface.cost', 'ospf.interface.priority',
                     *(('ospf.interface.passive',) if platform == EOS else ())}
    adjacency = next(item for item in plan.obligations if item.kind == ospf.KIND)
    [record] = [record for record in FactIndex(plan.reads, observed, plan.obligations).history(adjacency)[-1].family.records
                if record.values['kind'] == 'adjacency']
    assert record.values['state'] == 'FULL'
    assert record.values['pair_role'] == ('BDR/DR' if platform == IOS else 'DR/BDR')
    assert record.values['uptime']['certified'] is (platform == IOS)
    publish(tmp_path, f'ospfv3-{platform}-pass', result, plan, observed)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_wrong_interface_value_fails(tmp_path, platform):
    _, args = interface_task(platform, extra={'cost': {'interface_cost': 99} if platform == IOS else 99})
    result, plan, observed = run_task(platform, args, sources(platform))
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    publish(tmp_path, f'ospfv3-{platform}-cost', result, plan, observed)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_no_process_is_named_cell_not_readable(tmp_path, platform):
    if platform == IOS:
        empty = {'neighbor': raw('ios_ospfv3_neighbor_detail_no_process.txt'),
                 'interface': raw('ios_ospfv3_interface_no_process.txt')}
    else:
        empty = {'neighbor': raw('eos_ospfv3_neighbor_no_process.json'),
                 'interface': raw('eos_ospfv3_interface_no_process.json')}
    _, args = interface_task(platform)
    result, plan, observed = run_task(platform, args, sources(platform, **empty))
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert 'cell_not_readable' in result.summary
    publish(tmp_path, f'ospfv3-{platform}-no-process', result, plan, observed)


def test_adapter_registry_names_the_ospfv3_actions():
    assert adapters.for_action('cisco.ios.ios_ospfv3').module == 'ospfv3'
    assert adapters.for_action('arista.eos.eos_ospfv3').module == 'ospfv3'


# ---- preservation scope ---------------------------------------------------------------------


@pytest.mark.parametrize('cell', [ospf.CELL, IOS_CELL, EOS_CELL,
                                  c.Cell.from_dict({'vrf': 'CV_O', 'protocol': 'ospfv2', 'process': '2'})])
def test_preservation_scope_resolves_to_its_own_cell(cell):
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation
    phrase = ospf.CATEGORY.preservation.scope(cell)
    report = {'scope': phrase, 'context': {'subjects': [{'cell': cell.to_dict()}]}, 'cells': [], 'findings': []}
    assert preservation._scope_domains(report) == [(ospf.CATEGORY, cell)]
    # The default OSPFv2 cell keeps the wording stored evidence already carries.
    assert (phrase == 'OSPF neighbors present at read') is (cell == ospf.CELL)


def run_preserved(platform, args, sources):
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, packs
    from test_observing import Clock
    adapter = adapter_for(platform)
    device = 'ios-01' if platform == IOS else 'eos-01'
    task = CapturedTask(sequence=1, action=adapter.action, host=device, fields=adapter.extract(args),
                        start_status='paired', started_monotonic=0, ended_monotonic=1,
                        started_at='2026-10-07T00:00:00Z', ended_at='2026-10-07T00:00:01Z')
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=True)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'ospfv3-preserved', 10
    plan.preservation['started_monotonic'] = 0
    clock = Clock()
    clock.seconds = 10
    observed, _ = observing.observe_device(device, packs.for_platform(platform),
        [item.to_dict() for item in plan.obligations], lambda command, timeout: sources[command],
        reads=plan.reads, policy=plan.sampling_policy, started_at=10,
        now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-07T00:00:20Z')
    return deciding.reconcile({**plan.to_dict(), 'digest': plan.digest()}, [
        {'device': device, 'plan_digest': plan.digest(), 'observations': [item.to_dict() for item in observed]}])


@pytest.mark.parametrize('platform,cell', [(IOS, IOS_CELL), (EOS, EOS_CELL)])
def test_preservation_names_the_ospfv3_cell(platform, cell):
    _, args = interface_task(platform)
    result = run_preserved(platform, args, sources(platform))
    assert result.status == 'PASS', result.summary
    assert f"OSPF neighbors present at read for ospfv3 process {cell.to_dict()['process']} in default VRF" in result.summary

@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('present', [True, False])
def test_measured_process_fields_reach_the_published_verdict(tmp_path, platform, present):
    vendor, extension = ('ios', 'txt') if platform == IOS else ('eos', 'json')
    router = '10.100.255.1' if platform == IOS else '10.100.255.2'
    command = 'show ipv6 ospf' if platform == IOS else 'show ipv6 ospf | json'
    suffix = '' if present else '_absent'
    process = {'process_id': 1} if platform == IOS else {'vrf': 'default'}
    process.update(router_id=router, areas=[{'area_id': '0'}])
    args = {'config': {'processes': [process]}, 'state': 'merged'}
    result, plan, observed = run_task(platform, args, {command: raw(f'{vendor}_ospfv3_process{suffix}.{extension}')},
                                      module='ospfv3')
    assert result.status == ('PASS' if present else 'FAIL'), result.summary
    if not present:
        assert result.codes == ['STATE_MISMATCH']
    publish(tmp_path, f'{vendor}-v3-process{suffix}', result, plan, observed)


@pytest.mark.parametrize('fixture,status', [('ios_ospfv3_interface_passive.txt', 'PASS'),
                                            ('ios_ospfv3_interface.txt', 'FAIL')])
def test_measured_ios_ipv6_passive_interface(tmp_path, fixture, status):
    process = {'process_id': 1, 'address_family': [{'afi': 'ipv6', 'unicast': True, 'passive_interface': 'Gi3'}]}
    result, plan, observed = run_task(IOS, {'config': {'processes': [process]}, 'state': 'merged'},
                                      {'show ipv6 ospf interface': raw(fixture)}, module='ospfv3')
    assert result.status == status, result.summary
    assert [item.kind for item in plan.obligations] == ['ospf.interface.passive']
    publish(tmp_path, 'ios-v3-passive', result, plan, observed)
