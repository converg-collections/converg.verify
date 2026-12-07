"""Scoped OSPF commands, captured identities, and independent sealed cells."""
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    observing,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex, ReadValues
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    ReadInstance,
)
from ospf_set_gate import EOS, IOS, raw
from test_observing import Clock
from test_ospf_category import adapter_for, publish, run_task
from test_seal_logic import HOSTVARS


def cell(vrf='CV_O', process='2'):
    return c.Cell.from_dict({'vrf': vrf, 'protocol': 'ospfv2', 'process': process})


def task(platform, selected=None, sequence=1):
    selected = selected or cell()
    adapter = adapter_for(platform, 'ospfv2')
    args = {'config': {'processes': [{'process_id': int(selected.to_dict()['process']),
             'vrf': selected.to_dict()['vrf'], 'router_id': '10.100.4.1' if platform == IOS else '10.100.4.2'}]}}
    return CapturedTask(sequence=sequence, host='ios-01' if platform == IOS else 'eos-01',
                        action=adapter.action, fields=adapter.extract(args)).to_dict()


def test_ios_scoped_capture_meaning():
    peers = ios_ospf.parse_neighbor_detail_process(raw('ios_ospf_neighbor_detail_process2.txt'))
    assert peers['10.100.4.2/GigabitEthernet4']['state'] == 'FULL'
    interfaces = ios_ospf.parse_interface_process(raw('ios_ospf_interface_process2.txt'))
    assert interfaces['GigabitEthernet4']['process'] == '2'
    assert interfaces['GigabitEthernet4']['local_role'] == 'BDR'
    assert peers == ios_ospf.parse_neighbor_detail(raw('ios_ospf_neighbor_detail_process2.txt'))
    both = ios_ospf.parse_neighbor_detail(raw('ios_ospf_neighbor_detail_both.txt'))
    assert len(both) > len(peers) and set(peers) < set(both)


@pytest.mark.parametrize('platform,parser,fixture', [
    (IOS, ios_ospf.parse_process_any, 'ios_ospf_process_vrf.txt'),
    (EOS, eos_ospf.parse_process_vrf, 'eos_ospf_process_vrf.json'),
])
def test_process_identity_and_published_router_id(tmp_path, platform, parser, fixture):
    parsed = parser(raw(fixture))
    assert parsed['vrf'] == 'CV_O' and parsed['process_id'] == '2'
    ospf.schema(f.PROCESS_READ, parsed)
    process = {'process_id': 2, 'vrf': 'CV_O', 'router_id': '10.100.4.1' if platform == IOS else '10.100.4.2'}
    command = 'show ip ospf 2' if platform == IOS else 'show ip ospf vrf CV_O | json'
    result, plan, observed = run_task(platform, {'config': {'processes': [process]}}, {command: raw(fixture)}, 'ospfv2')
    assert result.status == 'PASS', result.summary
    publish(tmp_path, 'scoped-process-' + platform, result, plan, observed)


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('wrong', [cell('OTHER'), cell(process='3')])
def test_process_identity_mismatch_is_absent(tmp_path, platform, wrong):
    fixture = 'ios_ospf_process_vrf.txt' if platform == IOS else 'eos_ospf_process_vrf.json'
    process = {'process_id': int(wrong.to_dict()['process']), 'vrf': wrong.to_dict()['vrf'],
               'router_id': '10.100.4.1' if platform == IOS else '10.100.4.2'}
    read = bindings.read_for(platform, f.PROCESS_READ, wrong)
    command = read.command_for(read.arguments(c.SubjectKey('router', wrong, 'process')), wrong)
    result, plan, observed = run_task(platform, {'config': {'processes': [process]}}, {command: raw(fixture)}, 'ospfv2')
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    assert 'process is absent' in result.summary
    publish(tmp_path, 'identity-' + platform + '-' + wrong.to_dict()['vrf'] + wrong.to_dict()['process'], result, plan, observed)


def test_ios_interface_and_adjacency_pass(tmp_path):
    args = {'config': [{'name': 'Gi4', 'address_family': [{'afi': 'ipv4',
            'process': {'id': 2, 'area_id': '0'}, 'cost': {'interface_cost': 1}}]}]}
    result, plan, observed = run_task(IOS, args, {
        'show ip ospf 2 interface': raw('ios_ospf_interface_process2.txt'),
        'show ip ospf 2 neighbor detail': raw('ios_ospf_neighbor_detail_process2.txt')})
    assert result.status == 'PASS', result.summary
    assert {item.kind for item in plan.obligations} == {ospf.KIND, 'ospf.interface.area', 'ospf.interface.cost'}
    publish(tmp_path, 'ios-process2-interface-adjacency', result, plan, observed)


def test_no_process_is_whole_cell_unreadable():
    parsed = ios_ospf.parse_neighbor_detail_process(raw('ios_ospf_no_process.txt'))
    assert parsed == {} and len(parsed.unreadable) == 1
    part = parsed.unreadable[0]
    assert (part.key, part.fields, part.reason) == ('', None, 'cell_not_readable')
    assert part.text == 'the device has no OSPF process with that id'
    # O13 is absent. Applying the captured refusal to other commands tests the rule only.
    assert ios_ospf.parse_interface_process(raw('ios_ospf_no_process.txt')) == parsed
    assert ios_ospf.parse_process_any(raw('ios_ospf_no_process.txt')) == {}
    with pytest.raises(PackError):
        ios_ospf.parse_neighbor_detail_process(raw('ios_ospf_no_process.txt') + 'unexpected text')


def test_no_process_verdicts_are_named(tmp_path):
    args = {'config': [{'name': 'Gi4', 'address_family': [{'afi': 'ipv4', 'process': {'id': 2, 'area_id': '0'}}]}]}
    result, plan, observed = run_task(IOS, args, {
        'show ip ospf 2 interface': raw('ios_ospf_interface_process2.txt'),
        'show ip ospf 2 neighbor detail': raw('ios_ospf_no_process.txt')})
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert 'cell_not_readable' in result.summary
    adjacency = next(item for item in plan.obligations if item.kind == ospf.KIND)
    assert not FactIndex(plan.reads, observed, plan.obligations).history(adjacency)[0].family.enumerated
    publish(tmp_path, 'ios-missing-neighbor-process', result, plan, observed)
    # Synthetic command reuse, not certification of the missing O13 capture.
    result, plan, observed = run_task(IOS, {'config': {'processes': [{'process_id': 2, 'vrf': 'CV_O', 'router_id': '10.100.4.1'}]}},
                                      {'show ip ospf 2': raw('ios_ospf_no_process.txt')}, 'ospfv2')
    assert result.codes == ['STATE_MISMATCH'] and 'process is absent' in result.summary
    publish(tmp_path, 'ios-missing-process-rule', result, plan, observed)


def test_eos_scoped_neighbor_meaning_and_uncertified_interface():
    parsed = eos_ospf.parse_neighbor_detail_vrf(raw('eos_ospf_neighbor_detail_vrf.json'))
    peer = parsed['10.100.4.1/Ethernet3']
    assert peer['state'] == 'FULL' and peer['neighbor_role'] == 'BDR'
    assert not parsed.unreadable
    read = bindings.read_for(EOS, f.INTERFACE_READ, cell())
    assert not read.certified
    # Existing default JSON validates grammar only. No CV_O interface JSON was captured.
    interface = eos_ospf.parse_interface_vrf(raw('eos_ospf_interface_bdr.json'))
    assert interface['Ethernet1']['process'] == '1'
    assert interface == eos_ospf.parse_interface(raw('eos_ospf_interface_bdr.json'))


def test_eos_two_vrfs_refused():
    with pytest.raises(PackError, match='^the JSON must contain exactly one VRF section$'):
        eos_ospf.parse_neighbor_detail_vrf(raw('eos_ospf_neighbor_detail_vrf_all.json'))


@pytest.mark.parametrize('parser', [eos_ospf.parse_neighbor_detail_vrf, eos_ospf.parse_interface_vrf])
@pytest.mark.parametrize('payload', [{'vrfs': {}}, {'vrfs': {'CV_O': {}}}, {'vrfs': {'CV_O': {'instList': {}}}}])
def test_eos_missing_instance_is_whole_cell(parser, payload):
    # Synthetic missing-VRF shapes check the rule; O12 has not been captured.
    result = parser(json.dumps(payload))
    assert result == {} and len(result.unreadable) == 1
    part = result.unreadable[0]
    assert (part.key, part.fields, part.reason) == ('', None, 'cell_not_readable')
    assert part.text.endswith('EOS prints the same for both')
    assert eos_ospf.parse_process_vrf(json.dumps(payload)) == {}


@pytest.mark.parametrize('parser', [eos_ospf.parse_neighbor_detail_vrf, eos_ospf.parse_interface_vrf, eos_ospf.parse_process_vrf])
def test_eos_multiple_instances_and_malformed_maps_refused(parser):
    for payload in ({'vrfs': {'CV_O': {'instList': {'1': {}, '2': {}}}}}, {'vrfs': []},
                    {'vrfs': {'CV_O': {'instList': []}}}, {'vrfs': {'CV_O': []}}):
        with pytest.raises(PackError):
            parser(json.dumps(payload))


def test_ios_multiple_process_blocks_refused():
    with pytest.raises(PackError, match='exactly one process block'):
        ios_ospf.parse_process_any(raw('ios_ospf_process_default.txt') + raw('ios_ospf_process_vrf.txt'))


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_scoped_commands_and_literal_precedence(platform):
    plan = planning.build_plan([task(platform)], HOSTVARS, preservation_enabled=False)
    assert plan.obligations and not plan.problems
    assert {read.read_id for read in plan.reads} == {f.PROCESS_READ}
    expected = ({f.NEIGHBOR_READ: 'show ip ospf 2 neighbor detail', f.INTERFACE_READ: 'show ip ospf 2 interface',
                 f.PROCESS_READ: 'show ip ospf 2'} if platform == IOS else
                {f.NEIGHBOR_READ: 'show ip ospf neighbor detail vrf CV_O | json',
                 f.INTERFACE_READ: 'show ip ospf interface vrf CV_O | json', f.PROCESS_READ: 'show ip ospf vrf CV_O | json'})
    for rid, command in expected.items():
        declared = bindings.read_for(platform, rid, cell())
        args = declared.arguments(c.SubjectKey('router', cell(), 'process'))
        assert args == {'vrf': 'CV_O', 'process': '2'}
        assert declared.command_for(args, cell()) == command
        sealed = ReadInstance.create('ios-01' if platform == IOS else 'eos-01', platform, rid, cell(), args, command)
        artifact._validate_read(json.loads(json.dumps(sealed.to_dict())), 0)
        literal = bindings.read_for(platform, rid, ospf.CELL)
        assert literal is bindings.declared_read(platform, rid, ospf.CELL)
        assert literal.cell == ospf.CELL and not literal.parameters


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('dimension,value', [('vrf', 'CV_O;reload'), ('vrf', 'all'), ('process', '0'), ('process', '01'),
                                            ('process', '65536'), ('process', '٢')])
def test_tampered_cell_never_builds_command(platform, dimension, value):
    selected = cell(); values = selected.to_dict(); values[dimension] = value
    bad = c.Cell.from_dict(values)
    declared = bindings.read_for(platform, f.PROCESS_READ, selected)
    args = {'vrf': bad.to_dict()['vrf'], 'process': bad.to_dict()['process']}
    with pytest.raises(ValueError):
        declared.command_for(args, bad)
    assert bindings.declared_read(platform, f.PROCESS_READ, bad) is None


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('vrf,process', [('CV_O;reload', '2'), ('all', '2'), ('CV_O', '0')])
def test_tampered_task_cell_plans_no_command(platform, vrf, process):
    plan = planning.build_plan([task(platform, cell(vrf, process))], HOSTVARS, preservation_enabled=False)
    assert not plan.reads and not plan.obligations


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_unsent_parameter_tamper_never_calls_device(platform):
    read = bindings.read_for(platform, f.PROCESS_READ, cell())
    parameters = {'vrf': 'CV_O', 'process': '2'}
    command = read.command_for(parameters, cell())
    parameters['vrf' if platform == IOS else 'process'] = 'OTHER' if platform == IOS else '3'
    sealed = ReadInstance.create('router', platform, f.PROCESS_READ, cell(), parameters, command)
    calls = []; clock = Clock()
    acquired, error = observing._read_once(packs.for_platform(platform), [sealed], lambda *args: calls.append(args),
                                          10, 100, clock.now, lambda: '2026-10-07T03:00:00Z', 0)
    assert not acquired and error and not calls
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_read(json.loads(json.dumps(sealed.to_dict())), 0)


def test_process_parameter_boundaries():
    assert all(f.process_parameter(value) for value in ('1', '2', '65535'))
    assert all(not f.process_parameter(value) for value in ('0', '01', '65536', '-1', '1.0', '', None, 2, True))


def test_vrf_parameter_is_the_bgp_vrf_domain():
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
    values = ('CV_O', 'default', 'a' * 64, 'a' * 65, 'all', 'CV_O;reload', 'CV O', '', '-x', None, 2)
    assert [f.vrf_parameter(value) for value in values] == [eos_bgp.vrf_parameter(value) for value in values]
    assert [f.vrf_parameter(value) for value in values[:3]] == [True] * 3


@pytest.mark.parametrize('platform,read_id', [(p, rid) for p in (IOS, EOS) for rid in (f.NEIGHBOR_READ, f.INTERFACE_READ)])
def test_whole_cell_part_is_declared(platform, read_id):
    from ansible_collections.converg.verify.plugins.plugin_utils.parts import validate_parts
    read = bindings.read_for(platform, read_id, cell())
    result = (ios_ospf.parse_neighbor_detail_process(raw('ios_ospf_no_process.txt')) if platform == IOS else
              eos_ospf.parse_neighbor_detail_vrf('{"vrfs": {}}'))
    from ansible_collections.converg.verify.plugins.plugin_utils.records import canonical_parts
    validate_parts({"parts": canonical_parts(result.unreadable)}, read, platform)
    assert read.key_domain is ospf.CATEGORY.key_domain


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_two_cells_keep_distinct_instances_and_records(platform):
    plan = planning.build_plan([task(platform, ospf.CELL), task(platform, sequence=2)], HOSTVARS, preservation_enabled=False)
    assert len(plan.reads) == 2 and len({read.read for read in plan.reads}) == 2
    device = plan.devices[0]; vendor, extension = ('ios', 'txt') if platform == IOS else ('eos', 'json')
    clock = Clock(); clock.seconds = 10
    sources = {read.command: raw(f'{vendor}_ospf_process_' + ('default' if read.cell == ospf.CELL else 'vrf') + '.' + extension)
               for read in plan.reads}
    observed, _ = observing.observe_device(device, packs.for_platform(platform), [item.to_dict() for item in plan.obligations],
        lambda command, timeout: sources[command], reads=plan.reads, policy=plan.sampling_policy, started_at=10,
        now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-07T00:00:20Z')
    values = ReadValues({o.read: o.rounds[0].value for o in observed}, {r.read: r for r in plan.reads})
    assert {values.reads[key].cell for key in values.instances} == {ospf.CELL, cell()}
    index = FactIndex(plan.reads, observed, plan.obligations)
    for item in plan.obligations:
        entry = index.history(item)[0]
        assert entry.error is None
        records = entry.family.records
        assert len(records) == 1 and records[0].subject.cell == item.cell
        expected = ('10.100.255.1' if platform == IOS else '10.100.255.2') if item.cell == ospf.CELL else (
                    '10.100.4.1' if platform == IOS else '10.100.4.2')
        assert records[0].values['router_id'] == expected


def test_eos_foreign_instance_drops_interface_and_neighbors():
    interfaces = eos_ospf.parse_interface_vrf(raw('eos_ospf_interface_bdr.json'))
    neighbors = eos_ospf.parse_neighbor_detail_vrf(raw('eos_ospf_neighbor_full.json'))
    family = ospf.decode('router', {f.INTERFACE_READ: interfaces, f.NEIGHBOR_READ: neighbors}, cell(process='2'), unreadable={})
    assert not family.records


@pytest.mark.parametrize('identity', [{'vrf': 'CV_O'}, {'process_id': '2'}, {'vrf': 2, 'process_id': '2'},
                                     {'vrf': 'CV_O', 'process_id': 2}])
def test_process_schema_checks_identity(identity):
    with pytest.raises(ValueError):
        ospf.schema(f.PROCESS_READ, {'process': {'router_id': '10.100.4.1'}, **identity})


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_two_cells_seal_each_read_id(monkeypatch, platform):
    from ansible_collections.converg.verify.plugins.plugin_utils import obligations
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    device = 'ios-01' if platform == IOS else 'eos-01'
    items = []
    for selected in (ospf.CELL, cell()):
        interface = ('GigabitEthernet2' if selected == ospf.CELL else 'GigabitEthernet4') if platform == IOS else (
                     'Ethernet1' if selected == ospf.CELL else 'Ethernet3')
        for kind, peer, expected in ((ospf.KIND, '', {'interface': interface, 'area': '0.0.0.0'}),
                                     ('ospf.process.router_id', 'process', {'router_id': '10.100.4.1' if platform == IOS else '10.100.4.2'})):
            item = Obligation(f'{len(items)+1:016x}', device, kind, peer, expected, cell=selected, category='ospf')
            items.append(replace(item, rows=ospf.rows(item)))
    # Explicit obligations exercise planning for every read without inventing module leaves.
    monkeypatch.setattr(obligations, 'derive', lambda intents: items)
    plan = planning.build_plan([task(platform)], HOSTVARS, preservation_enabled=False)
    assert not plan.problems and len(plan.reads) == 6
    for rid in (f.INTERFACE_READ, f.NEIGHBOR_READ, f.PROCESS_READ):
        reads = [read for read in plan.reads if read.read_id == rid]
        assert len(reads) == 2 and {read.cell for read in reads} == {ospf.CELL, cell()}
        values = ReadValues({read.read: {'selected': read.cell.to_dict()} for read in reads}, {r.read: r for r in reads})
        assert len(values.instances) == 2
        for reference, value in values.instances.items():
            assert value['selected'] == values.reads[reference].cell.to_dict()
        with pytest.raises(ValueError, match='multiple instances'):
            values[rid]


def test_eos_process_container_identity_is_checked():
    data = json.loads(raw('eos_ospf_process_vrf.json'))
    data['vrfs']['CV_O']['instList']['2']['instanceId'] = 3
    with pytest.raises(PackError, match='identity disagrees'):
        eos_ospf.parse_process_vrf(json.dumps(data))
