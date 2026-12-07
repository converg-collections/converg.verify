"""OSPF production intake, capture verdicts, and stored evidence."""
import importlib
import json
import os
from pathlib import Path

import pytest
import vendor_shapes  # noqa: F401
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    deciding,
    obligations,
    observing,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from ospf_set_gate import EOS, IOS, raw, reconcile
from test_observing import Clock
from test_seal_logic import HOSTVARS

PROTOTYPES = [
    (IOS, 'GigabitEthernet2', 'ios_ospf_interface_dr.txt', 'ios_ospf_neighbor_detail_full.txt', 'PASS'),
    (IOS, 'GigabitEthernet5', 'ios_ospf_interface_loopback_drother.txt', 'ios_ospf_neighbor_detail_exstart.txt', 'FAIL'),
    (IOS, 'GigabitEthernet2', 'ios_ospf_interface_dr.txt', 'ios_ospf_neighbor_detail_absent.txt', 'FAIL'),
    (EOS, 'Ethernet1', 'eos_ospf_interface_bdr.json', 'eos_ospf_neighbor_full.json', 'PASS'),
    (EOS, 'Ethernet1', 'eos_ospf_interface_drother.json', 'eos_ospf_neighbor_detail_2ways.json', 'PASS'),
    (EOS, 'Ethernet1', 'eos_ospf_interface_bdr.json', 'eos_ospf_neighbor_detail_init.json', 'FAIL'),
]


def publish(tmp_path, name, result, plan, observed):
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    body, counts = deciding.build_body_and_counts(sealed, [
        {'device': plan.devices[0], 'plan_digest': plan.digest(), 'observations': [o.to_dict() for o in observed]}])
    output = Path(os.environ.get('OSPF_EVIDENCE', tmp_path))
    output.mkdir(exist_ok=True, parents=True)
    written = artifact.write(output, name, result, body, {})
    counts['tasks'] = 1
    public = artifact.public_result(name, result, written, counts)
    stored = json.loads(written.path.read_text())
    sealed = json.loads(json.dumps(sealed))
    replayed = deciding.reconcile(sealed, [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                                          'observations': stored['observations']}])
    replay = artifact.recomputed_result(replayed, body)
    reading = replay.pop('reading')
    if sealed.get('proof') is not None:
        assert (reading['contract'], reading['anchored'], reading['notice']) == (
            sealed['proof']['version'], False, planning.PROOF_OFFLINE)
        assert reading['coverage'] == sealed['coverage']
    else:
        assert (reading['contract'], reading['anchored'], reading['notice']) == ('legacy', False, planning.LEGACY_OFFLINE)
        assert not any(row['disposition'] == 'verified' for row in reading['coverage'])
    assert replay == {key: public[key] for key in replay}
    (output / f'{name}-plan.json').write_text(json.dumps(sealed, indent=2))
    (output / f'{name}-result.json').write_text(json.dumps({
        'status': result.status, 'codes': result.codes, 'summary': result.summary,
        'preservation': result.preservation, 'public': public, 'recomputed': replay,
    }, indent=2))
    return replay


@pytest.mark.parametrize('platform,interface,local,neighbor,status', PROTOTYPES)
def test_six_published_prototypes(monkeypatch, tmp_path, platform, interface, local, neighbor, status):
    result, plan, observed = reconcile(monkeypatch, platform, [interface], raw(local), [raw(neighbor)] * 3,
                                       preservation=True)
    assert result.status == status, result.summary
    assert not any(finding.get('peer') in {'process', interface} for finding in result.preservation.get('findings', []))
    publish(tmp_path, neighbor.split('.')[0], result, plan, observed)


def adapter_for(platform, module='ospf_interfaces'):
    vendor = 'ios' if platform == IOS else 'eos'
    collection = 'cisco' if platform == IOS else 'arista'
    return adapters.for_action(f'{collection}.{vendor}.{vendor}_{module}')


def interface_args(platform, state='merged', *, area=False):
    af = {'afi': 'ipv4', 'cost': {'interface_cost': 1} if platform == IOS else 10, 'priority': 1}
    if area:
        af['process' if platform == IOS else 'area'] = {'id': 1, 'area_id': '0'} if platform == IOS else {'area_id': '0'}
    if platform == EOS:
        af['passive_interface'] = True
    return {'config': [{'name': 'Gi3' if platform == IOS else 'ethernet2', 'address_family': [af]}], 'state': state}


def run_task(platform, args, sources, module='ospf_interfaces'):
    adapter = adapter_for(platform, module)
    device = 'ios-01' if platform == IOS else 'eos-01'
    task = CapturedTask(sequence=1, action=adapter.action, host=device, fields=adapter.extract(args),
                        start_status='paired', started_monotonic=0, ended_monotonic=1,
                        started_at='2026-10-07T00:00:00Z', ended_at='2026-10-07T00:00:01Z')
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'ospf-capture', 10
    clock = Clock()
    clock.seconds = 10
    observed, _ = observing.observe_device(device, packs.for_platform(platform),
        [item.to_dict() for item in plan.obligations], lambda command, timeout: sources[command],
        reads=plan.reads, policy=plan.sampling_policy, started_at=10,
        now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-07T00:00:20Z')
    result = deciding.reconcile({**plan.to_dict(), 'digest': plan.digest()}, [
        {'device': device, 'plan_digest': plan.digest(), 'observations': [item.to_dict() for item in observed]}])
    return result, plan, observed


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('wrong', [False, True])
def test_passive_capture_interface_rows(tmp_path, platform, state, wrong):
    vendor, suffix = ('ios', '') if platform == IOS else ('eos', ' | json')
    fixture = f'{vendor}_ospf_interface_passive.' + ('txt' if platform == IOS else 'json')
    args = interface_args(platform, state)
    if wrong:
        args['config'][0]['address_family'][0]['cost'] = {'interface_cost': 999} if platform == IOS else 999
    result, plan, observed = run_task(platform, args, {'show ip ospf interface' + suffix: raw(fixture)})
    assert result.status == ('FAIL' if wrong else 'PASS'), result.summary
    publish(tmp_path, f'{vendor}-passive-{state}-{wrong}', result, plan, observed)


@pytest.mark.parametrize('platform,key', [(IOS, 'GigabitEthernet3'), (EOS, 'Ethernet2')])
def test_passive_parser_has_explicit_marker(platform, key):
    vendor = 'ios' if platform == IOS else 'eos'
    read = bindings.get('ospf', platform).read(f.INTERFACE_READ, ospf.CELL)
    parsed = read.parse(raw(f'{vendor}_ospf_interface_passive.' + ('txt' if platform == IOS else 'json')))
    assert parsed[key]['passive'] is True
    assert parsed[key]['neighbor_count'] == 0
    if platform == IOS:
        assert 'No Hellos (Passive interface) \n' in raw('ios_ospf_interface_passive.txt')
        assert 'DR' in raw('ios_ospf_interface_passive_brief.txt')
        assert '0/0' in raw('ios_ospf_interface_passive_brief.txt')
    else:
        assert 'Neighbor Count is 0 (Passive Interface)' in raw('eos_ospf_interface_passive.txt')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_named_passive_process_adapter(platform):
    process = {'process_id': 1}
    process.update({'passive_interfaces': {'interface': {'name': ['Gi3'], 'set_interface': True}}} if platform == IOS
                   else {'passive_interface': {'interface_list': 'ethernet2'}})
    adapter = adapter_for(platform, 'ospfv2')
    fields = adapter.extract({'config': {'processes': [process]}, 'state': 'merged'})
    assertions = adapter.to_assertions('router', fields, bindings.get('ospf', platform))
    assert [(a.attribute, a.value) for a in assertions[0].assertions] == [('passive', True)]
    assert [row.field for item in obligations.derive(assertions) for row in item.rows] == ['passive']


def withheld_cases():
    for platform in (IOS, EOS):
        for module in ('ospfv2', 'ospf_interfaces'):
            adapter = adapter_for(platform, module)
            spec = getattr(importlib.import_module(adapter.argspec_module), adapter.argspec_class).argument_spec

            def walk(options, prefix=(), adapter=adapter, platform=platform, module=module):
                for name, node in options.items():
                    path = (*prefix, name + ('[]' if node.get('type') == 'list' else ''))
                    if node.get('options'):
                        yield from walk(node['options'], path)
                    elif '.'.join(path) not in adapter.claimed_fields and path[0].startswith('config'):
                        value = node.get('choices', [None])[0]
                        if value is None:
                            value = {'int': 17, 'bool': True, 'list': ['unused']}.get(node.get('type'), 'unused')
                        yield pytest.param(platform, module, path, value, id=f'{platform}-{module}-' + '.'.join(path))
            yield from walk(spec)


@pytest.mark.parametrize('platform,module,path,value', list(withheld_cases()))
def test_withheld_leaf_has_no_assertion_or_row(platform, module, path, value):
    adapter = adapter_for(platform, module)
    if module == 'ospfv2':
        args = {'config': {'processes': [{'process_id': 1, **(
            {'passive_interface': 'Gi3'} if platform == IOS else {'passive_interface': {'interface_list': 'Ethernet2'}})}]},
                'state': 'merged'}
    else:
        args = interface_args(platform)
    before = adapter.to_assertions('router', adapter.extract(args), bindings.get('ospf', platform))
    node = args
    for part in path[:-1]:
        name = part.removesuffix('[]')
        if part.endswith('[]'):
            node = node.setdefault(name, [{}])[0]
        else:
            node = node.setdefault(name, {})
    part = path[-1]
    node[part.removesuffix('[]')] = value
    fields = adapter.extract(args)
    after = adapter.to_assertions('router', fields, bindings.get('ospf', platform))
    assert after == before
    assert obligations.derive(after) == obligations.derive(before)
    indexed = '.'.join(p.replace('[]', '[0]') for p in path)
    assert adapter.unclaimed_reasons(fields).leaf_reasons[indexed] == 'no_reader_for_leaf'


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('module', ['ospfv2', 'ospf_interfaces'])
def test_real_vendor_validation_and_written_projection(platform, module):
    from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
        task_module_arguments,
        written_paths,
    )
    adapter = adapter_for(platform, module)
    if module == 'ospf_interfaces':
        args = interface_args(platform)
    else:
        args = {'config': {'processes': [{'process_id': 1, **(
            {'passive_interface': 'Gi3'} if platform == IOS else {'passive_interface': {'interface_list': 'Ethernet2'}})}]},
                'state': 'merged'}
    validated = task_module_arguments(adapter, args)
    assert validated is not None
    fields = adapter.extract(validated, written=written_paths(adapter, args))
    assert not adapter.invalid_fields(fields)
    assert adapter.to_assertions('router', fields, bindings.get('ospf', platform))
    assert not adapter.unclaimed_reasons(fields).leaf_reasons


@pytest.mark.parametrize('protocol,process,command', [
    ('ipv6', 1, 'show ipv6 ospf interface'), ('ipv4', 2, 'show ip ospf 2 interface')])
def test_other_cells_are_named_unclaimed(protocol, process, command):
    from ansible_collections.converg.verify.plugins.plugin_utils import classify
    args = interface_args(IOS, area=True)
    af = args['config'][0]['address_family'][0]
    af['afi'], af['process']['id'] = protocol, process
    adapter = adapter_for(IOS)
    task = CapturedTask(sequence=1, host='ios-01', action=adapter.action, fields=adapter.extract(args))
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    assert result.availability_reason is None
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems and plan.obligations
    assert command in {read.command for read in plan.reads}
    # An OSPFv3 cell in another process has no read yet.
    af['process']['id'] = 2
    task = CapturedTask(sequence=1, host='ios-01', action=adapter.action, fields=adapter.extract(args))
    if protocol == 'ipv6':
        assert classify.classify(task, planning.network_hosts(HOSTVARS)).availability_reason == 'no_reader_for_cell'


def test_passive_marker_damage_stays_a_named_part():
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_ospf
    text = raw('ios_ospf_interface_passive.txt').replace('No Hellos (Passive interface)', 'No Hellos (Passive interface) extra')
    result = ios_ospf.parse_interface(text)
    assert 'passive' not in result['GigabitEthernet3']
    assert any(part.key == 'GigabitEthernet3' and 'passive' in part.fields for part in result.unreadable)


def test_population_and_scope_exclude_other_record_kinds():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    record = c.FactRecord(c.SubjectKey('router', ospf.CELL, 'process'), ospf.FIELDS,
                          {'key': 'process', 'kind': 'process', 'present': True})
    item = Obligation('1' * 16, 'router', ospf.KIND, '', {'interface': 'GigabitEthernet3', 'area': '0.0.0.0'},
                      cell=ospf.CELL, category='ospf')
    family = c.FamilyFacts((record,))
    assert engine.scope_members(ospf.rows(item)[0].scope, family) == ()
    scope = c.Scope('router', ospf.CELL, ospf.CATEGORY.preservation.population)
    assert engine.scope_members(scope, family) == ()


def test_passive_intent_suppresses_adjacency_after_composition():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    binding = bindings.get('ospf', EOS)
    adapter = adapter_for(EOS)
    args = interface_args(EOS, area=True)
    args['config'][0]['address_family'][0]['passive_interface'] = False
    first = adapter.to_assertions('router', adapter.extract(args), binding)
    passive = engine.assert_named(ospf.CATEGORY, binding, first[0].subject, {'passive': True}, 'merged')
    final = engine.compose(ospf.CATEGORY, [*first, passive], {EOS: binding})
    assert ospf.KIND not in {item.kind for item in obligations.derive(final)}
    assert 'ospf.interface.area' in {item.kind for item in obligations.derive(final)}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_unsupported_network_value_produces_no_assertion_or_row(platform):
    adapter = adapter_for(platform)
    args = interface_args(platform)
    before = adapter.to_assertions('router', adapter.extract(args), bindings.get('ospf', platform))
    args['config'][0]['address_family'][0]['network'] = {'broadcast': False} if platform == IOS else 'point-to-point'
    fields = adapter.extract(args)
    after = adapter.to_assertions('router', fields, bindings.get('ospf', platform))
    assert after == before
    assert obligations.derive(after) == obligations.derive(before)
    path = 'config[0].address_family[0].network' + ('.broadcast' if platform == IOS else '')
    assert adapter.unclaimed_reasons(fields).leaf_reasons[path] == 'no_reader_for_leaf'


def test_passive_without_a_boolean_does_not_guess_intent():
    adapter = adapter_for(IOS, 'ospfv2')
    args = {'config': {'processes': [{'process_id': 1, 'passive_interfaces': {'interface': {'name': ['Gi3']}}}]}}
    fields = adapter.extract(args)
    assert adapter.to_assertions('router', fields, bindings.get('ospf', IOS)) == []
    assert obligations.derive([]) == []
    assert adapter.unclaimed_reasons(fields).leaf_reasons['config.processes[0].passive_interfaces.interface.name[0]'] == 'no_reader_for_leaf'


def test_foreign_process_interfaces_cannot_satisfy_default_rows(monkeypatch):
    # SYNTHETIC: the captured interface belongs to a different process.
    local = raw('ios_ospf_interface_dr.txt').replace('Process ID 1,', 'Process ID 2,')
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                             [raw('ios_ospf_neighbor_detail_full.txt')] * 3)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']
    assert 'no adjacency on GigabitEthernet2' in result.summary


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('wrong', [False, True])
def test_passive_claim_is_decided_from_capture(tmp_path, platform, wrong):
    if platform == IOS:
        args = {'config': {'processes': [{'process_id': 1, 'passive_interfaces': {
            'interface': {'name': ['Gi3'], 'set_interface': not wrong}}}]}, 'state': 'merged'}
        module, vendor, suffix, extension = 'ospfv2', 'ios', '', 'txt'
    else:
        args = interface_args(EOS)
        args['config'][0]['address_family'][0]['passive_interface'] = not wrong
        module, vendor, suffix, extension = 'ospf_interfaces', 'eos', ' | json', 'json'
    result, plan, observed = run_task(platform, args, {
        'show ip ospf interface' + suffix: raw(f'{vendor}_ospf_interface_passive.{extension}')}, module=module)
    assert result.status == ('FAIL' if wrong else 'PASS'), result.summary
    assert result.codes == (['STATE_MISMATCH'] if wrong else [])
    assert any(item.kind == 'ospf.interface.passive' for item in plan.obligations)
    publish(tmp_path, f'{vendor}-passive-claim-{wrong}', result, plan, observed)


def test_consumed_interface_parts_do_not_create_subjects(monkeypatch):
    from dataclasses import replace

    import ospf_set_gate as gate
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_ospf
    from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex

    def adjacency_projection(device, values, cell, *, unreadable):
        # A consumer maps interface parts onto adjacencies and emits only those subjects.
        family = ospf.CATEGORY.decode(device, values, cell, unreadable=unreadable)
        return c.FamilyFacts(tuple(record for record in family.records if record.values['kind'] == 'adjacency'))

    category = replace(ospf.CATEGORY, decode=adjacency_projection)
    binding = ios_ospf.BINDING
    reads = tuple(replace(read, key_domain=f.is_interface_key) if read.read_id == f.INTERFACE_READ else read
                  for read in binding.reads)
    monkeypatch.setattr(gate, 'CATEGORY', category)
    monkeypatch.setattr(ios_ospf, 'BINDING', replace(binding, reads=reads))
    local = raw('ios_ospf_interface_dr.txt').replace('State DR', 'State NEWROLE')
    result, plan, observed = gate.reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                                           [raw('ios_ospf_neighbor_detail_full.txt')] * 3)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE']
    entry = FactIndex(plan.reads, observed, plan.obligations).history(plan.obligations[0])[-1]
    assert entry.error is None
    assert entry.family.records
    assert all(record.values.get('kind') == 'adjacency' for record in entry.family.records)
    assert all({'local_role', 'pair_role'} <= record.unreadable for record in entry.family.records)
