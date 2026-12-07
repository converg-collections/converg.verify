"""Parameters are domain-checked sealed intent, including future subject-key consumers."""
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
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import ReadValues
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from derived_gate import probe_task
from test_bgp_vrf import EOS, cell, task
from test_observing import Clock
from test_seal_logic import HOSTVARS

UNSAFE_PARAMETERS = [
    'CV AF', 'CV|AF', 'CV\nAF', 'CV;AF', "CV'AF", 'CV"AF', 'x' * 65,
    'CV>flash:x', 'CV<x', 'CV!x', 'CV#x', 'CV$x', 'CV&x', 'CV(x)', 'CV)',
    'CV*', 'CV,x', r'CV\x', '`', 'CV٤', 'ÇV', '-CV', '', 'CV{ x }',
]


@pytest.mark.parametrize('value', [*UNSAFE_PARAMETERS, 'all'])
def test_planted_parameter_never_builds_a_command(monkeypatch, value):
    built = []
    original = c.Read.command_for

    def command_for(self, parameters, cell):
        built.append(dict(parameters))
        return original(self, parameters, cell)

    monkeypatch.setattr(c.Read, 'command_for', command_for)
    planted = task(vrf=value)
    plan = planning.build_plan([planted], HOSTVARS)
    assert not built, built
    assert not plan.reads
    reason = 'no_admission_for_leaf' if value == '' else 'no_reader_for_cell'
    assert any(item['reason'] == reason
               and item['disposition'] == 'unclaimed' and item['sequence'] == planted['sequence']
               and item['device'] == planted['host'] and item['action'] == planted['action']
               for item in plan.coverage)


@pytest.mark.parametrize('value', [*UNSAFE_PARAMETERS, None, 42, True, b'CVAF'])
def test_parameter_floor_refuses_permissive_domain(value):
    read = c.Read('probe.read', c.Cell(), 'show interfaces {member}', lambda raw: {}, True,
                  parameters=('member',), domains={'member': lambda v: True}, sources={'member': 'key'}, enumerates=True)
    with pytest.raises(ValueError, match='read parameter is outside its declared domain'):
        read.validate_parameters({'member': value}, c.Cell())


@pytest.mark.parametrize('value', ['CV_O', 'CVAF', 'Port-channel12', 'GigabitEthernet0/1',
                                 'Ethernet1/1.100', '42', 'A:b/c-d.e_f', 'a', 'x' * 64])
def test_parameter_floor_admits_command_tokens(value):
    read = c.Read('probe.read', c.Cell(), 'show {value}', lambda raw: {}, True,
                  parameters=('value',), domains={'value': lambda v: True}, sources={'value': 'key'}, enumerates=True)
    assert read.command_for({'value': value}, c.Cell()) == 'show ' + value


def test_parameter_floor_precedes_every_domain():
    calls = []
    read = c.Read('probe.read', c.Cell(), 'show {first} {second}', lambda raw: {}, True,
                  parameters=('first', 'second'),
                  domains={name: lambda v: calls.append(v) or True for name in ('first', 'second')},
                  sources={'first': 'key', 'second': 'key'}, enumerates=True)
    with pytest.raises(ValueError, match='read parameter is outside its declared domain'):
        read.validate_parameters({'first': 'CVAF', 'second': 'CV>flash:x'}, c.Cell())
    assert calls == []


@pytest.mark.parametrize('change', ['missing_domain', 'extra_domain', 'missing_source', 'unknown_field', 'conversion', 'format', 'duplicate'])
def test_parameter_declarations_are_complete(change):
    values = {'read_id': 'probe.read', 'cell': c.Cell((('vrf', '{vrf}'),)), 'command': 'show vrf {vrf}',
              'parse': lambda raw: {}, 'certified': True, 'parameters': ('vrf',), 'domains': {'vrf': eos_bgp.vrf_parameter}}
    if change == 'missing_domain':
        values['domains'] = {}
    elif change == 'extra_domain':
        values['domains']['other'] = str.isidentifier
    elif change == 'missing_source':
        values['sources'] = {'vrf': 'missing'}
        values['cell'] = c.Cell((('vrf', 'CVAF'),))
    elif change == 'unknown_field':
        values['command'] = 'show vrf {missing}'
    elif change == 'conversion':
        values['command'] = 'show vrf {vrf!r}'
    elif change == 'format':
        values['command'] = 'show vrf {vrf:>5}'
    else:
        values['parameters'] = ('vrf', 'vrf')
    with pytest.raises(ValueError):
        c.Read(**values, enumerates=True)


@pytest.mark.parametrize('parameter,key,dimensions,command,domain,sources', [
    ('vrf', 'route', {'vrf': 'BLUE'}, 'show ip route vrf {vrf} connected', eos_bgp.vrf_parameter, {}),
    ('bundle', 'Port-channel12', {}, 'show interfaces {bundle} etherchannel', lambda v: v == 'Port-channel12', {'bundle': 'key'}),
    ('member', 'GigabitEthernet0/1', {}, 'show interfaces {member}', lambda v: v == 'GigabitEthernet0/1', {'member': 'key'}),
    ('process', '10.0.0.1', {'process': '42'}, 'show ip ospf {process} neighbor detail', str.isdecimal, {}),
])
def test_four_future_consumers(parameter, key, dimensions, command, domain, sources):
    declared_cell = c.Cell.from_dict({name: '{' + parameter + '}' for name in dimensions})
    read = c.Read('probe.read', declared_cell, command, lambda raw: {}, True,
                  parameters=(parameter,), domains={parameter: domain}, sources=sources, enumerates=True)
    subject = c.SubjectKey('device', c.Cell.from_dict(dimensions), key)
    expected = key if sources else dimensions[parameter]
    parameters = read.arguments(subject)
    assert parameters == {parameter: expected}
    assert read.command_for(parameters, subject.cell) == command.format(**parameters)
    with pytest.raises(ValueError):
        read.command_for({parameter: expected + ';reload'}, subject.cell)
    if parameter == 'vrf':
        with pytest.raises(ValueError):
            read.command_for({'vrf': 'all'}, c.Cell.from_dict({'vrf': 'all'}))
    else:
        invalid = 'not-a-consumer-value'
        invalid_cell = c.Cell.from_dict({parameter: invalid}) if dimensions else subject.cell
        with pytest.raises(ValueError):
            read.command_for({parameter: invalid}, invalid_cell)


def test_read_instances_keep_same_name_values_and_parts():
    reads = [ReadInstance.create('device', EOS, 'probe.read', c.Cell(), {'member': name}, 'show ' + name)
             for name in ('Ethernet1', 'Ethernet2')]
    values = ReadValues({read.read: {'resets': n} for n, read in enumerate(reads)}, {read.read: read for read in reads})
    assert len(values.instances) == 2
    assert [values.instances[read.read]['resets'] for read in reads] == [0, 1]
    with pytest.raises(ValueError, match='multiple instances'):
        values['probe.read']
    with pytest.raises(ValueError, match='multiple instances'):
        dict(values)


def test_literal_read_wins_and_templates_keep_distinct_commands():
    assert bindings.read_for(EOS, 'bgp.summary', cell('default')) is eos_bgp.READS[0]
    for afi in ('ipv4', 'ipv6'):
        declared = bindings.declared_read(EOS, 'bgp.summary', cell(afi=afi))
        assert f'show bgp {afi} ' in declared.command
        assert declared is bindings.read_for(EOS, 'bgp.summary', cell(afi=afi))


@pytest.mark.parametrize('change', ['missing', 'extra', 'domain', 'cell', 'command'])
def test_parameter_tampering_never_calls_device(change):
    declared = bindings.read_for(EOS, 'bgp.summary', cell())
    parameters = {'vrf': 'CVAF'}
    command = declared.command_for(parameters, cell())
    if change == 'missing':
        parameters = {}
    elif change == 'extra':
        parameters['extra'] = 'x'
    elif change == 'domain':
        parameters['vrf'] = 'CVAF;reload'
    elif change == 'cell':
        parameters['vrf'] = 'OTHER'
        command = declared.command.format(**parameters)
    else:
        command = 'reload'
    request = ReadInstance.create('eos-01', EOS, 'bgp.summary', cell(), parameters, command)
    calls = []
    clock = Clock()
    acquired, error = observing._read_once(packs.for_platform(EOS), [request],
        lambda *args: calls.append(args), 10, 100, clock.now, lambda: '2026-10-07T03:00:00Z', 0)
    assert not acquired and error and not calls
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_read(json.loads(json.dumps(request.to_dict())), 0)


def test_whole_cell_part_requires_all_fields():
    read = replace(eos_bgp.READS[1], parse=lambda raw: c.ParseResult({}, (
        c.Unreadable('', frozenset({'state'}), 'cell_not_readable', 'missing', 'fixture'),)))
    with pytest.raises(PackError, match='key'):
        read.parse('raw')


def test_fact_index_keeps_parameterized_values_and_parts(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Acquisition,
        Obligation,
        Observation,
    )

    domain = lambda value: value in {'Ethernet1', 'Ethernet2'}
    fields = (c.FactField('present', c.Role.CONFIG, lambda value: type(value) is bool),
              c.FactField('resets', c.Role.COUNTER, lambda value: type(value) is int))
    read = c.Read('probe.members', c.Cell(), 'show interfaces {member}', lambda raw: {}, True,
                  key_domain=domain, parameters=('member',), domains={'member': domain}, sources={'member': 'key'}, enumerates=True)

    def decode(device, values, cell, unreadable):
        assert len(values.instances) == len(unreadable.instances) == 2
        return c.FamilyFacts(tuple(c.FactRecord(
            c.SubjectKey(device, cell, values.reads[reference].parameters['member']), fields,
            {'present': True, 'resets': value['resets']}) for reference, value in values.instances.items()))

    category = replace(bgp.CATEGORY, name='probe', cells=(), fields=fields, key_domain=domain,
                       decode=decode, kinds=(c.ClaimKind('probe.sample', ('probe.members',)),))
    binding = c.Binding('probe', EOS, (read,), (), {})
    monkeypatch.setitem(categories.REGISTRY, 'probe', category)
    monkeypatch.setitem(bindings.REGISTRY, ('probe', EOS), binding)
    reads = [ReadInstance.create('device', EOS, read.read_id, c.Cell(), {'member': name}, 'show interfaces ' + name)
             for name in ('Ethernet1', 'Ethernet2')]
    observations = [Observation(r.read, 'device', 'test', '1', (Acquisition(0, c.ParseResult(
        {'resets': number}, (() if number == 0 else (c.Unreadable('Ethernet2', frozenset({'resets'}),
          'unknown_word', 'unavailable counter', 'fixture'),))), {}),), None) for number, r in enumerate(reads)]
    obligation = Obligation('0000000000000001', 'device', 'probe.sample', 'Ethernet1', category='probe',
                            cell=c.Cell(), reads=tuple(r.read for r in reads))
    entry = FactIndex(reads, observations, [obligation]).history(obligation)[0]
    assert entry.error is None
    records = {fact.subject.key: fact for fact in entry.family.records}
    assert records['Ethernet1'].values['resets'] == 0 and not records['Ethernet1'].unreadable
    assert records['Ethernet2'].values['resets'] == 1 and records['Ethernet2'].unreadable == {'resets'}


def test_vrf_interface_parameter_comes_from_its_sealed_attribute(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    read = c.Read('probe.connected', c.Cell(), 'show ip route vrf {vrf} connected', lambda raw: {}, True,
                  parameters=('vrf',), domains={'vrf': eos_bgp.vrf_parameter}, sources={'vrf': 'attribute:vrf'}, enumerates=True)
    subject = c.SubjectKey('eos-01', c.Cell(), 'Ethernet1')
    expression = c.AssertionSet('probe', subject, EOS, (c.Assertion('vrf', 'BLUE'),))
    other = replace(expression, subject=replace(subject, key='Ethernet2'), assertions=(c.Assertion('vrf', 'OTHER'),))
    category = replace(bgp.CATEGORY, name='probe', cells=(),
        attributes=(c.Attribute('vrf', c.Kind.SCALAR, eos_bgp.vrf_parameter, 'VRF'),),
        block_attributes=frozenset(),
        kinds=(c.ClaimKind('probe.routed', ('probe.connected',)),))
    monkeypatch.setitem(categories.REGISTRY, 'probe', category)
    monkeypatch.setitem(bindings.REGISTRY, ('probe', EOS), c.Binding('probe', EOS, (read,), (), {}))
    monkeypatch.setattr(planning.intent_module, 'compile_intent', lambda tasks, **kwargs: [other, expression])
    item = Obligation('0000000000000001', 'eos-01', 'probe.routed', 'Ethernet1', category='probe', cell=c.Cell())
    monkeypatch.setattr(planning.obligations_module, 'derive', lambda intents: [item])
    plan = planning.build_plan([probe_task(monkeypatch, "eos-01", EOS)], HOSTVARS)
    assert not plan.problems
    assert len(plan.reads) == 1
    assert plan.reads[0].parameters == {'vrf': 'BLUE'}
    assert plan.reads[0].command == 'show ip route vrf BLUE connected'
    for missing in (None, other, replace(expression, assertions=())):
        with pytest.raises(ValueError):
            read.arguments(subject, missing)
    planted = replace(expression, assertions=(c.Assertion('vrf', 'BLUE;reload'),))
    with pytest.raises(ValueError, match='domain'):
        read.arguments(subject, planted)


def test_ospf_cell_supplies_both_vrf_and_process():
    read = c.Read('probe.neighbors', c.Cell((('vrf', '{vrf}'), ('process', '{process}'))),
                  'show ip ospf {process} vrf {vrf}', lambda raw: {}, True,
                  parameters=('vrf', 'process'), domains={'vrf': eos_bgp.vrf_parameter, 'process': str.isdecimal}, enumerates=True)
    subject = c.SubjectKey('device', c.Cell((('vrf', 'BLUE'), ('process', '42'))), 'process')
    parameters = read.arguments(subject)
    assert read.command_for(parameters, subject.cell) == 'show ip ospf 42 vrf BLUE'


def test_cell_parameter_is_checked_when_command_does_not_send_it():
    read = c.Read('probe.read', c.Cell.from_dict({'vrf': '{vrf}', 'process': '{process}'}),
                  'show ip ospf {process}', lambda raw: {}, True,
                  parameters=('vrf', 'process'),
                  domains={'vrf': eos_bgp.vrf_parameter, 'process': lambda value: value in {'1', '2'}}, enumerates=True)
    selected = c.Cell.from_dict({'vrf': 'CV_O', 'process': '2'})
    subject = c.SubjectKey('router', selected, 'process')
    assert read.arguments(subject) == {'vrf': 'CV_O', 'process': '2'}
    assert read.command_for(read.arguments(subject), selected) == 'show ip ospf 2'
    with pytest.raises(ValueError, match='differs from sealed cell'):
        read.command_for({'vrf': 'OTHER', 'process': '2'}, selected)
    with pytest.raises(ValueError, match='outside its declared domain'):
        read.command_for({'vrf': 'CV_O;reload', 'process': '2'}, selected)
