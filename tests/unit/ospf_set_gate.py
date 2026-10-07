"""Test-only OSPF category, real parsers, and two-read sealed reconciliation."""
import json
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    packs,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    _plain,
)
from read_fixtures import timing
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / 'fixtures'
CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv2', 'process': '1'})
KIND = 'ospf.adjacency.full'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
TIMING = json.loads((FIXTURES / 'ospf_record_age_timing.json').read_text())
FIELDS = (
    c.FactField('key', c.Role.KEY, f.is_neighbor_key),
    c.FactField('present', c.Role.CONFIG, lambda value: value is True),
    *(c.FactField(name, c.Role.CONFIG, lambda value: isinstance(value, str), optional=True)
      for name in ('router_id', 'interface', 'address', 'area')),
    *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or isinstance(value, str), optional=True)
      for name in ('dr_address', 'bdr_address')),
    c.FactField('state', c.Role.STATE, values=f.STATES, optional=True),
    *(c.FactField(name, c.Role.STATE, values=f.ROLES | {None}, optional=True)
      for name in ('neighbor_role', 'local_role')),
    c.FactField('pair_role', c.Role.STATE,
                values={f'{a}/{b}' for a in (*f.ROLES, 'NONE') for b in (*f.ROLES, 'NONE')}, optional=True),
    c.FactField('priority', c.Role.CONFIG, lambda value: type(value) is int, optional=True),
    c.FactField('uptime', c.Role.WITNESS, lambda value: isinstance(value, Mapping), optional=True),
    c.FactField('state_changes', c.Role.COUNTER, lambda value: type(value) is int,
                optional=True, refutes_stability=True),
)


def raw(name):
    return (FIXTURES / name).read_text()


def rows(item):
    return (c.SetRow(c.Scope(item.device, item.cell, (
        c.FieldIn('interface', {item.expected['interface']}), c.FieldIn('area', {item.expected['area']}))),
        c.Quantifier.EACH, 'state', c.Conditional((
            (c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
            (None, c.Equals('FULL')))), c.Polarity.ASSERTED,
        'stable', 'interval', 'ospf.neighbor / state', witness='uptime',
        failure_code='CONVERGENCE_TIMEOUT', detail=f"adjacency on {item.expected['interface']} contradicts its role",
        missing_code='CONVERGENCE_TIMEOUT',
        missing_detail=f"no adjacency on {item.expected['interface']} in area {item.expected['area']} reached FULL"),)


def decode(device, values, cell, *, unreadable):
    interfaces, neighbors = values[f.INTERFACE_READ], values[f.NEIGHBOR_READ]
    for name, interface in interfaces.items():
        for router in interface.get('adjacent_neighbors') or ():
            if f'{router}/{name}' not in neighbors:
                raise ValueError(f'missing neighbor {router} on {name}')
        count = interface.get('neighbor_count')
        if (interface.get('adjacent_neighbors') is None and type(count) is int
                and sum(peer.get('interface') == name for peer in neighbors.values()) < count):
            raise ValueError(f'missing neighbor records on {name}')
    records = []
    names = {field.name for field in FIELDS}
    for key, peer in neighbors.items():
        interface = interfaces.get(peer.get('interface'), {})
        parts = {field for part in unreadable.get(f.NEIGHBOR_READ, ()) if part.key == key
                 for field in (part.fields or names)}
        joined_parts = {field for part in unreadable.get(f.INTERFACE_READ, ())
                        if part.key == peer.get('interface') for field in (part.fields or names)}
        parts.update(joined_parts & {'area', 'local_role'})
        value = {'key': key, 'present': True, **{name: value for name, value in peer.items() if name in names}}
        for field in ('area', 'local_role'):
            if field in interface:
                value[field] = interface[field]
            elif field in joined_parts:
                value.pop(field, None)
            else:
                raise ValueError(f"interface {peer.get('interface')} lacks {field} without a part")
        if 'neighbor_role' in parts or 'local_role' in parts:
            parts.add('pair_role')
        else:
            value['pair_role'] = f"{value.get('local_role') or 'NONE'}/{value.get('neighbor_role') or 'NONE'}"
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value, frozenset(parts)))
    return c.FamilyFacts(tuple(records))


CATEGORY = replace(bgp.CATEGORY, name='ospf', cells=('vrf', 'protocol', 'process'),
    fields=FIELDS, decode=decode, rows=rows, key_domain=f.is_neighbor_key,
    kinds=(c.ClaimKind(KIND, (f.INTERFACE_READ, f.NEIGHBOR_READ), True, witness='uptime'),),
    describe=lambda cell: 'OSPF adjacencies in default VRF, process 1',
    preservation=c.PreservationSpec(c.Health('state', c.Conditional((
        (c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
        (None, c.Equals('FULL'))))), 'uptime',
                                    lambda cell, count=None: (('OSPF neighbors' if count is None else f'{count} OSPF neighbors')
                                                             + ' present at read')))


def _text(value):
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import UNSAFE_MESSAGE
    return (isinstance(value, str) and bool(value) and len(value) <= 1024
            and not any(char in value for char in "\n\r{}") and not UNSAFE_MESSAGE.search(value))


def _age(value):
    from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative
    return (isinstance(value, Mapping) and set(value) == {
        'seconds', 'semantics', 'granularity_seconds', 'certified', 'basis', 'transition_epoch'}
        and value['semantics'] in {'neighbor_up_duration', 'since_last_state_change'}
        and value['basis'] in {'ios_duration', 'eos_epoch'}
        and type(value['certified']) is bool
        and all(value[name] is None or finite_nonnegative(value[name])
                for name in ('seconds', 'granularity_seconds', 'transition_epoch')))


SCHEMA_FIELDS = {
    f.NEIGHBOR_READ: (
        *(c.FactField(name, c.Role.CONFIG, _text) for name in (
            'router_id', 'interface', 'address', 'area')),
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value))
          for name in ('raw_area', 'raw_state', 'raw_role')),
        c.FactField('state', c.Role.STATE, values=f.STATES),
        c.FactField('neighbor_role', c.Role.STATE, values=f.ROLES | {None}),
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value))
          for name in ('dr_address', 'bdr_address')),
        *(c.FactField(name, c.Role.COUNTER, lambda value: type(value) is int and value >= 0)
          for name in ('priority', 'state_changes')),
        c.FactField('uptime', c.Role.WITNESS, _age),
    ),
    f.INTERFACE_READ: (
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value)) for name in (
            'interface', 'line_status', 'line_protocol', 'area', 'raw_area', 'address', 'process',
            'router_id', 'raw_network_type', 'raw_local_state', 'dr_router_id', 'bdr_router_id')),
        c.FactField('local_role', c.Role.STATE, values=f.ROLES | {None}),
        c.FactField('network_type', c.Role.STATE, values=f.NETWORK_TYPES),
        c.FactField('passive', c.Role.CONFIG, lambda value: value is None or type(value) is bool),
        *(c.FactField(name, c.Role.COUNTER, lambda value: value is None or type(value) is int and value >= 0)
          for name in ('prefix_length', 'cost', 'priority', 'neighbor_count', 'adjacent_count')),
        c.FactField('adjacent_neighbors', c.Role.CONFIG,
                    lambda value: value is None or isinstance(value, (list, tuple)) and all(_text(v) for v in value)),
    ),
}


# A consumed interface part also names raw/ancillary fields from that read.
# Declare them even when the adjacency decoder projects only area and role.
CATEGORY = replace(CATEGORY, fields=FIELDS + tuple(
    replace(field, optional=True) for name, field in {
        field.name: field for fields in SCHEMA_FIELDS.values() for field in fields
        if field.name not in {f.name for f in FIELDS}}.items()))


def schema(read_id, value):
    """Admit only the fields and key domains emitted by each OSPF read."""
    domain = f.is_interface_key if read_id == f.INTERFACE_READ else f.is_neighbor_key
    fields = SCHEMA_FIELDS[read_id]
    if not isinstance(value, Mapping):
        raise ValueError('OSPF read must be a mapping')  # noqa: TRY004
    for key, record in value.items():
        if not domain(key) or not isinstance(record, Mapping):
            raise ValueError('invalid OSPF record key or value')
        if not set(record) <= {field.name for field in fields}:
            raise ValueError('undeclared OSPF field')
        for field in fields:
            if field.name in record and not field.domain(record[field.name]):
                raise ValueError(f'invalid OSPF field {field.name}')


def install(monkeypatch, platform):
    module = ios_ospf if platform == IOS else eos_ospf
    suffix = '' if platform == IOS else ' | json'
    neighbor_parser = (module.parse_neighbor_detail if platform == IOS else
                       partial(module.parse_neighbor_detail, vrf='default', process='1'))
    reads = (
        c.Read(f.INTERFACE_READ, CELL, 'show ip ospf interface'+suffix, module.parse_interface,
               True, key_domain=f.is_interface_key, schema=partial(schema, f.INTERFACE_READ)),
        c.Read(f.NEIGHBOR_READ, CELL, 'show ip ospf neighbor detail'+suffix, neighbor_parser,
               True, ('uptime',) if platform == IOS else (),
               availability_reason='no_certified_age_witness' if platform == IOS else 'uncertified_clock_basis',
               key_domain=f.is_neighbor_key, schema=partial(schema, f.NEIGHBOR_READ)),
    )
    source = (ios_ospf.UPTIME if platform == IOS else c.WitnessSource(
        'uptime', c.WitnessKind.EPOCH, 'eos_epoch', resets_on_leaving=False))
    binding = c.Binding('ospf', platform, reads, (), {}, witnesses=(source,))
    monkeypatch.setitem(categories.REGISTRY, 'ospf', CATEGORY)
    monkeypatch.setitem(bindings.REGISTRY, ('ospf', platform), binding)
    bindings._check_witnesses({('ospf', platform): binding})
    bindings._check_consumed_reads(categories.REGISTRY, {('ospf', platform): binding})
    for read in binding.reads:
        monkeypatch.setitem(bindings._READ_REGISTRY, (platform, read.read_id, read.cell), read)
    return binding


def plan_for(monkeypatch, platform, interfaces, *, interval=5, required=3, preservation=False):
    device = 'ios-01' if platform == IOS else 'eos-01'
    items = [Obligation(f'{n:016x}', device, KIND, '', {'interface': name, 'area': '0.0.0.0'},
                        cell=CELL, category='ospf') for n, name in enumerate(interfaces, 1)]
    items = [replace(item, rows=rows(item)) for item in items]
    monkeypatch.setattr(obligations, 'derive', lambda intents: items)
    task = bgp_task(1, device, '10.100.0.2', '65002', '65001')
    if platform == EOS:
        from test_intent import EOS_ACTION, config_task
        task = config_task(1, device, [{'neighbor_address': '10.100.0.1', 'remote_as': '65001'}],
                           action=EOS_ACTION, as_number='65002').to_dict()
    policy = planning.SamplingPolicy(initial_delay=0, interval=interval, required_samples=required)
    plan = planning.build_plan([task], HOSTVARS, sampling_policy=policy, preservation_enabled=preservation)
    plan.run_id, plan.observation_started_at = 'ospf-set-gate', 0
    plan.preservation = {'enabled': preservation, 'started_monotonic': 0, 'excluded': {}, 'subjects': []}
    return plan


def reconcile(monkeypatch, platform, interfaces, interface_raw, neighbor_raws, *,
              captured_names=None, interval=5, required=3, preservation=False, deadline=False,
              edit_observations=None):
    binding = install(monkeypatch, platform)
    plan = plan_for(monkeypatch, platform, interfaces, interval=interval, required=required, preservation=preservation)
    assert not plan.problems, plan.problems
    assert [read.read_id for read in plan.reads] == [f.INTERFACE_READ, f.NEIGHBOR_READ]
    declared = {read.read_id: read for read in binding.reads}
    acquisitions = {read.read: [] for read in plan.reads}
    error = None
    origin = datetime.fromisoformat(TIMING[captured_names[0]]['start']) if captured_names else None
    for number, neighbor_raw in enumerate(neighbor_raws):
        if captured_names:
            bracket = TIMING[captured_names[number]]
            start = 20 + (datetime.fromisoformat(bracket['start'])-origin).total_seconds()
            end = 20 + (datetime.fromisoformat(bracket['end'])-origin).total_seconds()
        else:
            start, end = 20 + number * (interval+1), 20.1 + number * (interval+1)
        local_raw = interface_raw[number] if isinstance(interface_raw, (list, tuple)) else interface_raw
        pair = {f.INTERFACE_READ: (local_raw, timing(start-.2, start-.1)),
                f.NEIGHBOR_READ: (neighbor_raw, timing(start, end))}
        staged = []
        try:
            for read in plan.reads:
                source, bracket = pair[read.read_id]
                staged.append((read.read, Acquisition(number, declared[read.read_id].parse(source), bracket)))
        except PackError as failure:
            error = str(failure)
            break
        for reference, acquisition in staged:
            acquisitions[reference].append(acquisition)
    if deadline and error is None:
        error = 'observation deadline expired'
    pack = packs.for_platform(platform)
    observed = [Observation(read.read, read.device, pack.name, pack.version,
                            tuple(acquisitions[read.read]), error=error) for read in plan.reads]
    if edit_observations:
        observed = edit_observations(observed)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    wires = []
    for observation in observed:
        wire = observation.to_dict()
        for acquisition, serialized in zip(observation.rounds, wire['rounds']):
            serialized['value'] = (c.ParseResult(_plain(acquisition.value), acquisition.value.unreadable)
                                   if isinstance(acquisition.value, c.ParseResult) else _plain(acquisition.value))
        wires.append(wire)
    result = deciding.reconcile(sealed, [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                                         'observations': wires}])
    verdict.validate_scope(result.scope, result.summary, result.preservation, result.status, sealed)
    return result, plan, observed
