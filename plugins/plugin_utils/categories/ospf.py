# SPDX-License-Identifier: GPL-3.0-or-later
"""OSPF adjacency, interface and process claims over explicit cells."""
import hashlib
import re
from collections.abc import Mapping
from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

NEIGHBOR_READ = 'ospf.neighbor'
INTERFACE_READ = 'ospf.interface'
PROCESS_READ = 'ospf.process'
STATES = frozenset({'FULL', '2WAY', 'INIT', 'EXSTART', 'EXCHANGE', 'LOADING', 'DOWN', 'ATTEMPT'})
ROLES = frozenset({'DR', 'BDR', 'DROTHER'})
NETWORK_TYPES = frozenset({'broadcast', 'loopback'})
_INTERFACE_NAME = re.compile(r'[A-Za-z][A-Za-z-]*\d\S*')


def is_interface_key(key: Any) -> bool:
    """Say whether `key` is an interface name in the shape the OSPF reads print.

    This is the key domain of the interface reads: a part must name a record by
    the same printed name the header rule reads for readable records.
    """
    return isinstance(key, str) and _INTERFACE_NAME.fullmatch(key) is not None


def is_neighbor_key(key: Any) -> bool:
    """Say whether `key` is a neighbor key, `<router id>/<interface>`, as printed."""
    if not isinstance(key, str):
        return False
    router_id, slash, interface = key.partition("/")
    return bool(slash) and is_canonical_ipv4(router_id) and is_interface_key(interface)


def ospf_key(key: Any) -> bool:
    """The shared domain of adjacency, interface and process records."""
    return key == "process" or is_neighbor_key(key) or is_interface_key(key)


def integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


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
        and isinstance(value['certified'], bool)
        and all(value[name] is None or finite_nonnegative(value[name])
                for name in ('seconds', 'granularity_seconds', 'transition_epoch')))


def area_set(value):
    return isinstance(value, (list, tuple, set, frozenset)) and all(is_canonical_ipv4(area) for area in value)


SCHEMA_FIELDS = {
    PROCESS_READ: (
        c.FactField('vrf', c.Role.CONFIG, _text, optional=True),
        c.FactField('process_id', c.Role.CONFIG, _text, optional=True),
        c.FactField('router_id', c.Role.CONFIG, is_canonical_ipv4),
        c.FactField('areas', c.Role.CONFIG, area_set),
        c.FactField('max_lsa', c.Role.CONFIG, lambda value: integer(value) and value >= 0),
    ),
    NEIGHBOR_READ: (
        *(c.FactField(name, c.Role.CONFIG, _text) for name in (
            'router_id', 'interface', 'address', 'area')),
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value))
          for name in ('raw_area', 'raw_state', 'raw_role')),
        c.FactField('state', c.Role.STATE, values=STATES),
        c.FactField('neighbor_role', c.Role.STATE, values=ROLES | {None}),
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value))
          for name in ('dr_address', 'bdr_address')),
        *(c.FactField(name, c.Role.COUNTER, lambda value: integer(value) and value >= 0)
          for name in ('priority', 'state_changes')),
        c.FactField('uptime', c.Role.WITNESS, _age),
    ),
    INTERFACE_READ: (
        *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or _text(value)) for name in (
            'interface', 'line_status', 'line_protocol', 'area', 'raw_area', 'address', 'process',
            'router_id', 'raw_network_type', 'raw_local_state', 'dr_router_id', 'bdr_router_id')),
        c.FactField('local_role', c.Role.STATE, values=ROLES | {None}),
        c.FactField('network_type', c.Role.CONFIG, values=NETWORK_TYPES),
        c.FactField('passive', c.Role.CONFIG, lambda value: value is None or isinstance(value, bool)),
        *(c.FactField(name, c.Role.COUNTER, lambda value: value is None or integer(value) and value >= 0)
          for name in ('prefix_length', 'cost', 'priority', 'neighbor_count', 'adjacent_count')),
        c.FactField('adjacent_neighbors', c.Role.CONFIG,
                    lambda value: value is None or isinstance(value, (list, tuple)) and all(_text(v) for v in value)),
    ),
}


def schema(read_id, value):
    """Admit only the fields and key domains emitted by each OSPF read."""
    domain = {INTERFACE_READ: is_interface_key, NEIGHBOR_READ: is_neighbor_key,
              PROCESS_READ: lambda key: key == 'process'}[read_id]
    fields = SCHEMA_FIELDS[read_id]
    if not isinstance(value, Mapping):
        raise ValueError('OSPF read must be a mapping')  # noqa: TRY004
    identity = {'vrf', 'process_id'} if read_id == PROCESS_READ else set()
    if identity & set(value) and not identity <= set(value):
        raise ValueError('incomplete OSPF process identity')
    for key, record in value.items():
        if key in identity:
            if not next(field for field in fields if field.name == key).domain(record):
                raise ValueError('invalid OSPF process identity')
            continue
        if not domain(key) or not isinstance(record, Mapping):
            raise ValueError('invalid OSPF record key or value')
        if not set(record) <= {field.name for field in fields}:
            raise ValueError('undeclared OSPF field')
        for field in fields:
            if field.name in record and not field.domain(record[field.name]):
                raise ValueError(f'invalid OSPF field {field.name}')


CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv2', 'process': '1'})
KIND = 'ospf.adjacency.full'
FIELDS = (
    c.FactField('key', c.Role.KEY, ospf_key),
    c.FactField('kind', c.Role.CONFIG, values={'adjacency', 'interface', 'process'}),
    c.FactField('present', c.Role.CONFIG, lambda value: value is True),
    *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or isinstance(value, str), optional=True)
      for name in ('router_id', 'interface', 'address', 'area')),
    *(c.FactField(name, c.Role.CONFIG, lambda value: value is None or isinstance(value, str), optional=True)
      for name in ('dr_address', 'bdr_address')),
    c.FactField('state', c.Role.STATE, values=STATES, optional=True),
    *(c.FactField(name, c.Role.STATE, values=ROLES | {None}, optional=True)
      for name in ('neighbor_role', 'local_role')),
    c.FactField('pair_role', c.Role.STATE,
                values={f'{a}/{b}' for a in (*ROLES, 'NONE') for b in (*ROLES, 'NONE')}, optional=True),
    c.FactField('priority', c.Role.CONFIG, lambda value: value is None or integer(value), optional=True),
    c.FactField('uptime', c.Role.WITNESS, lambda value: isinstance(value, Mapping), optional=True),
    c.FactField('state_changes', c.Role.COUNTER, integer,
                optional=True, refutes_stability=True),
)


def rows(item):
    if item.kind.startswith('ospf.process.'):
        field = item.kind.rsplit('.', 1)[-1]
        if field not in PROCESS_FIELDS or item.peer != 'process':
            raise ValueError('invalid OSPF process claim')
        required = {field, 'exact'} if field == 'areas' else {field}
        if set(item.expected) != required or not CATEGORY.attribute(field).domain(item.expected[field]):
            raise ValueError('invalid OSPF process expectation')
        if field == 'areas':
            if not isinstance(item.expected['exact'], bool):
                raise ValueError('invalid OSPF area comparison')
            predicate = c.OrderedEquals if item.expected['exact'] else c.OrderedSubsequence
            expected = predicate(tuple(item.expected[field]))
        else:
            expected = c.Equals(item.expected[field])
        return (c.Row(item.subject, field, expected, c.Polarity.ASSERTED, 'point', 'point',
                      f'{PROCESS_READ} / {field}', 'STATE_MISMATCH', f'OSPF process differs in {field}',
                      missing_code='STATE_MISMATCH', missing_detail='OSPF process is absent in the requested cell'),)
    if item.kind != KIND:
        field = item.kind.rsplit('.', 1)[-1]
        if item.kind not in {f'ospf.interface.{name}' for name in INTERFACE_FIELDS}:
            raise ValueError('unknown OSPF claim kind')
        if set(item.expected) != {field} or not CATEGORY.attribute(field).domain(item.expected[field]):
            raise ValueError('invalid OSPF expectation')
        return (c.Row(item.subject, field, c.Equals(item.expected[field]), c.Polarity.ASSERTED,
                      'point', c.evidence_ceiling(CATEGORY.fields, field), f'{INTERFACE_READ} / {field}',
                      'STATE_MISMATCH', f'OSPF interface {item.peer} differs in {field}',
                      missing_code='STATE_MISMATCH', missing_detail=f'OSPF interface {item.peer} is absent'),)
    if set(item.expected) != {'interface', 'area'} or not is_interface_key(item.expected['interface']):
        raise ValueError('invalid OSPF adjacency expectation')
    normalize_area(item.expected['area'])
    return (c.SetRow(c.Scope(item.device, item.cell, (
        c.FieldIn('kind', {'adjacency'}), c.FieldIn('interface', {item.expected['interface']}), c.FieldIn('area', {item.expected['area']}))),
        c.Quantifier.EACH, 'state', c.Conditional((
            (c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
            (None, c.Equals('FULL')))), c.Polarity.ASSERTED,
        'stable', 'interval', 'ospf.neighbor / state', witness='uptime',
        failure_code='CONVERGENCE_TIMEOUT', detail=f"adjacency on {item.expected['interface']} contradicts its role",
        missing_code='CONVERGENCE_TIMEOUT',
        missing_detail=f"no adjacency on {item.expected['interface']} in area {item.expected['area']} reached FULL"),)


def decode(device, values, cell, *, unreadable):
    if any(part.key == '' and part.fields is None for parts in unreadable.values() for part in parts):
        return c.FamilyFacts(())
    interfaces, neighbors = values.get(INTERFACE_READ, {}), values.get(NEIGHBOR_READ, {})
    foreign = {name for name, record in interfaces.items()
               if record.get('process') is not None and record['process'] != cell.to_dict()['process']}
    interfaces = {name: record for name, record in interfaces.items() if name not in foreign}
    neighbors = {key: record for key, record in neighbors.items() if record.get('interface') not in foreign}
    for name, interface in (interfaces.items() if NEIGHBOR_READ in values else ()):
        for router in interface.get('adjacent_neighbors') or ():
            if f'{router}/{name}' not in neighbors:
                raise ValueError(f'missing neighbor {router} on {name}')
        count = interface.get('neighbor_count')
        if (interface.get('adjacent_neighbors') is None and integer(count)
                and sum(peer.get('interface') == name for peer in neighbors.values()) < count):
            raise ValueError(f'missing neighbor records on {name}')
    records = []
    names = {field.name for field in FIELDS}
    for key, peer in neighbors.items():
        interface = interfaces.get(peer.get('interface'), {})
        parts = {field: part.reason for part in unreadable.get(NEIGHBOR_READ, ()) if part.key == key
                 for field in (part.fields or names)}
        joined_parts = {field: part.reason for part in unreadable.get(INTERFACE_READ, ())
                        if part.key == peer.get('interface') for field in (part.fields or names)}
        parts.update({field: reason for field, reason in joined_parts.items() if field in {'area', 'local_role'}})
        value = {'key': key, 'present': True, 'kind': 'adjacency', **{name: value for name, value in peer.items() if name in names}}
        for field in ('area', 'local_role'):
            if field in interface:
                value[field] = interface[field]
            elif field in joined_parts:
                value.pop(field, None)
            else:
                raise ValueError(f"interface {peer.get('interface')} lacks {field} without a part")
        if 'neighbor_role' in parts or 'local_role' in parts:
            parts['pair_role'] = parts.get('neighbor_role', parts.get('local_role'))
        else:
            value['pair_role'] = f"{value.get('local_role') or 'NONE'}/{value.get('neighbor_role') or 'NONE'}"
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value, frozenset(parts), parts))
    for key, interface in interfaces.items():
        parts = {field: part.reason for part in unreadable.get(INTERFACE_READ, ()) if part.key == key
                 for field in (part.fields or names)}
        value = {'key': key, 'present': True, 'kind': 'interface',
                 **{name: value for name, value in interface.items() if name in names
                    and not (name in {'passive', 'cost', 'priority'} and value is None)}}
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value, frozenset(parts), parts))
    processes = values.get(PROCESS_READ, {})
    if ('vrf' in processes and (processes['vrf'] != cell.to_dict()['vrf']
                                or processes['process_id'] != cell.to_dict()['process'])):
        processes = {}
    for key, process in processes.items():
        if key in {'vrf', 'process_id'}:
            continue
        parts = {field: part.reason for part in unreadable.get(PROCESS_READ, ()) if part.key == key
                 for field in (part.fields or names)}
        value = {'key': key, 'present': True, 'kind': 'process', **process}
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value, frozenset(parts), parts))
    return c.FamilyFacts(tuple(records))


# Kind-specific fields are optional; each record still declares its kind.
FIELDS += tuple(replace(field, optional=True) for name, field in {
    field.name: field for fields in SCHEMA_FIELDS.values() for field in fields
    if field.name not in {item.name for item in FIELDS}}.items())
INTERFACE_FIELDS = ('area', 'network_type', 'cost', 'priority', 'passive')
PROCESS_FIELDS = ('router_id', 'areas', 'max_lsa')
ATTRIBUTES = tuple(c.Attribute(name, c.Kind.SCALAR,
                               next(field.domain for field in FIELDS if field.name == name), name)
                   for name in INTERFACE_FIELDS) + (
    c.Attribute('router_id', c.Kind.SCALAR, is_canonical_ipv4, 'router id'),
    c.Attribute('areas', c.Kind.SET, area_set, 'area ids'),
    c.Attribute('max_lsa', c.Kind.SCALAR, lambda value: integer(value) and value >= 0, 'maximum LSA count'),
    c.Attribute('adjacency', c.Kind.SCALAR, lambda value: isinstance(value, bool), 'boolean'),
)


def _scope_cell(cell):
    """Name the cell in the preservation scope, so a stored scope resolves to one cell.

    The scope text is how replay finds a run's preservation cell, and every OSPF
    cell would otherwise print the same words. The default OSPFv2 cell keeps its
    original wording, which stored evidence already carries.
    """
    if cell == CELL:
        return ''
    values = cell.to_dict()
    return f" for {values['protocol']} process {values['process']} in {values['vrf']} VRF"


def omega(intents):
    items = []
    for intent in intents:
        for assertion in intent.assertions:
            if assertion.attribute == 'adjacency':
                if not assertion.value or intent.get('passive') is True:
                    continue
                kind, expected = KIND, {'interface': intent.peer, 'area': intent.get('area')}
            else:
                record_kind = 'process' if intent.peer == 'process' else 'interface'
                kind = f'ospf.{record_kind}.{assertion.attribute}'
                expected = {assertion.attribute: assertion.value}
                if assertion.attribute == 'areas':
                    expected = {'areas': sorted(assertion.value), 'exact': intent.state == 'replaced'}
            ident = hashlib.sha256(repr((intent.subject, kind)).encode()).hexdigest()[:16]
            item = Obligation(ident, intent.device, kind, intent.peer, expected,
                              cell=intent.cell, category='ospf')
            items.append(replace(item, rows=rows(item)))
    return items


CATEGORY = c.Category(
    name='ospf', cells=('vrf', 'protocol', 'process'), attributes=ATTRIBUTES,
    fields=FIELDS, decode=decode, rows=rows, omega=omega, key_domain=ospf_key,
    kinds=(c.ClaimKind(KIND, (INTERFACE_READ, NEIGHBOR_READ), True, witness='uptime'),
           *(c.ClaimKind(f'ospf.interface.{name}', (INTERFACE_READ,)) for name in INTERFACE_FIELDS),
           *(c.ClaimKind(f'ospf.process.{name}', (PROCESS_READ,)) for name in PROCESS_FIELDS)),
    describe=lambda cell: f"OSPF {cell.to_dict()['protocol']} in {cell.to_dict()['vrf']} VRF, process {cell.to_dict()['process']}",
    preservation=c.PreservationSpec(c.Health('state', c.Conditional((
        (c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
        (None, c.Equals('FULL'))))), 'uptime',
        lambda cell, count=None: (('OSPF neighbors' if count is None else f'{count} OSPF neighbors') + ' present at read'
                                  + _scope_cell(cell)),
        population=(c.FieldIn('kind', {'adjacency'}),)),
)


def normalize_area(value):
    """Canonical area id for both intent and device parsers."""
    if isinstance(value, str) and value.isascii() and value.isdigit() and int(value) < 2 ** 32:
        return str(IPv4Address(int(value)))
    if is_canonical_ipv4(value):
        return value
    raise ValueError('invalid OSPF area')


def _adjacency_support(contribution, subject, obligation, row):
    if (contribution['component'] is not None or contribution['value'] is not True
            or not isinstance(row, c.SetRow) or row.quantifier is not c.Quantifier.EACH
            or row.at_least != 1 or row.witness != 'uptime' or row.evidence is not None):
        return False
    area = obligation.expected.get('area')
    return (obligation.expected.get('interface') == subject.key and area_set([area])
            and row.scope == c.Scope(subject.device, subject.cell, (
                c.FieldIn('kind', {'adjacency'}), c.FieldIn('interface', {subject.key}), c.FieldIn('area', {area})))
            and row.expected == c.Conditional(((c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
                                               (None, c.Equals('FULL')))))


def withheld_contribution(record, subject, obligations):
    """An interface made passive after its area was written no longer seeks adjacencies."""
    if record['attribute'] == 'adjacency' and record['value'] is True:
        for item in obligations:
            if (item.category == 'ospf' and item.subject == subject and item.kind == 'ospf.interface.passive'
                    and item.expected.get('passive') is True):
                return 'no_subject_in_scope'
    return None


PROOF_RECIPE_VERSION = 'ospf.v1'
PROOF_RECIPES = (
    *(Recipe(kind, 'ospf', {kind}, field, 'equals')
      for group, fields in (('interface', INTERFACE_FIELDS), ('process', ('router_id', 'max_lsa')))
      for field in fields for kind in (f'ospf.{group}.{field}',)),
    Recipe('ospf.area_member', 'ospf', {'ospf.process.areas'}, 'areas', 'member', exact_flag='exact'),
    Recipe('ospf.adjacency.full', 'ospf', {KIND}, 'adjacency', 'typed', row_field='state',
           temporal='stable', ceiling='interval', row_check=_adjacency_support),
    Recipe('ospf.area_set', 'ospf', {'ospf.process.areas'}, 'areas', 'exact', exact_flag='exact'),
)
