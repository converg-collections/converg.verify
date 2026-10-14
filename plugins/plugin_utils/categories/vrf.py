# SPDX-License-Identifier: GPL-3.0-or-later
"""VRF definitions, address families and interface membership (design 4.1)."""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import replace
from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import interfaces, packs
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation


def vrf_key(name):
    return (isinstance(name, str) and bool(name) and name.isprintable()
            and not any(ch.isspace() for ch in name))


interface_key = interfaces.well_formed


EMPTY = c.Cell()
AF_CELLS = tuple(c.Cell.from_dict({'afi': afi, 'safi': safi})
                 for afi in ('ipv4', 'ipv6') for safi in ('unicast', 'multicast'))


def text(value):
    return value is None or isinstance(value, str)


def boolean(value):
    return isinstance(value, bool)


def strings(value):
    return isinstance(value, (list, tuple, frozenset)) and all(isinstance(v, str) for v in value)


def integer(value):
    return value is None or isinstance(value, int) and not isinstance(value, bool) and value >= 0


VRF_FIELDS = (
    c.FactField('key', c.Role.KEY, vrf_key),
    c.FactField('present', c.Role.CONFIG, boolean),
    *(c.FactField(name, c.Role.CONFIG, text, True) for name in ('rd', 'description', 'vpn_id', 'cli_format')),
    c.FactField('being_deleted', c.Role.CONFIG, boolean, True),
    c.FactField('members', c.Role.CONFIG, strings, True),
    *(c.FactField(name, c.Role.STATE, text, True) for name in ('state', 'routing_ipv4', 'routing_ipv6')),
)
AF_FIELDS = (
    c.FactField('key', c.Role.KEY, vrf_key),
    c.FactField('present', c.Role.CONFIG, values={True}),
    c.FactField('active', c.Role.CONFIG, boolean),
    c.FactField('being_deleted', c.Role.CONFIG, boolean),
    *(c.FactField(name, c.Role.CONFIG, strings) for name in ('rt_export', 'rt_import')),
    *(c.FactField(name, c.Role.CONFIG, text, True) for name in
      ('import_map', 'export_map', 'global_export_map', 'import_form', 'export_form')),
    *(c.FactField(name, c.Role.CONFIG, integer, True) for name in ('import_limit', 'export_limit')),
)
INTERFACE_FIELDS = (
    c.FactField('key', c.Role.KEY, interface_key),
    c.FactField('present', c.Role.CONFIG, boolean),
    c.FactField('vrf', c.Role.CONFIG, vrf_key, True),
    c.FactField('ipv4', c.Role.CONFIG, text, True),
    c.FactField('has_ipv4', c.Role.CONFIG, boolean, True),
    c.FactField('protocol', c.Role.STATE, text, True),
    c.FactField('raw_protocol', c.Role.CONFIG, text, True),
)


def _attribute(name, domain, kind=c.Kind.SCALAR, defaults=()):
    return c.Attribute(name, kind, domain, name, defaults=defaults)


def _defaults(value):
    return tuple(c.DefaultFill(p, value, 'The replaced resource clears this slot when omitted.') for p in packs.REGISTRY)


VRF_ATTRIBUTES = (
    _attribute('present', boolean, c.Kind.PRESENCE),
    _attribute('rd', text, defaults=_defaults(None)),
    _attribute('description', text), _attribute('vpn_id', text), _attribute('cli_format', text),
)
AF_ATTRIBUTES = (
    _attribute('active', boolean),
    *(_attribute(name, strings, c.Kind.SET) for name in ('rt_export', 'rt_import')),
    *(_attribute(name, text) for name in ('import_map', 'export_map', 'global_export_map', 'import_form')),
    *(_attribute(name, integer) for name in ('import_limit', 'export_limit')),
)
INTERFACE_ATTRIBUTES = (_attribute('vrf', vrf_key),)


def rows_for(item):
    result = []
    expected = dict(item.expected)
    mode = expected.pop('comparison', None)
    kinds = {
        'vrf.present': {'present', 'rd', 'description', 'vpn_id', 'cli_format'},
        'vrf.rd_unset': {'rd'}, 'vrf_af.active': {'active'},
        'vrf_af.route_targets': {'rt_export', 'rt_import'},
        'vrf_af.maps': {'import_map', 'import_limit', 'export_map', 'global_export_map', 'export_limit', 'import_form'},
        'vrf_interface.member': {'vrf'}, 'vrf_interface.in_default': {'vrf'},
    }
    allowed = kinds.get(item.kind, set())
    if (item.kind == 'vrf.present' and expected.get('present') is not True
            or item.kind == 'vrf.rd_unset' and expected != {'rd': None}
            or item.kind == 'vrf_af.active' and expected != {'active': True}
            or item.kind == 'vrf_interface.in_default' and expected != {'vrf': 'default'}
            or item.kind == 'vrf_interface.member' and expected.get('vrf') in (None, 'default')
            or mode is not None and item.kind != 'vrf_af.route_targets'):
        raise ValueError('VRF expectation disagrees with its claim kind')
    if not set(expected) <= allowed:
        raise ValueError('VRF expectation has undeclared fields')
    for name, value in sorted(expected.items()):
        if not CATEGORIES[item.category].attribute(name).domain(value):
            raise ValueError('VRF expectation has an invalid value')
        expectation = c.Equals(value)
        if name in ('rt_export', 'rt_import'):
            if mode not in ('exact', 'contains'):
                raise ValueError('route target comparison is missing')
            expectation = c.OrderedEquals(tuple(value)) if mode == 'exact' else c.OrderedSubsequence(tuple(value))
        read = 'platform.interfaces' if item.category == 'vrf_interface' else 'vrf.table'
        detail = f'{item.peer} {name} differs from the expressed value'
        if item.kind == 'vrf_af.active':
            detail = f'VRF {item.peer} address family is inactive; the module sends nothing for an address family without children'
        if name == 'cli_format':
            detail = 'A vrf definition claim is not satisfied by the old ip vrf CLI format'
        if item.category in ('vrf', 'vrf_af'):
            expectation = c.Conditional(((c.FieldIn('being_deleted', frozenset({True})), c.OneOf(frozenset())),
                                         (None, expectation)))
            detail += '; the subject must not be being deleted'
        result.append(c.Row(item.subject, name, expectation, c.Polarity.ASSERTED, 'point', 'point',
                            f'{read} / {name}', detail=detail,
                            missing_detail=f'{item.peer} is absent from {read}'))
    if not result:
        raise ValueError('VRF obligation has no expectations')
    return tuple(result)


def omega(intents):
    result = []
    for intent in intents:
        values = {a.attribute: a.value for a in intent.assertions}
        groups = []
        if intent.category == 'vrf':
            present = {'present': True, **{k: v for k, v in values.items() if k != 'present' and v is not None}}
            groups.append(('vrf.present', present))
            if 'rd' in values and values['rd'] is None:
                groups.append(('vrf.rd_unset', {'rd': None}))
        elif intent.category == 'vrf_af':
            if 'active' in values:
                groups.append(('vrf_af.active', {'active': values['active']}))
            targets = {k: sorted(v) for k, v in values.items() if k.startswith('rt_')}
            if targets:
                groups.append(('vrf_af.route_targets', {**targets, 'comparison': 'exact' if intent.state == 'replaced' else 'contains'}))
            maps = {k: v for k, v in values.items() if k.endswith(('_map', '_limit')) or k == 'import_form'}
            if maps:
                groups.append(('vrf_af.maps', maps))
        else:
            groups.append(('vrf_interface.in_default' if values['vrf'] == 'default' else 'vrf_interface.member', values))
        for kind, expected in groups:
            identity = repr((intent.device, intent.cell.dimensions, intent.peer, kind)).encode()
            item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind, intent.peer,
                              expected, cell=intent.cell, category=intent.category)
            result.append(replace(item, rows=rows_for(item)))
    return result


def decode_vrf(device, values, cell, *, unreadable):
    records = []
    for key, record in values['vrf.table']['vrfs'].items():
        if key == 'default':
            continue
        gaps = {'cli_format': 'cell_not_readable'} if record.get('cli_format') is None else {}
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), VRF_FIELDS, record, frozenset(gaps), gaps))
    return c.FamilyFacts(tuple(records))


def decode_af(device, values, cell, *, unreadable):
    family = ' '.join(cell.to_dict()[key] for key in ('afi', 'safi'))
    table = values['vrf.table']
    records = []
    for key, parent in table['vrfs'].items():
        record = table['address_families'].get(key, {}).get(family)
        gaps = {}
        if record is None:
            # A listed VRF does not enumerate families the read did not print.
            record = {'key': key, 'present': True, 'being_deleted': parent.get('being_deleted', False)}
            gaps = {field.name: 'cell_not_readable' for field in AF_FIELDS if field.name not in record}
        else:
            record = {**record, 'being_deleted': record['being_deleted'] or parent.get('being_deleted', False)}
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), AF_FIELDS, record, frozenset(gaps), gaps))
    return c.FamilyFacts(tuple(records))


def decode_interface(device, values, cell, *, unreadable):
    blocks = values.get('platform.interfaces', {})
    operational = values.get('vrf.ip_interface', values.get('vrf.interfaces', {}))
    records = []
    for key in sorted(set(blocks) | set(operational)):
        record = {'key': key, 'present': True, **operational.get(key, {})}
        record.pop('vrf', None)
        gaps = set()
        if key in blocks:
            record['vrf'] = blocks[key]['vrf_forwarding'] or 'default'
        else:
            gaps.add('vrf')
        for part in unreadable.get('platform.interfaces', ()):
            if part.key in ('', key) and (part.fields is None or 'vrf_forwarding' in part.fields):
                gaps.add('vrf')
        for rid in ('vrf.interfaces', 'vrf.ip_interface'):
            for part in unreadable.get(rid, ()):
                if part.key in ('', key):
                    gaps.update({'protocol', 'ipv4', 'has_ipv4'} if part.fields is None else part.fields)
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), INTERFACE_FIELDS, record, frozenset(gaps)))
    return c.FamilyFacts(tuple(records))


def describe_vrf(cell):
    return 'VRFs on the device'


def describe_af(cell):
    dims = cell.to_dict()
    return (f"VRF address families in {dims['afi']} {dims['safi']}; "
            "effective route targets, including VRF-level targets the family inherits; "
            "the family's own configuration is not read")


def preserve_vrf(cell, count=None):
    suffix = ' '.join(value for _dimension, value in cell.dimensions) or 'the device'
    return f'VRFs outside intent in {suffix}'


def preserve_af(cell, count=None):
    return f"VRF families outside intent in {cell.to_dict()['afi']} {cell.to_dict()['safi']}"


def preserve_interface(cell, count=None):
    return 'VRF interfaces outside intent'


CATEGORY = c.Category(
    'vrf', (), VRF_ATTRIBUTES, VRF_FIELDS,
    tuple(c.ClaimKind(k, ('vrf.table',)) for k in ('vrf.present', 'vrf.rd_unset')),
    omega, rows_for, decode_vrf, describe_vrf, vrf_key,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, preserve_vrf), creatable=True)
AF_CATEGORY = c.Category(
    'vrf_af', ('afi', 'safi'), AF_ATTRIBUTES, AF_FIELDS,
    tuple(c.ClaimKind(k, ('vrf.table',)) for k in ('vrf_af.active', 'vrf_af.route_targets', 'vrf_af.maps')),
    omega, rows_for, decode_af, describe_af, vrf_key,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, preserve_af))
INTERFACE_CATEGORY = c.Category(
    'vrf_interface', (), INTERFACE_ATTRIBUTES, INTERFACE_FIELDS,
    tuple(c.ClaimKind(k, ('platform.interfaces',)) for k in ('vrf_interface.member', 'vrf_interface.in_default')),
    omega, rows_for, decode_interface, lambda cell: 'VRF interface membership', interface_key,
    c.PreservationSpec(c.Health('protocol', c.Equals('up')), None, preserve_interface))
AF = SimpleNamespace(CATEGORY=AF_CATEGORY)
INTERFACE = SimpleNamespace(CATEGORY=INTERFACE_CATEGORY)
CATEGORIES = {cat.name: cat for cat in (CATEGORY, AF_CATEGORY, INTERFACE_CATEGORY)}


def admissions(category, names, read):
    return tuple(c.Admission(name, name, 'The operational capture prints this field.',
                             'tests/unit/test_vrf_categories.py', f'{read} / {name}') for name in names)


def validate_records(value, fields, key_domain):
    if not isinstance(value, Mapping):
        raise ValueError('VRF records must be a mapping')  # noqa: TRY004
    specs = {field.name: field for field in fields}
    required = {field.name for field in fields if not field.optional}
    for key, record in value.items():
        if not key_domain(key) or not isinstance(record, Mapping):
            raise ValueError('VRF record has an invalid key or shape')
        if not required <= set(record) <= set(specs) or record['key'] != key:
            raise ValueError('VRF record has undeclared or missing fields')
        for name, child in record.items():
            if not specs[name].domain(child):
                raise ValueError('VRF record has an invalid field type')


def validate_table(value):
    if not isinstance(value, Mapping) or set(value) != {'vrfs', 'address_families'}:
        raise ValueError('VRF table has an invalid shape')
    validate_records(value['vrfs'], VRF_FIELDS, CATEGORY.key_domain)
    if not isinstance(value['address_families'], Mapping):
        raise ValueError('VRF families must be a mapping')  # noqa: TRY004
    for key, families in value['address_families'].items():
        if key not in value['vrfs'] or not isinstance(families, Mapping):
            raise ValueError('VRF family has no parent')
        for family, record in families.items():
            if family not in {' '.join(cell.to_dict()[k] for k in ('afi', 'safi')) for cell in AF_CELLS}:
                raise ValueError('VRF family is outside the admitted cells')
            validate_records({key: record}, AF_FIELDS, AF_CATEGORY.key_domain)


def validate_interfaces(value):
    validate_records(value, INTERFACE_FIELDS, INTERFACE_CATEGORY.key_domain)
