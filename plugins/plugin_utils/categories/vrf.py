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
    c.FactField('has_ipv6', c.Role.CONFIG, boolean, True),
    c.FactField('protocol', c.Role.STATE, text, True),
    c.FactField('raw_protocol', c.Role.CONFIG, text, True),
    c.FactField('connected_prefix_present', c.Role.STATE, boolean, True),
)
MEMBERSHIP_KINDS = ('vrf_interface.member', 'vrf_interface.in_default')
ROUTED = 'vrf_interface.routed'
CONNECTED_READS = ('vrf.connected', 'vrf.connected6')
ADDRESS_READS = ('vrf.interfaces', 'vrf.ip_interface')
ADDRESS6_READ = 'vrf.ip_interface6'
ROUTED_FIELD = 'connected_prefix_present'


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
    if item.kind == ROUTED:
        return routed_rows(item, expected, mode)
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


def routed_rows(item, expected, mode):
    """A claimed member of a named VRF has a connected route in that VRF, once it settles.

    The decoder sets the field for a member of the VRF by four rules, in order:
    1. a connected or local route in either family of the VRF names the interface: True;
    2. no route, and the interface holds an address converg can see (IPv4, or IPv6 on
       IOS-XE): False, so the claim keeps sampling while a route can still appear;
    3. no route and no address converg can see: unreadable and terminal. IOS-XE and EOS
       both remove an interface's addresses when it joins a VRF, and converg cannot tell
       that from an interface that was never addressed, so the text names the fix;
    4. an address field that is itself unreadable: the part's reason, terminal.
    The row holds only for the claimed VRF. For an interface in any other VRF the condition
    on its configured vrf is unmet, which no later read can change.
    """
    vrf = expected.get('vrf')
    if mode is not None or set(expected) != {'vrf'} or vrf == 'default' or not vrf_key(vrf):
        raise ValueError('VRF expectation disagrees with its claim kind')
    expectation = c.Conditional(((c.FieldIn('vrf', frozenset({vrf})), c.Equals(True)),))
    return (c.Row(item.subject, ROUTED_FIELD, expectation, c.Polarity.ASSERTED, 'stable', 'points',
                  'vrf.connected / connected route', 'CONVERGENCE_TIMEOUT',
                  f'{item.peer} is addressed but no connected route in VRF {vrf} names it yet',
                  missing_detail=f'{item.peer} is not configured on the device, so no connected route can name it',
                  missing_code='CONVERGENCE_TIMEOUT'),)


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
        elif values['vrf'] == 'default':
            groups.append(('vrf_interface.in_default', values))
        else:
            groups.append(('vrf_interface.member', values))
            groups.append((ROUTED, {'vrf': values['vrf']}))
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
    """One record per interface the configuration or address read prints, in one shape.

    With connected instances sealed, every record also says whether a sealed connected
    route names it (routed_rows gives the rules for a member of a sealed VRF).
    """
    blocks = values.get('platform.interfaces', {})
    operational = values.get('vrf.ip_interface', values.get('vrf.interfaces', {}))
    six = values.get(ADDRESS6_READ)
    references = [reference for reference, read in values.reads.items() if read.read_id in CONNECTED_READS]
    tables = _connected_tables(values, unreadable, references) if references else None
    records = []
    for key in sorted(set(blocks) | set(operational)):
        record = {'key': key, 'present': True, **operational.get(key, {})}
        record.pop('vrf', None)
        reasons = {}
        if key in blocks:
            record['vrf'] = blocks[key]['vrf_forwarding'] or 'default'
        else:
            reasons['vrf'] = 'field_unreadable'
        for part in unreadable.get('platform.interfaces', ()):
            if part.key in ('', key) and (part.fields is None or 'vrf_forwarding' in part.fields):
                reasons.setdefault('vrf', part.reason)
        for rid in ADDRESS_READS:
            for part in unreadable.get(rid, ()):
                if part.key in ('', key):
                    for name in ({'protocol', 'ipv4', 'has_ipv4'} if part.fields is None else part.fields):
                        reasons.setdefault(name, part.reason)
        if six is not None:
            record['has_ipv6'] = six.get(key, {}).get('has_ipv6', False)
            for part in unreadable.get(ADDRESS6_READ, ()):
                if part.key in ('', key) and (part.fields is None or 'has_ipv6' in part.fields):
                    reasons.setdefault('has_ipv6', part.reason)
        for name in reasons:
            record.pop(name, None)
        texts, terminal = {}, set()
        if tables is not None:
            value, reason, text, final = _routed(key, record, reasons, tables)
            if reason is None:
                record[ROUTED_FIELD] = value
            else:
                reasons[ROUTED_FIELD] = reason
                texts.update({ROUTED_FIELD: text} if text else {})
                terminal.update({ROUTED_FIELD} if final else ())
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), INTERFACE_FIELDS, record,
                                    frozenset(reasons), reasons, texts, terminal=frozenset(terminal)))
    return c.FamilyFacts(tuple(records))


def _connected_tables(values, unreadable, references):
    """Per sealed VRF: the interfaces a connected route names, the tables read, and the parts."""
    tables = {}
    for reference in references:
        requested = values.reads[reference].parameters['vrf']
        value = values.instances[reference]
        if value['vrf'] != requested:
            raise ValueError(f"{values.reads[reference].read_id} printed VRF {value['vrf']} "
                             f"for the sealed parameter {requested}")
        entry = tables.setdefault(requested, {'credited': set(), 'tables': 0, 'parts': []})
        if value['table_exists']:
            entry['tables'] += 1
            # A route whose interface is an unreadable part has no interface: it credits nobody.
            entry['credited'].update(route['interface'] for route in value['routes'].values() if 'interface' in route)
        entry['parts'].extend(unreadable.instances.get(reference, ()))
    return tables


def _routed(key, record, reasons, tables):
    """(value, reason, text, terminal) for the routed field; a reason leaves it unreadable.

    Outside the sealed VRFs (or with membership unknown) the value says only whether a
    sealed route names the interface: the row's condition on vrf decides the claim.
    """
    entry = tables.get(record.get('vrf'))
    if entry is None:
        return any(key in other['credited'] for other in tables.values()), None, None, False
    visible = any(record.get(name) is True for name in ('has_ipv4', 'has_ipv6'))
    unread = sorted(name for name in ('ipv4', 'has_ipv4', 'has_ipv6') if name in reasons)
    if key in entry['credited']:
        return True, None, None, False
    if entry['parts']:
        # A route on an unreadable interface may name this one: unreadable, never False.
        return None, entry['parts'][0].reason, None, False
    if visible:
        return False, None, None, False
    if unread:
        return None, reasons[unread[0]], None, True
    # The finding prints this after the core's own words, within evidence_text.MAX_MESSAGE.
    text = (f'{key} holds no address converg can see: never set, or removed by the VRF join (IOS-XE and '
            'EOS both remove it); set the address after the interface joins the VRF')
    if not entry['tables']:
        text += (f"; VRF {record['vrf']} has no IPv4 or IPv6 routing table, so no member can hold an "
                 'address or route')
    return None, 'field_unreadable', text, True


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
    (*(c.ClaimKind(k, ('platform.interfaces',)) for k in MEMBERSHIP_KINDS),
     c.ClaimKind(ROUTED, ('platform.interfaces', *CONNECTED_READS), True)),
    omega, rows_for, decode_interface, lambda cell: 'VRF interface membership', interface_key,
    c.PreservationSpec(c.Health('protocol', c.Equals('up')), None, preserve_interface))
AF = SimpleNamespace(CATEGORY=AF_CATEGORY)
INTERFACE = SimpleNamespace(CATEGORY=INTERFACE_CATEGORY)
CATEGORIES = {cat.name: cat for cat in (CATEGORY, AF_CATEGORY, INTERFACE_CATEGORY)}


def admissions(category, names, read):
    return tuple(c.Admission(name, name, 'The operational capture prints this field.',
                             'tests/unit/test_vrf_categories.py', f'{read} / {name}') for name in names)


# The catalogue prints this beside the vrf attribute, whose named-VRF claims derive routed.
ROUTED_CATALOGUE = (
    'a member of a named VRF also claims vrf_interface.routed: a connected route in the VRF names it. '
    'converg judges it for a member it can see an address for, or that a connected route in the VRF '
    'already names; an addressed member without a route is CONVERGENCE_TIMEOUT at the observation '
    'deadline; a member with no address converg can see is a terminal EVIDENCE_UNAVAILABLE that gives '
    "the reason and the fix, because IOS-XE and EOS both remove an interface's addresses when it joins "
    'a VRF; IPv6 addresses are read on IOS-XE only')
INTERFACE_ADMISSIONS = (c.Admission(
    'vrf', 'vrf', 'The operational capture prints this field.', 'tests/unit/test_vrf_categories.py',
    f'platform.interfaces / vrf; {ROUTED_CATALOGUE}'),)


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
