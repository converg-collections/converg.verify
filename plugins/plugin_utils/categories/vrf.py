# SPDX-License-Identifier: GPL-3.0-or-later
"""VRF definitions, address families and interface membership (design 4.1)."""
from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import replace
from ipaddress import ip_address, ip_interface, ip_network
from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import interfaces, packs
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    vrf_config as config_schema,
)
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe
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


def ipv4_address(value):
    if value is None:
        return True
    try:
        return isinstance(value, str) and ip_interface(value).version == 4 and str(ip_interface(value)) == value
    except ValueError:
        return False


def _address_set(value, version, network=False):
    if not isinstance(value, (list, tuple, frozenset)):
        return False
    parse = ip_network if network else ip_interface
    try:
        if not all(isinstance(item, str) and '%' not in item and parse(item).version == version and str(parse(item)) == item
                   for item in value):
            return False
        return isinstance(value, frozenset) or list(value) == sorted(set(value))
    except ValueError:
        return False


def ipv4_addresses(value):
    return _address_set(value, 4)


def ipv6_addresses(value):
    return _address_set(value, 6)


def ipv6_link_local(value):
    if value is None:
        return True
    try:
        return isinstance(value, str) and '%' not in value and ip_address(value).version == 6 and str(ip_address(value)) == value
    except ValueError:
        return False


def ipv6_eui_prefixes(value):
    return _address_set(value, 6, network=True)


def integer(value):
    return value is None or isinstance(value, int) and not isinstance(value, bool) and value >= 0


# The vrf.config projection: every key a VRF definition or address-family block can
# set, with its grammar. A key the device did not print is absent and reads as its default:
# False for a flag, None for a value, the empty set for route targets. Keys follow the
# module leaf they mirror, one key per leaf; the four route-target sets are named for the
# direction. Only `key` and `present` are always stored.

def _grammar(name):
    return config_schema.GRAMMARS[name]


def _digest(value):
    return config_schema.is_description_digest(value)


def table_description(value):
    return value is None or _digest(value)


def _number(value):
    return type(value) is int and 0 <= value <= 0xFFFFFFFF  # pylint: disable=unidiomatic-typecheck


def _flag(value):
    return value is True


def _targets(value):
    check = _grammar('config_target')
    return (isinstance(value, (list, tuple)) and all(check(item) for item in value)
            and list(value) == sorted(set(value)))


def _source_vrf(value):
    return vrf_key(value) and _grammar('config_name')(value)


CONFIG_SETS = ('configured_rt_export', 'configured_rt_import',
               'configured_rt_export_stitching', 'configured_rt_import_stitching')
_NAME, _IPV4 = _grammar('config_name'), _grammar('config_ipv4')
VRF_CONFIG = {
    'rd': _grammar('config_rd'), 'description_digest': _digest, 'vpn_id': _grammar('config_vpn_id'),
    'vnet_tag': _number, 'ipv4_multicast_multitopology': _flag, 'ipv6_multicast_multitopology': _flag,
    **dict.fromkeys(CONFIG_SETS, _targets),
}
AF_CONFIG = {
    **dict.fromkeys(CONFIG_SETS, _targets),
    'bgp_next_hop_loopback': _number, 'export_map': _NAME, 'import_map': _NAME,
    'export_ipv4_unicast_prefix': _number, 'export_ipv4_unicast_map': _NAME, 'export_ipv4_unicast_allow_evpn': _flag,
    'export_ipv4_multicast_prefix': _number, 'export_ipv4_multicast_map': _NAME,
    'import_config_ipv4_unicast_limit': _number, 'import_config_ipv4_unicast_map': _NAME,
    'import_config_ipv4_unicast_allow_evpn': _flag,
    'import_config_ipv4_multicast_prefix': _number, 'import_config_ipv4_multicast_map': _NAME,
    'inter_as_hybrid': config_schema.inter_as_hybrid,
    'mdt': config_schema.mdt,
    'protection_local_prefixes': _flag, 'route_replicate_recursion_policy_destination': _flag,
    'route_replicate': config_schema.route_replicate,

}


VRF_CONFIG_NAMES = frozenset(VRF_CONFIG) - {'rd', 'vpn_id'}
AF_CONFIG_NAMES = frozenset(AF_CONFIG) - {'import_map', 'export_map'}
# Scalar projections of the structured values give each written leaf its own row.
AF_CONFIG_LEAVES = {f'mdt_{path.replace("/", "_")}': (('mdt', *path.split('/')), domain)
                    for path, domain in config_schema.MDT_PATHS.items()}
AF_CONFIG_LEAVES.update({
    'inter_as_hybrid_csc_next_hop': (('inter_as_hybrid', 'csc', 'next_hop'), config_schema.ipv4),
    'inter_as_hybrid_next_hop': (('inter_as_hybrid', 'next_hop'), config_schema.ipv4),
})
AF_CONFIG_NAMES |= frozenset(AF_CONFIG_LEAVES)


def config_domain(name, domain):
    if name in CONFIG_SETS:
        return lambda value: strings(value) and all(config_schema.extended(v) for v in value)
    if domain in (_flag, config_schema.flag):
        return boolean
    return lambda value: value is None or domain(value)


VRF_CONFIG_DOMAINS = {name: config_domain(name, VRF_CONFIG[name]) for name in sorted(VRF_CONFIG_NAMES)}
AF_CONFIG_DOMAINS = {name: config_domain(name, domain) for name, domain in AF_CONFIG.items()
                     if name in AF_CONFIG_NAMES}
AF_CONFIG_DOMAINS.update({name: config_domain(name, domain) for name, (_path, domain) in AF_CONFIG_LEAVES.items()})

VRF_FIELDS = (
    c.FactField('key', c.Role.KEY, vrf_key),
    c.FactField('present', c.Role.CONFIG, boolean),
    *(c.FactField(name, c.Role.CONFIG, text, True) for name in ('rd', 'vpn_id', 'cli_format')),
    c.FactField('description', c.Role.CONFIG, table_description, True),
    c.FactField('being_deleted', c.Role.CONFIG, boolean, True),
    c.FactField('members', c.Role.CONFIG, strings, True),
    *(c.FactField(name, c.Role.CONFIG, domain, True) for name, domain in VRF_CONFIG_DOMAINS.items()),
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
AF_FIELDS += tuple(c.FactField(name, c.Role.CONFIG, domain, True) for name, domain in AF_CONFIG_DOMAINS.items())

INTERFACE_FIELDS = (
    c.FactField('key', c.Role.KEY, interface_key),
    c.FactField('present', c.Role.CONFIG, boolean),
    c.FactField('vrf', c.Role.CONFIG, vrf_key, True),
    c.FactField('ipv4', c.Role.CONFIG, text, True),
    c.FactField('ipv4_secondary', c.Role.CONFIG, ipv4_addresses, True),
    c.FactField('ipv6_addresses', c.Role.CONFIG, ipv6_addresses, True),
    c.FactField('ipv6_link_local', c.Role.CONFIG, ipv6_link_local, True),
    c.FactField('ipv6_eui_prefixes', c.Role.CONFIG, ipv6_eui_prefixes, True),
    c.FactField('has_ipv4', c.Role.CONFIG, boolean, True),
    c.FactField('has_ipv6', c.Role.CONFIG, boolean, True),
    c.FactField('protocol', c.Role.STATE, text, True),
    c.FactField('raw_protocol', c.Role.CONFIG, text, True),
    c.FactField('parent_being_deleted', c.Role.STATE, boolean, True),
    c.FactField('connected_prefix_present', c.Role.STATE, boolean, True),
    c.FactField('connected_or_unaddressed', c.Role.STATE, boolean, True),
)
MEMBERSHIP_KINDS = ('vrf_interface.member', 'vrf_interface.in_default')
ROUTED = 'vrf_interface.routed'
ADDRESS = 'vrf_interface.address'
ADDRESS_ATTRIBUTES = ('ipv4', 'ipv4_secondary', 'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes')
ADDRESS_SETS = ('ipv4_secondary', 'ipv6_addresses', 'ipv6_eui_prefixes')
CONNECTED_READS = ('vrf.connected', 'vrf.connected6')
ADDRESS_READS = ('vrf.interfaces', 'vrf.ip_interface')
ADDRESS6_READ = 'vrf.ip_interface6'
# The configured link-local address. The IPv6 address read prints the one in use, which the
# device supplies when none is configured, so the link-local slot is read from here only.
LINK_LOCAL_READ = 'vrf.ipv6_config'
ROUTED_FIELD = 'connected_prefix_present'
ROUTED_V2_FIELD = 'connected_or_unaddressed'


def _attribute(name, domain, kind=c.Kind.SCALAR, defaults=()):
    return c.Attribute(name, kind, domain, name, defaults=defaults)


def _defaults(value):
    return tuple(c.DefaultFill(p, value, 'The replaced resource clears this slot when omitted.') for p in packs.REGISTRY)


VRF_ATTRIBUTES = (
    _attribute('present', boolean, c.Kind.PRESENCE),
    _attribute('rd', text, defaults=_defaults(None)),
    _attribute('description', table_description), _attribute('vpn_id', text), _attribute('cli_format', text),
)
AF_ATTRIBUTES = (
    _attribute('active', boolean),
    *(_attribute(name, strings, c.Kind.SET) for name in ('rt_export', 'rt_import')),
    *(_attribute(name, text) for name in ('import_map', 'export_map', 'global_export_map', 'import_form')),
    *(_attribute(name, integer) for name in ('import_limit', 'export_limit')),
)
VRF_ATTRIBUTES += tuple(_attribute(name, domain, c.Kind.SET if name in CONFIG_SETS else c.Kind.SCALAR)
                        for name, domain in VRF_CONFIG_DOMAINS.items())
AF_ATTRIBUTES += tuple(_attribute(name, domain, c.Kind.SET if name in CONFIG_SETS else c.Kind.SCALAR)
                       for name, domain in AF_CONFIG_DOMAINS.items() if name not in {'mdt', 'inter_as_hybrid', 'route_replicate'})
# Comparison belongs to the route-target write, even if a later write names no target.
AF_ATTRIBUTES += (_attribute('configured_rt_comparison',
                             lambda value: strings(value) and bool(value) and set(value) <= {'exact', 'contains'}, c.Kind.SET),)


_INTERFACE_DEFAULT_BINDINGS = {}


def register_interface_defaults(binding):
    """The platform declaration supplies its defaults after loading this category."""
    _INTERFACE_DEFAULT_BINDINGS[binding.platform] = binding


class _AddressDefaults(Sequence):
    """Read platform defaults after bindings have loaded the category."""

    def __init__(self, name):
        self.name = name

    def _rules(self):
        return tuple(binding.address_defaults[self.name] for binding in _INTERFACE_DEFAULT_BINDINGS.values()
                     if self.name in binding.address_defaults)

    def __getitem__(self, index):
        return self._rules()[index]

    def __len__(self):
        return len(self._rules())

    def __iter__(self):
        return iter(self._rules())


INTERFACE_ATTRIBUTES = (
    _attribute('vrf', vrf_key),
    _attribute('ipv4', ipv4_address, defaults=_AddressDefaults('ipv4')),
    _attribute('ipv4_secondary', ipv4_addresses, c.Kind.SET, defaults=_AddressDefaults('ipv4_secondary')),
    _attribute('ipv6_addresses', ipv6_addresses, c.Kind.SET, defaults=_AddressDefaults('ipv6_addresses')),
    _attribute('ipv6_link_local', ipv6_link_local, defaults=_AddressDefaults('ipv6_link_local')),
    _attribute('ipv6_eui_prefixes', ipv6_eui_prefixes, c.Kind.SET, defaults=_AddressDefaults('ipv6_eui_prefixes')),
)


def rows_for(item):
    result = []
    expected = dict(item.expected)
    mode = expected.pop('comparison', None)
    if item.kind == ADDRESS:
        return address_rows(item, expected, mode)
    kinds = {
        'vrf.present': {'present', 'rd', 'description', 'vpn_id', 'cli_format'},
        'vrf.configured': VRF_CONFIG_NAMES, 'vrf_af.configured': AF_CONFIG_NAMES,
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
            or mode is not None and item.kind not in ('vrf_af.route_targets', 'vrf.configured', 'vrf_af.configured')):
        raise ValueError('VRF expectation disagrees with its claim kind')
    if not set(expected) <= allowed:
        raise ValueError('VRF expectation has undeclared fields')
    for name, value in sorted(expected.items()):
        if not CATEGORIES[item.category].attribute(name).domain(value):
            raise ValueError('VRF expectation has an invalid value')
        expectation = c.Equals(value)
        if name in ('rt_export', 'rt_import', *CONFIG_SETS):
            if mode not in ('exact', 'contains'):
                raise ValueError('route target comparison is missing')
            expectation = c.OrderedEquals(tuple(value)) if mode == 'exact' else c.OrderedSubsequence(tuple(value))
        read = 'platform.interfaces' if item.category == 'vrf_interface' else 'vrf.table'
        human_read = 'vrf.config' if item.kind in ('vrf.configured', 'vrf_af.configured') else read
        label = name.replace('_', ' ') if human_read == 'vrf.config' and len(name) >= 32 else name
        detail = f'{item.peer} {label} differs from the expressed value'
        if item.kind == 'vrf_af.active':
            detail = f'VRF {item.peer} address family is inactive; the module sends nothing for an address family without children'
        if name == 'cli_format':
            detail = 'A vrf definition claim is not satisfied by the old ip vrf CLI format'
        if item.category in ('vrf', 'vrf_af'):
            expectation = c.Conditional(((c.FieldIn('being_deleted', frozenset({True})), c.OneOf(frozenset())),
                                         (None, expectation)))
            detail += '; the subject must not be being deleted'
        if item.kind == 'vrf_interface.member':
            parent = c.Conditional(((c.FieldIn('parent_being_deleted', frozenset({True})), c.OneOf(frozenset())),
                                    (None, expectation)))
            expectation = c.Conditional(((c.FieldIn('vrf', frozenset({value})), parent), (None, expectation)))
            detail += '; the parent VRF must not be being deleted'
        result.append(c.Row(item.subject, name, expectation, c.Polarity.ASSERTED, 'point', 'point',
                            f'{human_read} / {label}', detail=detail,
                            missing_detail=f'{item.peer} is absent from {read}'))
    if not result:
        raise ValueError('VRF obligation has no expectations')
    return tuple(result)


def address_rows(item, expected, mode):
    if not expected or not set(expected) <= set(ADDRESS_ATTRIBUTES) or mode not in ('exact', 'contains'):
        raise ValueError('interface address expectation has missing or undeclared fields')
    result = []
    for name, value in sorted(expected.items()):
        if not INTERFACE_CATEGORY.attribute(name).domain(value):
            raise ValueError('interface address expectation has an invalid value')
        expectation = c.Equals(value)
        label = 'value'
        if name in ADDRESS_SETS:
            ordered = tuple(sorted(value))
            expectation = c.OrderedEquals(ordered) if mode == 'exact' else c.OrderedSubsequence(ordered)
            label = 'set'
        result.append(c.Row(item.subject, name, expectation, c.Polarity.ASSERTED, 'point', 'point',
                            f'interface address read / {name}', 'STATE_MISMATCH',
                            f'{item.peer} {name} differs from the expressed {label}',
                            missing_detail=f'{item.peer} is absent from the interface address read',
                            missing_code='STATE_MISMATCH'))
    return tuple(result)


def routed_rows(item, expected, mode):
    """A claimed member of a named VRF has a connected route in that VRF, once it settles.

    The parent must be readable and not deleting before any route can count.
    The decoder then sets the field for a member of the VRF by four rules, in order:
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
    unaddressed = expected.pop('unaddressed', 'unknown')
    if unaddressed not in ('unknown', 'holds'):
        raise ValueError('VRF expectation has an invalid unaddressed variant')
    if mode is not None or set(expected) != {'vrf'} or vrf == 'default' or not vrf_key(vrf):
        raise ValueError('VRF expectation disagrees with its claim kind')
    expectation = c.Conditional(((c.FieldIn('vrf', frozenset({vrf})), c.Equals(True)),))
    field = ROUTED_V2_FIELD if unaddressed == 'holds' else ROUTED_FIELD
    human_read = 'vrf.connected / connected route' + (', or no address to route' if unaddressed == 'holds' else '')
    return (c.Row(item.subject, field, expectation, c.Polarity.ASSERTED, 'stable', 'points',
                  human_read, 'CONVERGENCE_TIMEOUT',
                  f'{item.peer} is addressed but no connected route in VRF {vrf} names it yet',
                  missing_detail=f'{item.peer} is not configured on the device, so no connected route can name it',
                  missing_code='CONVERGENCE_TIMEOUT'),)


def configured_group(groups, kind, values, names, state):
    configured = {key: sorted(value) if key in CONFIG_SETS else value for key, value in values.items() if key in names}
    if configured:
        if any(key in CONFIG_SETS for key in configured):
            configured['comparison'] = 'exact' if state == 'replaced' else 'contains'
        groups.append((kind, configured))


def omega(intents):
    result = []
    for intent in intents:
        values = {a.attribute: a.value for a in intent.assertions}
        groups = []
        if intent.category == 'vrf':
            present = {'present': True, **{k: v for k, v in values.items() if k != 'present' and k not in VRF_CONFIG_NAMES and v is not None}}
            groups.append(('vrf.present', present))
            configured_group(groups, 'vrf.configured', values, VRF_CONFIG_NAMES, intent.state)
            if 'rd' in values and values['rd'] is None:
                groups.append(('vrf.rd_unset', {'rd': None}))
        elif intent.category == 'vrf_af':
            configured = {k: v for k, v in values.items() if k in AF_CONFIG_NAMES}
            comparison = ('exact' if 'exact' in values.get('configured_rt_comparison',
                          ('exact' if intent.state == 'replaced' else 'contains',)) else 'contains')
            if comparison == 'contains':
                for direction in ('export', 'import'):
                    name = 'configured_rt_' + direction
                    if name in configured:
                        values['rt_' + direction] = configured.pop(name)
            configured_group(groups, 'vrf_af.configured', configured, AF_CONFIG_NAMES,
                             'replaced' if comparison == 'exact' else 'merged')
            if 'active' in values:
                groups.append(('vrf_af.active', {'active': values['active']}))
            targets = {k: sorted(v) for k, v in values.items() if k.startswith('rt_')}
            if targets:
                groups.append(('vrf_af.route_targets', {**targets, 'comparison': 'contains'}))
            maps = {k: v for k, v in values.items() if k not in AF_CONFIG_NAMES and (k.endswith(('_map', '_limit')) or k == 'import_form')}
            if maps:
                groups.append(('vrf_af.maps', maps))
        else:
            if 'vrf' in values:
                member = {'vrf': values['vrf']}
                if values['vrf'] == 'default':
                    groups.append(('vrf_interface.in_default', member))
                else:
                    groups.append(('vrf_interface.member', member))
                    routed = {'vrf': values['vrf']}
                    if any(name in values for name in ADDRESS_ATTRIBUTES):
                        routed['unaddressed'] = 'holds'
                    groups.append((ROUTED, routed))
            addresses = {name: sorted(values[name]) if name in ADDRESS_SETS else values[name]
                         for name in ADDRESS_ATTRIBUTES if name in values}
            if addresses:
                groups.append((ADDRESS, {**addresses, 'comparison': 'exact' if intent.state == 'replaced' else 'contains'}))
        for kind, expected in groups:
            identity = repr((intent.device, intent.cell.dimensions, intent.peer, kind)).encode()
            item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind, intent.peer,
                              expected, cell=intent.cell, category=intent.category)
            result.append(replace(item, rows=rows_for(item)))
    return result


def _config_record(key, record, values, family, unreadable, gaps):
    names = VRF_CONFIG_NAMES if family is None else AF_CONFIG_NAMES
    domains = VRF_CONFIG_DOMAINS if family is None else AF_CONFIG_DOMAINS
    texts, terminal = {}, set()
    if 'vrf.config' not in values:
        return record, gaps, texts, terminal
    config = values['vrf.config']
    if set(config['vrfs']) - set(values['vrf.table']['vrfs']):
        raise ValueError('VRF configuration has no operational subject')
    block = config['vrfs'].get(key) if family is None else config['address_families'].get(key, {}).get(family)
    record = dict(record)
    if block is None:
        message = (f'no VRF definition block was printed for {key}; the old CLI format has none, '
                   'and the section filter may differ on this software')
        for name in names:
            gaps[name] = 'cell_not_readable'
            texts[name] = message
            terminal.add(name)
    else:
        for name in names:
            value = block.get(name)
            if name in AF_CONFIG_LEAVES and family is not None:
                value = block
                for segment in AF_CONFIG_LEAVES[name][0]:
                    value = value.get(segment) if isinstance(value, Mapping) else None
            if value is None:
                value = [] if name in CONFIG_SETS else False if domains[name] is boolean else None
            record[name] = value
    for part in unreadable.get('vrf.config', ()):
        if part.key in ('', key):
            for name in names if part.fields is None else names & part.fields:
                gaps[name] = part.reason
                terminal.add(name)
    for name in gaps:
        record.pop(name, None)
    return record, gaps, texts, terminal


def decode_vrf(device, values, cell, *, unreadable):
    records = []
    if 'vrf.config' in values and set(values['vrf.config']['vrfs']) - set(values['vrf.table']['vrfs']):
        raise ValueError('VRF configuration has no operational subject')
    for key, record in values['vrf.table']['vrfs'].items():
        if key == 'default':
            continue
        gaps = {'cli_format': 'cell_not_readable'} if record.get('cli_format') is None else {}
        record, gaps, texts, terminal = _config_record(key, record, values, None, unreadable, gaps)
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), VRF_FIELDS, record, frozenset(gaps), gaps,
                                    texts, terminal=frozenset(terminal)))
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
        record, gaps, texts, terminal = _config_record(key, record, values, family, unreadable, gaps)
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), AF_FIELDS, record, frozenset(gaps), gaps,
                                    texts, terminal=frozenset(terminal)))
    return c.FamilyFacts(tuple(records))


def decode_interface(device, values, cell, *, unreadable):
    """One record per interface the configuration or address read prints, in one shape.

    With connected instances sealed, every record also says whether a sealed connected
    route names it (routed_rows gives the rules for a member of a sealed VRF).
    """
    blocks = values.get('platform.interfaces', {})
    operational = values.get('vrf.ip_interface', values.get('vrf.interfaces', {}))
    six = values.get(ADDRESS6_READ)
    configured = values.get(LINK_LOCAL_READ)
    references = [reference for reference, read in values.reads.items() if read.read_id in CONNECTED_READS]
    tables = _connected_tables(values, unreadable, references) if references else None
    records = []
    for key in sorted(set(blocks) | set(operational) | set(six or {})):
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
                    for name in ({'protocol', 'ipv4', 'ipv4_secondary', 'has_ipv4'} if part.fields is None else part.fields):
                        reasons.setdefault(name, part.reason)
        if six is not None:
            record['has_ipv6'] = six.get(key, {}).get('has_ipv6', False)
            record.update({name: six.get(key, {}).get(name, default) for name, default in (
                ('ipv6_addresses', ()), ('ipv6_eui_prefixes', ()))})
            for part in unreadable.get(ADDRESS6_READ, ()):
                if part.key in ('', key):
                    for name in ('has_ipv6', 'ipv6_addresses', 'ipv6_eui_prefixes'):
                        if part.fields is None or name in part.fields:
                            reasons.setdefault(name, part.reason)
        if configured is not None:
            for part in unreadable.get(LINK_LOCAL_READ, ()):
                if part.key in ('', key) and (part.fields is None or 'ipv6_link_local' in part.fields):
                    reasons.setdefault('ipv6_link_local', part.reason)
            # The read prints every interface; one it omits has no configuration to read.
            if 'ipv6_link_local' in configured.get(key, {}):
                record['ipv6_link_local'] = configured[key]['ipv6_link_local']
            else:
                reasons.setdefault('ipv6_link_local', 'field_unreadable')
        for name in reasons:
            record.pop(name, None)
        parent = values.get('vrf.table', {}).get('vrfs', {}).get(record.get('vrf'), {})
        if isinstance(parent.get('being_deleted'), bool):
            record['parent_being_deleted'] = parent['being_deleted']
        else:
            reasons['parent_being_deleted'] = 'field_unreadable'
        for part in unreadable.get('vrf.table', ()):
            if part.key in ('', record.get('vrf')) and (part.fields is None or part.fields & {'being_deleted', 'state'}):
                reasons['parent_being_deleted'] = part.reason
        if 'parent_being_deleted' in reasons:
            record.pop('parent_being_deleted', None)
        texts, terminal = {}, set()
        if tables is not None:
            value, reason, text, final = _routed(key, record, reasons, tables)
            if reason is None:
                record[ROUTED_FIELD] = value
            else:
                reasons[ROUTED_FIELD] = reason
                texts.update({ROUTED_FIELD: text} if text else {})
                terminal.update({ROUTED_FIELD} if final else ())
            value, reason, text, final = _routed_v2(key, record, reasons, tables)
            if reason is None:
                record[ROUTED_V2_FIELD] = value
            else:
                reasons[ROUTED_V2_FIELD] = reason
                texts.update({ROUTED_V2_FIELD: text} if text else {})
                terminal.update({ROUTED_V2_FIELD} if final else ())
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

    Outside the sealed VRFs the field gives no route credit; the row's condition
    on configured vrf decides the claim, including a known membership mismatch.
    """
    entry = tables.get(record.get('vrf'))
    if entry is None:
        return False, None, None, False
    if 'parent_being_deleted' not in record:
        return None, reasons.get('parent_being_deleted', 'field_unreadable'), None, False
    if record['parent_being_deleted']:
        return False, None, None, False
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


def _routed_v2(key, record, reasons, tables):
    """Keep the V1 route and unreadable rules; relax only confirmed address absence."""
    result = _routed(key, record, reasons, tables)
    if result[2] is None:
        return result
    if 'has_ipv6' not in record:
        return (None, 'field_unreadable',
                ('converg does not read IPv6 addresses on this platform yet, so it cannot tell '
                 'an unaddressed member from one with only an IPv6 address'), True)
    if record.get('has_ipv4') is False and record.get('has_ipv6') is False:
        return True, None, None, False
    return result


def describe_vrf(cell):
    return 'VRFs on the device'


def describe_af(cell):
    dims = cell.to_dict()
    return (f"VRF address families in {dims['afi']} {dims['safi']}; "
            "effective route targets, including VRF-level targets the family inherits; "
            "the family's own route targets and configuration are read from the VRF definition")


def preserve_vrf(cell, count=None):
    suffix = ' '.join(value for _dimension, value in cell.dimensions) or 'the device'
    return f'VRFs outside intent must not start being deleted in {suffix}'


def preserve_af(cell, count=None):
    return f"VRF families outside intent in {cell.to_dict()['afi']} {cell.to_dict()['safi']}"


def preserve_interface(cell, count=None):
    # Compared only with a baseline; a named interface is compared when no obligation sets ipv4.
    return 'VRF interfaces outside intent; interfaces must keep their primary IPv4 address unless the play sets it'


CATEGORY = c.Category(
    'vrf', (), VRF_ATTRIBUTES, VRF_FIELDS,
    (*(c.ClaimKind(k, ('vrf.table',)) for k in ('vrf.present', 'vrf.rd_unset')),
     c.ClaimKind('vrf.configured', ('vrf.table', 'vrf.config'))),
    omega, rows_for, decode_vrf, describe_vrf, vrf_key,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, preserve_vrf, kept=('being_deleted',)), creatable=True)
AF_CATEGORY = c.Category(
    'vrf_af', ('afi', 'safi'), AF_ATTRIBUTES, AF_FIELDS,
    (*(c.ClaimKind(k, ('vrf.table',)) for k in ('vrf_af.active', 'vrf_af.route_targets', 'vrf_af.maps')),
     c.ClaimKind('vrf_af.configured', ('vrf.table', 'vrf.config'))),
    omega, rows_for, decode_af, describe_af, vrf_key,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, preserve_af))
INTERFACE_CATEGORY = c.Category(
    'vrf_interface', (), INTERFACE_ATTRIBUTES, INTERFACE_FIELDS,
    (*(c.ClaimKind(k, ('platform.interfaces',)) for k in MEMBERSHIP_KINDS),
     c.ClaimKind(ADDRESS, ('platform.interfaces',)),
     c.ClaimKind(ROUTED, ('platform.interfaces', *CONNECTED_READS), True)),
    omega, rows_for, decode_interface, lambda cell: 'VRF interface membership', interface_key,
    c.PreservationSpec(c.Health('protocol', c.Equals('up')), None, preserve_interface, kept=('ipv4',)))
AF = SimpleNamespace(CATEGORY=AF_CATEGORY)
INTERFACE = SimpleNamespace(CATEGORY=INTERFACE_CATEGORY)
CATEGORIES = {cat.name: cat for cat in (CATEGORY, AF_CATEGORY, INTERFACE_CATEGORY)}


def admissions(category, names, read):
    return tuple(c.Admission(name, name, 'The operational capture prints this field.',
                             'tests/unit/test_vrf_categories.py', f'{read} / {name}') for name in names)


def config_admissions(category, names=None):
    if names is None:
        names = (VRF_CONFIG_NAMES if category.name == 'vrf' else
                 (AF_CONFIG_NAMES - {'mdt', 'inter_as_hybrid', 'route_replicate'}) | {'configured_rt_comparison'})
    description = 'The VRF definition projection prints this field.'
    if category.name == 'vrf_af':
        description += (" Replaced compares the family's own route targets exactly when the task names targets; "
                        "an unnamed direction is compared with the empty set.")
    return tuple(c.Admission(name, 'configured_rt_export' if name == 'configured_rt_comparison' else name,
                             ('The write state selects the route-target comparison.'
                              if name == 'configured_rt_comparison' else description),
                             'tests/unit/test_vrf_config_claims.py', f'vrf.config / {name}')
                 for name in sorted(names))


# The catalogue prints this beside the vrf attribute, whose named-VRF claims derive routed.
ROUTED_CATALOGUE = (
    'a member of a named VRF also claims vrf_interface.routed: a connected route in the VRF names it. '
    'converg judges it for a member it can see an address for, or that a connected route in the VRF '
    'already names; an addressed member without a route is CONVERGENCE_TIMEOUT at the observation '
    'deadline; a member with no address converg can see is a terminal EVIDENCE_UNAVAILABLE that gives '
    "the reason and the fix, because IOS-XE and EOS both remove an interface's addresses when it joins "
    'a VRF; IPv6 addresses are read on IOS-XE only. '
    'When the play expresses an address slot, the routed claim also holds for a member confirmed '
    'to have no IPv4 or IPv6 address; the address claim still detects a removed expressed address. '
    'EOS cannot confirm that absence until its IPv6 address read is available, so this case remains '
    'terminal EVIDENCE_UNAVAILABLE on EOS')


# Address slots whose `replaced` form passed on a device. Only IOS-XE reads the IPv6 slots,
# and the lab runs of 2026-12-09 replaced an EUI-64 prefix, an explicit address and an
# explicit link-local address on c8000v 17.06.05 with cisco.ios 11.4.2.
REPLACED_CONFIRMED = {name: 'live replacement confirmed on IOS-XE 17.06.05 on 2026-12-09'
                      for name in ('ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes')}


def interface_admissions(reads):
    return (c.Admission('vrf', 'vrf', 'The operational capture prints this field.', 'tests/unit/test_vrf_categories.py',
                        f'platform.interfaces / vrf; {ROUTED_CATALOGUE}'),
            *(c.Admission(name, name, 'The interface address projection prints this slot.',
                          'tests/unit/test_vrf_address.py',
                          f'{read} / {name}; replaced checks omitted address slots as empty; '
                          f"{REPLACED_CONFIRMED.get(name, 'live replacement confirmation is pending')}")
              for name, read in reads.items()))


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


def _config_records(value, keys, label):
    if not isinstance(value, Mapping):
        raise ValueError(f'VRF configuration {label} must be a mapping')  # noqa: TRY004
    for key, record in value.items():
        if not vrf_key(key) or not isinstance(record, Mapping) or record.get('key') != key:
            raise ValueError(f'VRF configuration {label} has an invalid key or shape')
        if record.get('present') is not True or not set(record) - {'key', 'present'} <= set(keys):
            raise ValueError(f'VRF configuration {label} has undeclared or missing fields')
        for name, child in record.items():
            if name not in ('key', 'present') and not keys[name](child):
                raise ValueError(f'VRF configuration {label} has a value outside its grammar')


def validate_config(value):
    """The typed schema of the vrf.config read on both platforms; EOS has no families."""
    if not isinstance(value, Mapping) or set(value) != {'vrfs', 'address_families'}:
        raise ValueError('VRF configuration has an invalid shape')
    _config_records(value['vrfs'], VRF_CONFIG, 'record')
    if not isinstance(value['address_families'], Mapping):
        raise ValueError('VRF configuration families must be a mapping')  # noqa: TRY004
    names = {' '.join(cell.to_dict()[k] for k in ('afi', 'safi')) for cell in AF_CELLS}
    for key, families in value['address_families'].items():
        if key not in value['vrfs'] or not isinstance(families, Mapping):
            raise ValueError('VRF configuration family has no parent')
        if not set(families) <= names:
            raise ValueError('VRF configuration family is outside the admitted cells')
        for record in families.values():
            _config_records({key: record}, AF_CONFIG, 'family')


# Proof recipes: how an actual vrf row proves one contribution. Each matches the full
# subject, the row field, polarity asserted, a point read, and the being_deleted guard
# rows_for puts around every comparison. An obligation ID alone is never proof.
PROOF_RECIPE_VERSION = 'vrf.v1'
# The interface address recipes have their own version, so a vrf plan keeps its bytes.
PROOF_RECIPE_VERSIONS = {'vrf': PROOF_RECIPE_VERSION, 'vrf_af': 'vrf_af.v1', 'vrf_interface': 'vrf_interface.v1'}
PROOF_RECIPES = (
    *(Recipe(f'vrf.present.{name}', 'vrf', {'vrf.present'}, name, 'equals', 'being_deleted', value_none=False)
      for name in ('present', 'rd', 'description', 'vpn_id', 'cli_format')),
    Recipe('vrf.rd_unset.rd', 'vrf', {'vrf.rd_unset'}, 'rd', 'equals', 'being_deleted', value_none=True),
    *(Recipe(f'vrf.configured.{name}', 'vrf', {'vrf.configured'}, name, 'equals', 'being_deleted')
      for name in sorted(VRF_CONFIG_NAMES - set(CONFIG_SETS))),
    *(Recipe(f'vrf.configured.{name}.{form}', 'vrf', {'vrf.configured'}, name, form, 'being_deleted')
      for name in CONFIG_SETS for form in ('member', 'exact')),
    Recipe('vrf_af.active.active', 'vrf_af', {'vrf_af.active'}, 'active', 'equals', 'being_deleted'),
    *(Recipe(f'vrf_af.maps.{name}', 'vrf_af', {'vrf_af.maps'}, name, 'equals', 'being_deleted')
      for name in ('import_map', 'import_form', 'export_map')),
    *(Recipe(f'vrf_af.configured.{name}', 'vrf_af', {'vrf_af.configured'}, name, 'equals', 'being_deleted')
      for name in sorted(AF_CONFIG_NAMES - set(CONFIG_SETS))),
    *(Recipe(f'vrf_af.configured.{name}.{form}', 'vrf_af', {'vrf_af.configured'}, name, form, 'being_deleted')
      for name in CONFIG_SETS for form in ('member', 'exact')),
    *(Recipe(f'vrf_af.route_targets.{direction}', 'vrf_af', {'vrf_af.route_targets'},
             'configured_rt_' + direction, 'member', 'being_deleted', row_field='rt_' + direction)
      for direction in ('import', 'export')),
    *(Recipe(f'vrf_af.{kind}.{field}.comparison', 'vrf_af', {'vrf_af.' + kind},
             'configured_rt_comparison', 'comparison', 'being_deleted', row_field=field)
      for kind, fields in (('configured', CONFIG_SETS), ('route_targets', ('rt_import', 'rt_export')))
      for field in fields),
    Recipe('vrf_interface.member.vrf', 'vrf_interface', {'vrf_interface.member'}, 'vrf', 'equals', 'membership'),
    Recipe('vrf_interface.in_default.vrf', 'vrf_interface', {'vrf_interface.in_default'}, 'vrf', 'equals'),
    # Interface addresses: the address row of the same interface, never a membership row.
    # A scalar is proved by equality, a set member by a contains or exact row that holds it,
    # an exact set only by an exact row. A replaced write's platform default is proved by
    # equality to None for a scalar and by an exact row of the whole empty set for a set.
    *(Recipe(f'vrf_interface.address.{name}', 'vrf_interface', {ADDRESS}, name, 'equals', value_none=False)
      for name in ('ipv4', 'ipv6_link_local')),
    *(Recipe(f'vrf_interface.address.{name}.{form}', 'vrf_interface', {ADDRESS}, name, form)
      for name in ADDRESS_SETS for form in ('member', 'exact')),
    *(Recipe(f'vrf_interface.address.{name}.default', 'vrf_interface', {ADDRESS}, name, 'equals', polarity='default',
             value_none=True) for name in ('ipv4', 'ipv6_link_local')),
    *(Recipe(f'vrf_interface.address.{name}.default', 'vrf_interface', {ADDRESS}, name, 'exact', polarity='default')
      for name in ADDRESS_SETS),
)
