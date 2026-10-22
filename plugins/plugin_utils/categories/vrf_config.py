# SPDX-License-Identifier: GPL-3.0-or-later
"""Value grammars for the VRF configuration projection, below the vendor bindings."""
import re
from collections.abc import Mapping
from ipaddress import IPv4Address


def name(value):
    return isinstance(value, str) and value.isprintable() and re.fullmatch(r"[^\s|\"'{}]{1,63}", value) is not None


def number(value):
    return type(value) is int and 0 <= value <= 0xFFFFFFFF  # pylint: disable=unidiomatic-typecheck


def flag(value):
    return value is True


def ipv4(value):
    try:
        return isinstance(value, str) and str(IPv4Address(value)) == value
    except ValueError:
        return False


def extended(value):
    if not isinstance(value, str) or value.count(':') != 1:
        return False
    admin, assigned = value.split(':')
    if re.fullmatch(r'0|[1-9][0-9]{0,9}', assigned) is None:
        return False
    if ipv4(admin):
        return int(assigned) <= 65535
    if re.fullmatch(r'0|[1-9][0-9]{0,9}', admin) is None:
        return False
    return int(admin) <= 0xFFFFFFFF and int(assigned) <= (65535 if int(admin) > 65535 else 0xFFFFFFFF)


def vpn_id(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9A-Fa-f]{1,6}:[0-9A-Fa-f]{1,8}', value) is not None


def is_description_digest(value):
    # The grouped format of acl_fields.remark_digest, without a dependency on bindings.
    return isinstance(value, str) and re.fullmatch(r'sha256:[0-9a-f]{16}(?::[0-9a-f]{16}){3}', value) is not None


GRAMMARS = {'config_name': name, 'config_ipv4': ipv4, 'config_target': extended,
            'config_rd': extended, 'config_vpn_id': vpn_id}


def mapping(value, schema):
    return (isinstance(value, Mapping) and set(value) <= set(schema)
            and all(mapping(child, schema[key]) if isinstance(schema[key], dict) else schema[key](child)
                    for key, child in value.items()))


def inter_as_hybrid(value):
    return mapping(value, {'csc': {'next_hop': ipv4}, 'next_hop': ipv4})


MDT_PATHS = {
    'auto_discovery/ingress_replication/inter_as/mdt_hello_enable': flag,
    'auto_discovery/ingress_replication/mdt_hello_enable': flag,
    'auto_discovery/mldp': flag,
    'auto_discovery/pim/inter_as/mdt_hello_enable': flag,
    'auto_discovery/pim/inter_as/pim_tlv_announce/mdt_hello_enable': flag,
    'auto_discovery/pim/mdt_hello_enable': flag,
    'auto_discovery/pim/pim_tlv_announce/mdt_hello_enable': flag,
    'auto_discovery/receiver_site': flag,
    'data/ingress_replication/number': number,
    'data/ingress_replication/immediate_switch': flag,
    'data/list/access_list_number': number,
    'data/list/access_list_name': name,
    'data/threshold': number,
    'data/mpls/mldp': number,
    'default/ingress_replication': flag,
    'direct': flag,
    'log_reuse': flag,
    'mode/gre': flag,
    'mtu': number,
    'overlay/bgp/shared_tree_prune_delay': number,
    'overlay/bgp/source_tree_prune_delay': number,
    'overlay/use_bgp/set': flag,
    'overlay/use_bgp/spt_only': flag,
    'partitioned/ingress_replication': flag,
    'partitioned/mldp/p2mp': flag,
    'strict_rpf/interface': flag,
}


def nested_paths(paths):
    schema = {}
    for path, domain in paths.items():
        parent = schema
        keys = path.split('/')
        for key in keys[:-1]:
            parent = parent.setdefault(key, {})
        parent[keys[-1]] = domain
    return schema


MDT_SCHEMA = nested_paths(MDT_PATHS)


def mdt(value):
    return mapping(value, MDT_SCHEMA)


REPLICATE_PROTOCOLS = ('all', 'connected', 'mobile', 'odr', 'rip', 'static', 'bgp', 'eigrp', 'isis', 'ospf')
REPLICATE_SCHEMA = {protocol: {'route_map': name} for protocol in REPLICATE_PROTOCOLS}
for _protocol, _argument, _domain in (('bgp', 'as_number', number), ('eigrp', 'as_number', number),
                                      ('isis', 'iso_tag', name), ('ospf', 'process_id', number)):
    REPLICATE_SCHEMA[_protocol][_argument] = _domain


def route_replicate(value):
    if not isinstance(value, (tuple, list)):
        return False
    sources = []
    for entry in value:
        if not isinstance(entry, Mapping) or set(entry) != {'vrf', 'unicast'}:
            return False
        if entry['vrf'] is not None and not name(entry['vrf']):
            return False
        if not mapping(entry['unicast'], REPLICATE_SCHEMA):
            return False
        sources.append(entry['vrf'] or '')
    return sources == sorted(set(sources))


def structured(record):
    """Nest typed per-leaf parser values before they leave the parser."""
    result = dict(record)
    paths = {f'mdt_{path.replace("/", "_")}': ('mdt', *path.split('/')) for path in MDT_PATHS}
    paths.update({'inter_as_hybrid_csc_next_hop': ('inter_as_hybrid', 'csc', 'next_hop'),
                  'inter_as_hybrid_next_hop': ('inter_as_hybrid', 'next_hop')})
    for flat, path in paths.items():
        if flat not in result:
            continue
        value = result.pop(flat)
        parent = result
        for key in path[:-1]:
            parent = parent.setdefault(key, {})
        parent[path[-1]] = value
    return result
