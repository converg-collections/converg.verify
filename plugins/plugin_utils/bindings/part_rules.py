# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed unreadable-reason declarations for each platform read.

Kept beside the bindings so parser implementations remain independent of stored
wire validation. Reads with no entry cannot emit a stored part.
"""
from types import MappingProxyType

from ansible_collections.converg.verify.plugins.plugin_utils.packs.interface_blocks import FIELDS

IOS = 'cisco.ios.ios'
EOS = 'arista.eos.eos'

# Sources: vrf_fields.UnknownInterfacePart/unknown_word and each VRF parser's
# unmodelled-family/export clauses; lag_fields.UnknownWord/uncertified_member;
# ospf_fields.Record and ios_ospf._Broken; eos_bgp.parse_summary; bgp.project_config.
# vrf_fields.config_part for vrf.config (ios_vrf.parse_config and eos_vrf.parse_config).
# ios_vrf.parse_ipv6_config for vrf.ipv6_config.
SHARED_FIELDS = MappingProxyType({
    (IOS, 'platform.interfaces'): FIELDS,
    (EOS, 'platform.interfaces'): FIELDS,
})

REASONS = MappingProxyType({
    (IOS, 'acl_attachment.slots'): frozenset({'unmodelled_kind', 'slot_disagreement'}),
    (IOS, 'platform.interfaces'): frozenset({'unmodelled_kind'}),
    (EOS, 'platform.interfaces'): frozenset({'unmodelled_kind'}),
    (IOS, 'bgp.summary'): frozenset(),
    (EOS, 'bgp.summary'): frozenset({'unknown_word', 'cell_not_readable'}),
    (EOS, 'bgp.activation'): frozenset({'cell_not_readable'}),
    (IOS, 'bgp.config'): frozenset({'unplaceable_line'}),
    (EOS, 'bgp.config'): frozenset({'unplaceable_line'}),
    (IOS, 'ospf.process'): frozenset({'unplaceable_line'}),
    (EOS, 'ospf.process'): frozenset(),
    (IOS, 'ospf.interface'): frozenset({'cell_not_readable', 'unknown_word', 'unplaceable_line'}),
    (IOS, 'ospf.neighbor'): frozenset({'cell_not_readable', 'unknown_word', 'unplaceable_line'}),
    (EOS, 'ospf.interface'): frozenset({'cell_not_readable', 'unknown_word'}),
    (EOS, 'ospf.neighbor'): frozenset({'cell_not_readable', 'unknown_word'}),
    (IOS, 'vrf.table'): frozenset({'uncertified_name', 'unmodelled_kind'}),
    (IOS, 'vrf.config'): frozenset({'unmodelled_kind'}),
    (IOS, 'vrf.interfaces'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'vrf.connected'): frozenset({'uncertified_name'}),
    (IOS, 'vrf.connected6'): frozenset({'uncertified_name'}),
    (IOS, 'vrf.ip_interface'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'vrf.ip_interface6'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'vrf.ipv6_config'): frozenset({'uncertified_name', 'unmodelled_kind'}),
    (EOS, 'vrf.table'): frozenset({'uncertified_name', 'unknown_word', 'unmodelled_kind'}),
    (EOS, 'vrf.config'): frozenset({'unmodelled_kind'}),
    (EOS, 'vrf.interfaces'): frozenset({'uncertified_name', 'unknown_word'}),
    (EOS, 'vrf.connected'): frozenset({'uncertified_name'}),
    (EOS, 'vrf.connected6'): frozenset({'uncertified_name'}),
    (IOS, 'lag.summary'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'lag.lacp_internal'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'lag.lacp_neighbor'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'lag.sys_id'): frozenset(),
    (IOS, 'lag.counters'): frozenset({'uncertified_name'}),
    (IOS, 'lag.bundle_members'): frozenset({'uncertified_name', 'unknown_word'}),
    (IOS, 'lag.member_resets'): frozenset(),
    (EOS, 'lag.summary'): frozenset({'uncertified_name', 'unknown_word'}),
    (EOS, 'lag.lacp_internal'): frozenset({'uncertified_name', 'unknown_word'}),
    (EOS, 'lag.lacp_neighbor'): frozenset({'uncertified_name', 'unknown_word'}),
    (EOS, 'lag.sys_id'): frozenset(),
    (EOS, 'lag.counters'): frozenset({'uncertified_name', 'unknown_word'}),
    **{(platform, read): frozenset({'unmodelled_kind', 'uncertified_name',
                                   'unplaceable_line', 'unknown_word', 'session_state'})
       for platform, reads in (
           (IOS, ('acl.list', 'acl.mac_list', 'acl.config')),
           (EOS, ('acl.list', 'acl_attachment.summary4', 'acl_attachment.summary6')))
       for read in reads},
})
