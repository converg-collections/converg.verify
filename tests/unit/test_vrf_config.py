# SPDX-License-Identifier: GPL-3.0-or-later
"""The vrf.config read keeps a typed projection of VRF definition blocks and never a configuration line."""
import hashlib
import json
import secrets
import string
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import baseline as baseline_action
from ansible_collections.converg.verify.plugins.plugin_utils import baseline, bindings, spool
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf, ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.acl_fields import (
    remark_digest,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_vrf_categories import (  # noqa: F401
    captures,
    clean_spool,
    global_args,
    run_actions,
    task,
)

FIXTURES = Path(__file__).parent / 'fixtures'
OLD = FIXTURES / 'vrf-captures-2026-09-28'
CONFIG = FIXTURES / 'vrf_config'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
PARSE = {IOS: ios_vrf.parse_config, EOS: eos_vrf.parse_config}
COMMAND = {IOS: 'show running-config | section ^vrf definition', EOS: 'show running-config section ^vrf instance'}
LI5 = 'LI5__ios__007__LI5-c-01-show-running-config-vrf-cv-a.txt'
LI6 = 'LI6__ios__003__LI6-01-show-running-config-vrf-cv-a.txt'
LI8_0 = 'LI8-0__ios__008__ios_vrf_address_family-replaced-CV_A-iread-06-show-running-config-vrf.txt'
LI8_1 = 'LI8-1__ios__008__ios_vrf_global-merged-both-rt-iread-06-show-running-config-vrf.txt'
LE2 = 'LE2__eos__062__LE2-04-show-running-config-section-vrf.txt'
LI8_0_TABLE = 'LI8-0__ios__004__ios_vrf_address_family-replaced-CV_A-iread-02-show-vrf-detail.txt'
LE2_TABLE = 'LE2__eos__059__LE2-01-show-vrf-json.txt'
CAPTURE_DIGEST = remark_digest('converg vrf lane')
MGMT = remark_digest('Containerlab management VRF (DO NOT DELETE)')


def record(key, **values):
    paths = json.loads((FIXTURES / 'vrf-captures-2026-10-07/leaf_inventory.json').read_text())['ios/vrf_address_family']['leaves']
    structured = {path.replace('/', '_'): path.split('/') for full, *_rest in paths
                  if (path := full.removeprefix('address_families/')).startswith(('mdt/', 'inter_as_hybrid/'))}
    for flat, path in structured.items():
        if flat in values:
            value = values.pop(flat)
            parent = values
            for key_part in path[:-1]:
                parent = parent.setdefault(key_part, {})
            parent[path[-1]] = value
    replicas = {}
    source_vrf = values.pop('route_replicate_from_config_vrf_name', None)
    for field in list(values):
        if field.startswith('route_replicate_from_config_'):
            suffix = field.removeprefix('route_replicate_from_config_')
            source = source_vrf if suffix.startswith('vrf_') else None
            protocol, leaf = suffix.removeprefix('vrf_').removeprefix('unicast_').split('_', 1)
            replica = replicas.setdefault(source, {'vrf': source, 'unicast': {}})
            replica['unicast'].setdefault(protocol, {})[leaf] = values.pop(field)
    if replicas:
        values['route_replicate'] = sorted(replicas.values(), key=lambda item: item['vrf'] or '')
    return {'key': key, 'present': True, **values}


CV_A_FAMILIES = {'ipv4 unicast': record('CV_A', configured_rt_export=['65001:101'], configured_rt_import=['65001:102'],
                                        import_config_ipv4_unicast_map='CV_MAP2'),
                 'ipv6 unicast': record('CV_A')}
FOUR = {
    'vrfs': {'CV_A': record('CV_A', rd='65001:101', description_digest=CAPTURE_DIGEST, configured_rt_export=['65000:1']),
             'CV_B': record('CV_B', rd='65001:102'), 'CV_C': record('CV_C', rd='65001:103'),
             'clab-mgmt': record('clab-mgmt', description_digest=MGMT)},
    'address_families': {
        'CV_A': {'ipv4 unicast': record('CV_A', import_config_ipv4_unicast_map='CV_MAP2'), 'ipv6 unicast': record('CV_A')},
        'CV_B': {'ipv4 unicast': record('CV_B')},
        'CV_C': {'ipv4 unicast': record('CV_C'), 'ipv6 unicast': record('CV_C')},
        'clab-mgmt': {'ipv4 unicast': record('clab-mgmt'), 'ipv6 unicast': record('clab-mgmt')}}}
PROJECTIONS = {
    (IOS, LI5): {'vrfs': {'CV_A': record('CV_A', rd='65001:101', description_digest=CAPTURE_DIGEST)},
                 'address_families': {'CV_A': CV_A_FAMILIES}},
    (IOS, LI6): {'vrfs': {'CV_A': record('CV_A', rd='65001:101', description_digest=CAPTURE_DIGEST, configured_rt_export=['65000:1'])},
                 'address_families': {'CV_A': CV_A_FAMILIES}},
    # The replaced run left CV_A's IPv4 family with no route target of its own.
    (IOS, LI8_0): FOUR,
    # The module sent no line for `both`; the configuration is unchanged.
    (IOS, LI8_1): FOUR,
    (EOS, LE2): {'vrfs': {'CV_A': record('CV_A', description_digest=CAPTURE_DIGEST)}, 'address_families': {}},
}


def text(name):
    return (OLD / name).read_text()


def part(key, block, line, platform=IOS):
    return c.Unreadable(key, vrf.VRF_CONFIG_NAMES if platform == EOS else f.CONFIG_PART_FIELDS, 'unmodelled_kind',
                        f'a VRF definition line this parser does not model, block {block} line {line}',
                        'a capture that prints the line, added to the grammar')


@pytest.mark.parametrize(('platform', 'name'), PROJECTIONS, ids=[name.split('__')[0] for _platform, name in PROJECTIONS])
def test_each_capture_projects_to_the_typed_value(platform, name):
    parsed = PARSE[platform](text(name))
    assert not isinstance(parsed, c.ParseResult)
    assert parsed == PROJECTIONS[platform, name]
    vrf.validate_config(parsed)
    assert bindings.read_for(platform, 'vrf.config', c.Cell()).parse(text(name)).value == parsed


def test_description_is_stored_as_its_digest_only():
    parsed = ios_vrf.parse_config(text(LI8_0))
    assert parsed['vrfs']['clab-mgmt']['description_digest'] == remark_digest('Containerlab management VRF (DO NOT DELETE)')
    assert vrf.CONFIG_SETS == ('configured_rt_export', 'configured_rt_import',
                               'configured_rt_export_stitching', 'configured_rt_import_stitching')
    stored = json.dumps(parsed)
    assert 'converg vrf lane' not in stored and 'Containerlab' not in stored


def test_foreign_blocks_are_dropped_unread():
    # The wide form prints the member interfaces and the routes of the VRF; none is stored.
    parsed = ios_vrf.parse_config(text(LI8_0))
    stored = json.dumps(parsed)
    for printed in ('Loopback101', 'GigabitEthernet1', '10.201.1.1', '2001:DB8', '0.0.0.0', 'negotiation', 'mop'):
        assert printed not in stored
    eos = json.dumps(eos_vrf.parse_config(text(LE2)))
    assert 'Loopback101' not in eos and 'routing' not in eos


def test_both_framings_parse_to_one_value():
    wide = text(LI6)
    narrow = '\n'.join(line for line in wide.splitlines()
                       if not line.startswith(('Building configuration', 'Current configuration')))
    narrow = narrow.split('interface Loopback101')[0]
    assert 'Building' not in narrow and 'interface' not in narrow
    assert ios_vrf.parse_config(narrow) == ios_vrf.parse_config(wide)
    # The headerless `section` framing of another block kind: nothing of it is a VRF.
    assert ios_vrf.parse_config((FIXTURES / 'ios_acl_config_pi8b.txt').read_text()) == {
        'vrfs': {}, 'address_families': {}}
    assert eos_vrf.parse_config('vrf instance CV_A\n   description converg vrf lane\n') == PROJECTIONS[EOS, LE2]


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_no_block_is_an_empty_complete_read(platform):
    assert PARSE[platform]('') == {'vrfs': {}, 'address_families': {}}
    assert PARSE[platform]('!\nend\n') == {'vrfs': {}, 'address_families': {}}


# Every line form of the cisco.ios rendering templates, one block each, as the template
# fact parsers read them back.
IOS_VRF_FORMS = [
    (' description some text here', {'description_digest': remark_digest('some text here')}),
    (' rd 1.10:100', {'rd': '65546:100'}),
    (' vpn id 1a:2b', {'vpn_id': '1a:2b'}),
    (' vnet tag 10', {'vnet_tag': 10}),
    (' ipv4 multicast multitopology', {'ipv4_multicast_multitopology': True}),
    (' ipv6 multicast multitopology', {'ipv6_multicast_multitopology': True}),
    (' route-target export 65000:1', {'configured_rt_export': ['65000:1']}),
    (' route-target import 192.0.2.1:7', {'configured_rt_import': ['192.0.2.1:7']}),
    (' route-target both 65000:3', {'configured_rt_export': ['65000:3'], 'configured_rt_import': ['65000:3']}),
    (' route-target export 65000:4 stitching', {'configured_rt_export_stitching': ['65000:4']}),
    (' route-target import 65000:5 stitching', {'configured_rt_import_stitching': ['65000:5']}),
]
IOS_AF_FORMS = [
    ('  route-target export 65000:1', {'configured_rt_export': ['65000:1']}),
    ('  route-target import 65000:2', {'configured_rt_import': ['65000:2']}),
    ('  route-target import 65000:2 stitching', {'configured_rt_import_stitching': ['65000:2']}),
    ('  route-target both 65000:3 stitching', {'configured_rt_export_stitching': ['65000:3'],
                                               'configured_rt_import_stitching': ['65000:3']}),
    ('  bgp next-hop Loopback0', {'bgp_next_hop_loopback': 0}),
    ('  export map EXP', {'export_map': 'EXP'}),
    ('  import map IMP', {'import_map': 'IMP'}),
    ('  export ipv4 unicast 100 map EXP allow-evpn', {'export_ipv4_unicast_prefix': 100, 'export_ipv4_unicast_map': 'EXP',
                                                      'export_ipv4_unicast_allow_evpn': True}),
    ('  export ipv4 unicast 100 map EXP', {'export_ipv4_unicast_prefix': 100, 'export_ipv4_unicast_map': 'EXP'}),
    ('  export ipv4 multicast 5 map EXP', {'export_ipv4_multicast_prefix': 5, 'export_ipv4_multicast_map': 'EXP'}),
    ('  import ipv4 unicast map CV_MAP2', {'import_config_ipv4_unicast_map': 'CV_MAP2'}),
    ('  import ipv4 unicast 1000 map IMP allow-evpn', {
        'import_config_ipv4_unicast_limit': 1000, 'import_config_ipv4_unicast_map': 'IMP',
        'import_config_ipv4_unicast_allow_evpn': True}),
    ('  import ipv4 multicast 7 map IMP', {'import_config_ipv4_multicast_prefix': 7,
                                           'import_config_ipv4_multicast_map': 'IMP'}),
    ('  inter-as-hybrid csc next-hop 10.9.9.1', {'inter_as_hybrid_csc_next_hop': '10.9.9.1'}),
    ('  inter-as-hybrid next-hop 10.9.9.2', {'inter_as_hybrid_next_hop': '10.9.9.2'}),
    ('  mdt auto-discovery ingress-replication inter-as mdt-hello-enable',
     {'mdt_auto_discovery_ingress_replication_inter_as_mdt_hello_enable': True}),
    ('  mdt auto-discovery ingress-replication mdt-hello-enable',
     {'mdt_auto_discovery_ingress_replication_mdt_hello_enable': True}),
    ('  mdt auto-discovery mldp', {'mdt_auto_discovery_mldp': True}),
    ('  mdt auto-discovery pim inter-as mdt-hello-enable', {'mdt_auto_discovery_pim_inter_as_mdt_hello_enable': True}),
    ('  mdt auto-discovery pim inter-as pim-tlv-announce mdt-hello-enable',
     {'mdt_auto_discovery_pim_inter_as_pim_tlv_announce_mdt_hello_enable': True}),
    ('  mdt auto-discovery pim mdt-hello-enable', {'mdt_auto_discovery_pim_mdt_hello_enable': True}),
    ('  mdt auto-discovery pim pim-tlv-announce mdt-hello-enable',
     {'mdt_auto_discovery_pim_pim_tlv_announce_mdt_hello_enable': True}),
    ('  mdt auto-discovery receiver-site', {'mdt_auto_discovery_receiver_site': True}),
    ('  mdt data ingress-replication 4', {'mdt_data_ingress_replication_number': 4}),
    ('  mdt data ingress-replication immediate-switch', {'mdt_data_ingress_replication_immediate_switch': True}),
    ('  mdt data ingress-replication 4 immediate-switch', {'mdt_data_ingress_replication_number': 4,
                                                           'mdt_data_ingress_replication_immediate_switch': True}),
    ('  mdt data list 10', {'mdt_data_list_access_list_number': 10}),
    ('  mdt data list MDT_LIST', {'mdt_data_list_access_list_name': 'MDT_LIST'}),
    ('  mdt data threshold 7', {'mdt_data_threshold': 7}),
    ('  mdt data mpls mldp 3', {'mdt_data_mpls_mldp': 3}),
    ('  mdt default ingress-replication', {'mdt_default_ingress_replication': True}),
    ('  mdt direct', {'mdt_direct': True}),
    ('  mdt log-reuse', {'mdt_log_reuse': True}),
    ('  mdt mode gre', {'mdt_mode_gre': True}),
    ('  mdt mtu 1400', {'mdt_mtu': 1400}),
    ('  mdt overlay bgp shared-tree-prune-delay 5', {'mdt_overlay_bgp_shared_tree_prune_delay': 5}),
    ('  mdt overlay bgp source-tree-prune-delay 6', {'mdt_overlay_bgp_source_tree_prune_delay': 6}),
    ('  mdt overlay use-bgp', {'mdt_overlay_use_bgp_set': True}),
    ('  mdt overlay use-bgp spt-only', {'mdt_overlay_use_bgp_spt_only': True}),
    ('  mdt partitioned ingress-replication', {'mdt_partitioned_ingress_replication': True}),
    ('  mdt partitioned mldp p2mp', {'mdt_partitioned_mldp_p2mp': True}),
    ('  mdt strict-rpf interface', {'mdt_strict_rpf_interface': True}),
    ('  protection local-prefixes', {'protection_local_prefixes': True}),
    ('  route-replicate recursion-policy destination', {'route_replicate_recursion_policy_destination': True}),
]
# route-replicate from [vrf NAME] unicast PROTOCOL [ARGUMENT] route-map NAME, every protocol.
REPLICATE = {'all': None, 'connected': None, 'mobile': None, 'odr': None, 'rip': None, 'static': None,
             'bgp': ('as_number', '65000', 65000), 'eigrp': ('as_number', '10', 10),
             'isis': ('iso_tag', 'CORE', 'CORE'), 'ospf': ('process_id', '2', 2)}
for source, words, extra in (('unicast', 'unicast', {}),
                             ('vrf_unicast', 'vrf CV_B unicast', {'route_replicate_from_config_vrf_name': 'CV_B'})):
    for protocol, argument in REPLICATE.items():
        key = f'route_replicate_from_config_{source}_{protocol}'
        printed = f' {argument[1]}' if argument else ''
        IOS_AF_FORMS.append((f'  route-replicate from {words} {protocol}{printed} route-map RR', {
            **extra, f'{key}_route_map': 'RR', **({f'{key}_{argument[0]}': argument[2]} if argument else {})}))


@pytest.mark.parametrize(('line', 'values'), IOS_VRF_FORMS, ids=[line.strip() for line, _values in IOS_VRF_FORMS])
def test_every_vrf_line_form_is_modelled(line, values):
    parsed = ios_vrf.parse_config(f'vrf definition CV_X\n{line}\n')
    assert parsed == {'vrfs': {'CV_X': record('CV_X', **values)}, 'address_families': {'CV_X': {}}}
    vrf.validate_config(parsed)


@pytest.mark.parametrize(('line', 'values'), IOS_AF_FORMS, ids=[line.strip() for line, _values in IOS_AF_FORMS])
@pytest.mark.parametrize('family', ['ipv4', 'ipv4 unicast', 'ipv6 multicast'])
def test_every_family_line_form_is_modelled(family, line, values):
    parsed = ios_vrf.parse_config(f'vrf definition CV_X\n !\n address-family {family}\n{line}\n exit-address-family\n!\n')
    key = family if ' ' in family else f'{family} unicast'
    assert parsed == {'vrfs': {'CV_X': record('CV_X')}, 'address_families': {'CV_X': {key: record('CV_X', **values)}}}
    vrf.validate_config(parsed)


def test_every_af_key_of_the_schema_has_a_modelled_form():
    produced = {key for _line, values in IOS_AF_FORMS for key in record('CV_X', **values)} - {'key', 'present'}
    assert produced == set(vrf.AF_CONFIG)
    produced = {key for _line, values in IOS_VRF_FORMS for key in values}
    assert produced == set(vrf.VRF_CONFIG)


def test_lines_add_up_within_one_block():
    raw = ('vrf definition CV_X\n route-target export 65000:2\n route-target export 65000:1\n'
           ' route-target both 65000:3\n !\n address-family ipv4\n'
           '  route-replicate from vrf CV_B unicast all route-map RR\n'
           '  route-replicate from vrf CV_B unicast static route-map RS\n exit-address-family\n')
    parsed = ios_vrf.parse_config(raw)
    assert parsed['vrfs']['CV_X'] == record('CV_X', configured_rt_export=['65000:1', '65000:2', '65000:3'],
                                            configured_rt_import=['65000:3'])
    assert parsed['address_families']['CV_X']['ipv4 unicast'] == record(
        'CV_X', route_replicate_from_config_vrf_name='CV_B',
        route_replicate_from_config_vrf_unicast_all_route_map='RR',
        route_replicate_from_config_vrf_unicast_static_route_map='RS')


MARKER = 'markerzebraquartz'
# (raw, the line of the part): a line the grammar does not model, a value outside its
# grammar or a second line for one slot is a part on the VRF and stores nothing.
IOS_PARTS = [
    (f'vrf definition CV_X\n {MARKER}\n', 2),
    (f'vrf definition CV_X\n maximum routes 100 {MARKER}\n', 2),
    (f'vrf definition CV_X\n rd {MARKER}\n', 2),
    (f'vrf definition CV_X\n vpn id {MARKER}:1\n', 2),
    (f'vrf definition CV_X\n vnet tag {MARKER}\n', 2),
    ('vrf definition CV_X\n vnet tag 99999999999\n', 2),
    (f'vrf definition CV_X\n route-target export 65000:{MARKER}\n', 2),
    ('vrf definition CV_X\n route-target export 1:99999999999\n', 2),
    ('vrf definition CV_X\n route-target export 65000:1\n route-target export 65000:1\n', 3),
    (f'vrf definition CV_X\n description first\n description {MARKER}\n', 3),
    ('vrf definition CV_X\n rd 65000:1\n rd 65000:2\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  {MARKER}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  import map {MARKER}|x\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  import map {"x" * 64}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  inter-as-hybrid next-hop {MARKER}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  mdt data list 10{MARKER}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  route-replicate from unicast bgp route-map {MARKER}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  route-replicate from unicast all 1 route-map {MARKER}\n exit-address-family\n', 3),
    (f'vrf definition CV_X\n address-family ipv4\n  route-replicate from unicast odd route-map {MARKER}\n exit-address-family\n', 3),
    ('vrf definition CV_X\n address-family ipv4\n  mdt mtu 1400\n  mdt mtu 1500\n exit-address-family\n', 4),
    (f'vrf definition CV_X\n  {MARKER} two spaces outside a family\n', 2),
    (f'vrf definition CV_X\n   {MARKER} three spaces\n', 2),
    (f'vrf definition CV_X\n address-family ipv4\n description {MARKER}\n exit-address-family\n', 3),
    ('vrf definition CV_X\n exit-address-family\n', 2),
    ('vrf definition CV_X\n address-family ipv4\n address-family ipv6\n exit-address-family\n', 3),
    ('vrf definition CV_X\n address-family ipv4\n  mdt direct\n', 3),
]


@pytest.mark.parametrize(('raw', 'line'), IOS_PARTS)
def test_unplaced_ios_line_is_a_part_with_numbers_only(raw, line):
    parsed = ios_vrf.parse_config(raw)
    assert isinstance(parsed, c.ParseResult)
    assert parsed.unreadable == (part('CV_X', 1, line),)
    assert MARKER not in json.dumps(parsed.value) and MARKER not in repr(parsed.unreadable)
    vrf.validate_config(parsed.value)


@pytest.mark.parametrize(('raw', 'line'), [
    (f'vrf instance CV_X\n   {MARKER}\n', 2),
    (f'vrf instance CV_X\n   rd {MARKER}\n', 2),
    (f'vrf instance CV_X\n   vpn id {MARKER}\n', 2),
    (f'vrf instance CV_X\n   description one\n   description {MARKER}\n', 3),
    (f'vrf instance CV_X\n description {MARKER}\n', 2),
])
def test_unplaced_eos_line_is_a_part_with_numbers_only(raw, line):
    parsed = eos_vrf.parse_config(raw)
    assert isinstance(parsed, c.ParseResult)
    assert parsed.unreadable == (part('CV_X', 1, line, EOS),)
    assert MARKER not in json.dumps(parsed.value) and MARKER not in repr(parsed.unreadable)


@pytest.mark.parametrize(('platform', 'raw', 'message'), [
    (IOS, f'{MARKER}\n', 'line 1 is outside any VRF definition block'),
    (EOS, f'vrf instance CV_A\n{MARKER}\n', 'line 2 is outside any VRF definition block'),
    (IOS, f' {MARKER} indented before any block\n', 'line 1 is outside any VRF definition block'),
    (IOS, f'vrf definition CV_A\n!\n {MARKER}\n', 'line 3 is outside any VRF definition block'),
    (EOS, f'   {MARKER}\nvrf instance CV_A\n', 'line 1 is outside any VRF definition block'),
    (IOS, 'vrf definition CV_A\n!\nvrf definition CV_A\n', 'VRF definition block 2 repeats block 1'),
    (EOS, 'vrf instance CV_A\nvrf instance CV_B\nvrf instance CV_A\n', 'VRF definition block 3 repeats block 1'),
    (IOS, f'vrf definition {MARKER} extra\n', 'line 1 opens VRF definition block 1 with a name this parser cannot read'),
    (IOS, 'vrf definition\n', 'line 1 opens VRF definition block 1 with a name this parser cannot read'),
    (EOS, f'vrf instance {MARKER} extra\n', 'line 1 opens VRF definition block 1 with a name this parser cannot read'),
    (IOS, 'vrf definition CV_A\n address-family ipv4\n exit-address-family\n address-family ipv4 unicast\n',
     'VRF definition block 1 repeats an address family at line 4'),
    (IOS, None, 'line 0, block 0: the output is not text'),
])
def test_refused_read_names_numbers_only(platform, raw, message):
    with pytest.raises(PackError) as caught:
        PARSE[platform](raw)
    assert str(caught.value) == f"{'converg.verify.ios' if platform == IOS else 'converg.verify.eos'} vrf.config: {message}"
    assert MARKER not in str(caught.value)
    assert caught.value.__context__ is None or caught.value.__suppress_context__


def test_error_and_part_text_pass_the_evidence_message_rule():
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    artifact._safe_message(part('CV_X', 12, 345).text, 'part')
    artifact._safe_message(f.CONFIG_CLOSES, 'closes')


# The typed schema: one declared key set, each value through its grammar.
VALID = {'vrfs': {'CV_A': record('CV_A', rd='65001:101', description_digest=CAPTURE_DIGEST, configured_rt_export=['65000:1'],
                                 vnet_tag=10, ipv4_multicast_multitopology=True)},
         'address_families': {'CV_A': {'ipv4 unicast': record('CV_A', configured_rt_import=['65000:2'],
                                                              bgp_next_hop_loopback=0, mdt_direct=True)}}}


def damaged(path, value):
    data = json.loads(json.dumps(VALID))
    target = data
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return data


@pytest.mark.parametrize('value', [
    damaged(('vrfs', 'CV_A', 'raw'), 'vrf definition CV_A'),
    damaged(('vrfs', 'CV_A', 'description'), 'converg vrf lane'),
    damaged(('vrfs', 'CV_A', 'description_digest'), 'converg vrf lane'),
    damaged(('vrfs', 'CV_A', 'vnet_tag'), '10'),
    damaged(('vrfs', 'CV_A', 'vnet_tag'), True),
    damaged(('vrfs', 'CV_A', 'vnet_tag'), -1),
    damaged(('vrfs', 'CV_A', 'ipv4_multicast_multitopology'), False),
    damaged(('vrfs', 'CV_A', 'rd'), 'RD:1'),
    damaged(('vrfs', 'CV_A', 'configured_rt_export'), ['RT:65000:1']),
    damaged(('vrfs', 'CV_A', 'configured_rt_export'), ['65000:2', '65000:1']),
    damaged(('vrfs', 'CV_A', 'configured_rt_export'), ['65000:1', '65000:1']),
    damaged(('vrfs', 'CV_A', 'configured_rt_export'), '65000:1'),
    damaged(('vrfs', 'CV_A', 'key'), 'CV_B'),
    damaged(('vrfs', 'CV_A', 'present'), False),
    damaged(('vrfs', 'CV_A', 'present'), KeyError),
    damaged(('vrfs', 'bad name'), record('bad name')),
    damaged(('address_families', 'CV_A', 'ipv4 flowspec'), record('CV_A')),
    damaged(('address_families', 'CV_Z'), {}),
    damaged(('address_families', 'CV_A', 'ipv4 unicast', 'secret'), 'text'),
    damaged(('address_families', 'CV_A', 'ipv4 unicast', 'import_map'), 'two words'),
    damaged(('address_families', 'CV_A', 'ipv4 unicast', 'inter_as_hybrid_next_hop'), '10.0.0.01'),
    damaged(('address_families', 'CV_A', 'ipv4 unicast', 'key'), 'CV_B'),
    damaged(('address_families',), []),
    damaged(('raw',), 'vrf definition CV_A'),
])
def test_configuration_schema_refuses_raw_or_mistyped_values(value):
    with pytest.raises(ValueError, match='VRF configuration'):
        vrf.validate_config(value)


def test_configuration_schema_accepts_the_typed_value():
    vrf.validate_config(VALID)
    for platform in (IOS, EOS):
        read = bindings.read_for(platform, 'vrf.config', c.Cell())
        assert read.schema is vrf.validate_config and read.enumerates and read.command == COMMAND[platform]


def test_structured_fields_preserve_distinct_sources():
    raw = ('vrf definition CV_X\n address-family ipv4\n'
           '  inter-as-hybrid csc next-hop 10.9.9.1\n  mdt data threshold 7\n'
           '  route-replicate from vrf CV_C unicast all route-map RC\n'
           '  route-replicate from vrf CV_B unicast all route-map RB\n exit-address-family\n')
    parsed = ios_vrf.parse_config(raw)
    family = parsed['address_families']['CV_X']['ipv4 unicast']
    assert family == record('CV_X', inter_as_hybrid={'csc': {'next_hop': '10.9.9.1'}},
                            mdt={'data': {'threshold': 7}}, route_replicate=[
                                {'vrf': 'CV_B', 'unicast': {'all': {'route_map': 'RB'}}},
                                {'vrf': 'CV_C', 'unicast': {'all': {'route_map': 'RC'}}}])
    vrf.validate_config(parsed)
    for field, invalid in [('mdt', {'raw': MARKER}), ('inter_as_hybrid', {'next_hop': MARKER}),
                           ('route_replicate', [{'vrf': 'CV_B', 'unicast': {'all': {'password': MARKER}}}])]:
        original = family[field]
        family[field] = invalid
        with pytest.raises(ValueError, match='VRF configuration'):
            vrf.validate_config(parsed)
        family[field] = original


def test_planted_fixture_hashes_match_their_provenance():
    manifest = json.loads((CONFIG / 'provenance.json').read_text())
    assert sorted(entry['fixture'] for entry in manifest) == sorted(
        path.name for path in CONFIG.iterdir() if path.suffix == '.txt')
    for entry in manifest:
        assert entry['synthetic'] is True
        assert hashlib.sha256((CONFIG / entry['fixture']).read_bytes()).hexdigest() == entry['fixture_sha256']
        assert hashlib.sha256((FIXTURES / entry['source']).read_bytes()).hexdigest() == entry['source_sha256']


# A1: every place a captured configuration could carry a secret.
PLANTED = ['PLANTED1', 'PLANTED2', 'PLANTED3', 'PLANTED4', 'PLANTED5', 'r7Qz2Kp9Lx4W']


def planted(platform):
    """The planted fixture with one more random 12-character token on an unknown line."""
    token = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))
    if platform == IOS:
        raw = (CONFIG / 'ios_planted.txt').read_text().replace(' rd 65001:102\n', f' rd 65001:102\n future-option {token}\n')
    else:
        raw = (CONFIG / 'eos_planted.txt').read_text().replace('   vpn id', f'   future-option {token}\n   vpn id')
    assert token in raw
    return raw, [*PLANTED, token]


# Where each platform's planted parts fall: (VRF, block, line) in the planted text.
PLANTED_PARTS = {IOS: (('CV_B', 2, 26), ('CV_B', 2, 27), ('CV_B', 2, 28)), EOS: (('CV_A', 1, 3), ('CV_A', 1, 4), ('CV_A', 1, 5))}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_planted_secrets_never_reach_the_projection(platform):
    raw, tokens = planted(platform)
    parsed = bindings.read_for(platform, 'vrf.config', c.Cell()).parse(raw)
    vrf.validate_config(parsed.value)
    stored = json.dumps(parsed.value) + repr(parsed.unreadable)
    assert all(token not in stored for token in tokens)
    assert parsed.value['vrfs']['CV_A']['description_digest'] == remark_digest('PLANTED3')
    assert parsed.unreadable == tuple(part(*where, platform=platform) for where in PLANTED_PARTS[platform])



@pytest.mark.parametrize('platform', [IOS, EOS])
def test_planted_secrets_through_observe_publish_enforce(monkeypatch, tmp_path, capsys, platform):
    raw, tokens = planted(platform)
    vendor = 'ios' if platform == IOS else 'eos'
    replies = captures(vendor)
    if platform == IOS:
        replies['show vrf detail'] = text(LI8_0_TABLE)
    else:
        replies['show vrf | json'] = text(LE2_TABLE)
    replies[COMMAND[platform]] = raw
    sent = []

    class Replies(dict):
        def __getitem__(self, command):
            sent.append(command)
            return super().__getitem__(command)

    plan, fragment, result, published = run_actions(
        monkeypatch, tmp_path, task(vendor, 'vrf_global', global_args(vendor, 'CV_A',
            **({'route_target': {'exports': ['65000:1']}} if platform == IOS else {'description': 'expected description'}))),
        Replies(replies))
    # Every EOS planted line sits in CV_A's block, so its claim is UNKNOWN; CV_A on IOS has none.
    assert COMMAND[platform] in sent
    assert result.status == ('PASS' if platform == IOS else 'FAIL'), result.summary
    assert platform == IOS or result.codes == ['EVIDENCE_UNAVAILABLE']
    captured = capsys.readouterr()
    surfaces = [json.dumps(plan.to_dict()), json.dumps(fragment), result.summary, str(result), str(published),
                captured.out, captured.err]
    surfaces += [path.read_bytes().decode(errors='replace') for path in tmp_path.rglob('*') if path.is_file()]
    for token in tokens:
        assert all(token not in surface for surface in surfaces), 'configuration text escaped the parser'
    observed = next(item for item in fragment['observations']
                    if any(read.read == item['read'] and read.read_id == 'vrf.config' for read in plan.reads))
    assert observed['error'] is None
    value = observed['rounds'][0]['value']
    assert value['vrfs']['CV_A']['description_digest'] == remark_digest('PLANTED3')
    assert [entry['key'] for entry in observed['rounds'][0]['parts']] == [key for key, _block, _line in PLANTED_PARTS[platform]]


@pytest.fixture
def spooled():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_planted_secrets_never_reach_the_baseline_document(monkeypatch, tmp_path, spooled, platform):
    raw, tokens = planted(platform)
    vendor = 'ios' if platform == IOS else 'eos'
    replies = captures(vendor)
    replies[COMMAND[platform]] = raw
    commands = []

    def reader(socket, command, timeout):
        commands.append(command)
        if command in replies:
            return replies[command]
        raise RuntimeError('fixture read unavailable')

    run = spool.open_run(base_dir=tmp_path / 'spool')
    monkeypatch.setattr(ActionBase, 'run', lambda *args, **kwargs: {})
    monkeypatch.setattr(baseline_action, '_read', reader)
    plugin = object.__new__(baseline_action.ActionModule)
    device = f'{vendor}-01'
    plugin._task = SimpleNamespace(args={}, delegate_to=device)
    plugin._connection = SimpleNamespace(socket_path='fake')
    result = plugin.run(task_vars={'hostvars': {device: {'ansible_network_os': platform}}})
    # The five IOS cell declarations send the command once.
    assert commands.count(COMMAND[platform]) == 1
    document = spool.read_document(run, baseline.document_name(device))
    surfaces = [json.dumps(result, default=str), json.dumps(document)]
    surfaces += [path.read_bytes().decode(errors='replace') for path in tmp_path.rglob('*') if path.is_file()]
    for token in tokens:
        assert all(token not in surface for surface in surfaces), 'configuration text reached the baseline'
    observed = next(item for item in document['observations']
                    if any(read['read'] == item['read'] and read['read_id'] == 'vrf.config' for read in document['reads']))
    assert observed['error'] is None
    assert observed['rounds'][0]['value']['vrfs']['CV_A']['description_digest'] == remark_digest('PLANTED3')
    baseline.inspect(document)


@pytest.mark.parametrize('header', ['Building configuration...', 'Current configuration : 7 bytes', 'end'])
@pytest.mark.parametrize('platform', [IOS, EOS])
def test_headers_do_not_open_a_foreign_block(platform, header):
    with pytest.raises(PackError) as error:
        PARSE[platform](header + '\n stray ' + MARKER + '\n')
    assert 'line 2 is outside any VRF definition block' in str(error.value)
    assert MARKER not in str(error.value)
