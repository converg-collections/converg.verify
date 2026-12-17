"""Every resource argspec leaf has written coverage, including configuration gaps."""
import json
import re
import runpy
from copy import deepcopy
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    classify,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from test_seal_logic import HOSTVARS
from test_vrf_categories import NEW, af_args, global_args, task

INVENTORY = json.loads((NEW / 'leaf_inventory.json').read_text())
VENDOR = Path.home() / '.ansible/collections/ansible_collections'
COLLECTIONS = {'ios': ('cisco', 'ios'), 'eos': ('arista', 'eos')}


def installed_version(vendor):
    """Return the installed vendor collection version, or None when it cannot be read."""
    namespace, name = COLLECTIONS[vendor]
    try:
        manifest = json.loads((VENDOR / namespace / name / 'MANIFEST.json').read_text())
        return manifest['collection_info']['version']
    except (OSError, ValueError, KeyError, TypeError):
        return None


def inventory_rows(key, version):
    """Return the leaf rows measured for one vendor version, or None for an unmeasured one.

    The base list is the floor version. Each measured version names the leaves it adds.
    """
    measured = INVENTORY[key]['versions'].get(version)
    if measured is None:
        return None
    return INVENTORY[key]['leaves'] + measured['added']


def installed_rows(key):
    # An unmeasured version keeps the floor rows here; the inventory test fails for it.
    rows = inventory_rows(key, installed_version(key.split('/')[0]))
    return INVENTORY[key]['leaves'] if rows is None else rows


LEAVES = [(module, leaf) for module in INVENTORY for leaf in installed_rows(module)]


def spec_for(key):
    vendor, module = key.split('/')
    namespace = 'cisco' if vendor == 'ios' else 'arista'
    path = VENDOR / namespace / vendor / f'plugins/module_utils/network/{vendor}/argspec/{module}/{module}.py'
    return runpy.run_path(str(path))[module.capitalize() + 'Args'].argument_spec


def leaves(options, prefix=''):
    result = []
    for key, spec in options.items():
        path = prefix + key
        if spec.get('options'):
            result.extend(leaves(spec['options'], path + '/'))
        else:
            result.append(path)
    return result


@pytest.mark.parametrize('key', INVENTORY)
def test_inventory_matches_installed_resource_argspec(key):
    version = installed_version(key.split('/')[0])
    rows = inventory_rows(key, version)
    assert rows is not None, f'{key} has no leaf inventory for installed version {version}'
    config = spec_for(key)['config']
    assert sorted(leaves(config['options'])) == sorted(row[0] for row in rows)
    assert len(rows) == INVENTORY[key]['versions'][version]['count']
    assert len(INVENTORY[key]['leaves']) == INVENTORY[key]['count']


@pytest.mark.parametrize('key', INVENTORY)
def test_each_measured_version_lists_distinct_leaves(key):
    versions = INVENTORY[key]['versions']
    assert any(not item['added'] and item['count'] == INVENTORY[key]['count'] for item in versions.values())
    for version, item in versions.items():
        paths = [row[0] for row in inventory_rows(key, version)]
        assert len(paths) == len(set(paths)) == item['count'], (key, version)


def test_ios_l3_interfaces_versions_differ_by_the_two_mss_leaves():
    rows = INVENTORY['ios/l3_interfaces']['versions']
    assert set(rows) == {'11.4.2', '11.7.0', '11.7.1', '12.0.0'}
    assert rows['12.0.0'] == rows['11.7.1'] == rows['11.7.0']
    assert rows['11.4.2']['added'] == []
    assert rows['11.7.0']['added'] == [['tcp_adjust_mss', 'int', [], None, None],
                                       ['ipv6_tcp_adjust_mss', 'int', [], None, None]]


def merge(left, right):
    if isinstance(left, dict) and isinstance(right, dict):
        return {key: merge(left[key], right[key]) if key in left and key in right else deepcopy(left.get(key, right.get(key)))
                for key in left.keys() | right.keys()}
    if isinstance(left, list) and isinstance(right, list) and left and right and isinstance(left[0], dict) and isinstance(right[0], dict):
        return [merge(left[0], right[0])]
    return deepcopy(right)


def argument(options, parts, value):
    name, *rest = parts
    spec = options[name]
    child = argument(spec['options'], rest, value) if rest else value
    if spec.get('type') == 'list':
        child = [child]
    return {name: child}


def sample(leaf, module):
    path, kind, choices, _default, _removed = leaf
    name = path.split('/')[-1]
    if choices:
        return choices[0]
    if kind == 'bool':
        return False
    if kind == 'int':
        return 1000
    if name == 'name':
        return 'Loopback101' if module in ('vrf_interfaces', 'l3_interfaces') else 'CV_A'
    if module == 'l3_interfaces' and name == 'address':
        return '2001:db8::1/64' if path.startswith('ipv6/') else '10.1.1.1/24'
    if name == 'vrf_name':
        return 'CV_A'
    if name == 'rd':
        return '65001:101'
    if 'route_target/' in path:
        return '65001:101'
    if path.endswith('vpn/id'):
        return '1:1'
    return 'CV_MAP'


# This oracle follows the captured forms and the installed module's rendered commands.
# It is independent of the adapter's claim list and certification switch.
AF_OPERATIONAL = {'name', 'address_families/afi', 'address_families/safi',
                  'address_families/export/map', 'address_families/import_config/map',
                  'address_families/route_target/export', 'address_families/route_target/import_config',
                  'address_families/route_target/exports/rt_value', 'address_families/route_target/imports/rt_value'}
AF_TEMPLATE = {
    'inter_as_hybrid/csc/next_hop', 'inter_as_hybrid/next_hop',
    'mdt/auto_discovery/ingress_replication/inter_as/mdt_hello_enable',
    'mdt/auto_discovery/ingress_replication/mdt_hello_enable', 'mdt/auto_discovery/mldp',
    'mdt/auto_discovery/pim/inter_as/mdt_hello_enable',
    'mdt/auto_discovery/pim/inter_as/pim_tlv_announce/mdt_hello_enable',
    'mdt/auto_discovery/pim/mdt_hello_enable', 'mdt/auto_discovery/pim/pim_tlv_announce/mdt_hello_enable',
    'mdt/auto_discovery/receiver_site', 'mdt/data/ingress_replication/immediate_switch',
    'mdt/data/list/access_list_name', 'mdt/data/threshold', 'mdt/data/mpls/mldp', 'mdt/direct',
    'mdt/log_reuse', 'mdt/mode/gre', 'mdt/overlay/bgp/shared_tree_prune_delay',
    'mdt/overlay/bgp/source_tree_prune_delay', 'mdt/overlay/use_bgp/set',
    'mdt/partitioned/ingress_replication', 'mdt/partitioned/mldp/p2mp', 'mdt/strict_rpf/interface',
    'protection/local_prefixes', 'route_replicate/recursion_policy/destination',
}


def expected_leaf(key, path):
    if key.endswith('/l3_interfaces'):
        claimed = {'name', 'ipv4/address', 'ipv4/secondary'}
        if key.startswith('ios/'):
            claimed |= {'ipv6/address', 'ipv6/eui', 'ipv6/link_local'}
        return None if path in claimed else 'no_reader_for_leaf'
    if key == 'ios/vrf_address_family':
        if path in AF_OPERATIONAL:
            return None
        return 'uncertified_read' if path.removeprefix('address_families/') in AF_TEMPLATE else 'no_admission_for_leaf'
    if key == 'ios/vrf_global':
        if path in {'vrfs/name', 'vrfs/rd', 'vrfs/description', 'vrfs/vpn/id', 'vrfs/route_target/exports'}:
            return None
        if path in {'vrfs/vnet/tag', 'vrfs/ipv4/multicast/multitopology', 'vrfs/ipv6/multicast/multitopology',
                    'vrfs/route_target/imports'}:
            return 'uncertified_read'
        return 'no_admission_for_leaf'
    return None


@pytest.mark.parametrize('key,leaf', LEAVES, ids=[key + '/' + row[0] for key, row in LEAVES])
def test_every_written_leaf_is_accounted_for(key, leaf):
    vendor, module = key.split('/')
    base = (af_args() if module == 'vrf_address_family' else
            {'config': [{'name': 'Loopback101', 'ipv4': [{'address': '10.1.1.1/24'}],
                         'ipv6': [{'address': '2001:db8::1/64'}]}], 'state': 'merged'} if module == 'l3_interfaces' else
            {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_A'}], 'state': 'merged'} if module == 'vrf_interfaces' else
            global_args(vendor))
    if module == 'vrf_address_family' and '/ipv4/multicast/' in leaf[0]:
        base['config'][0]['address_families'][0]['safi'] = 'multicast'
    spec = spec_for(key)
    addition = argument(spec, ['config', *leaf[0].split('/')], sample(leaf, module))
    args = merge(base, addition)
    record = task(vendor, module, args)
    adapter = adapters.for_action(record['action'])
    fields = record['fields']
    path_parts = leaf[0].split('/')
    paths = [p for p in fields['leaf_paths'] if re.sub(r'\[\d+\]', '', p).removeprefix('config.').split('.') == path_parts]
    assert len(paths) == 1, (leaf, fields)
    classified = classify.classify(CapturedTask(**record), {vendor + '-01': adapter.platform})
    coverage = classify.coverage_for(CapturedTask(**record), classified)
    found = [c for c in coverage if c['path'] == paths[0]]
    assert len(found) == 1
    expected = expected_leaf(key, leaf[0])
    assert found[0]['disposition'] == ('verified' if expected is None else 'unclaimed'), (leaf, found, classified)
    assert found[0]['reason'] == expected, (leaf, found, classified)
    if module == 'l3_interfaces':
        assert adapter.unclaimed_read == 'platform.interfaces'



@pytest.mark.parametrize('vendor,module', [('ios', 'vrf_global'), ('ios', 'vrf_address_family'),
                                          ('ios', 'vrf_interfaces'), ('eos', 'vrf_global')])
@pytest.mark.parametrize('state', ['rendered', 'parsed', 'gathered', 'overridden', 'deleted', 'purged'])
def test_unadmitted_states_are_named(vendor, module, state):
    args = global_args(vendor)
    if module == 'vrf_address_family':
        args = af_args()
    elif module == 'vrf_interfaces':
        args = {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_A'}]}
    args['state'] = state
    plan = planning.build_plan([task(vendor, module, args)], HOSTVARS)
    assert not plan.obligations
    assert plan.coverage[0]['reason'] == 'unsupported_state'


@pytest.mark.parametrize('action', ['cisco.ios.ios_vrf', 'arista.eos.eos_vrf'])
def test_legacy_reconstruction_and_written_paths(action):
    adapter = adapters.for_action(action)
    raw = {'name': 'CV_A', 'rd': '65001:101', 'interfaces': ['lo101'], 'state': 'present'}
    validated = adapting.task_module_arguments(adapter, raw)
    assert validated is not None
    fields = adapter.extract(validated, written=adapting.written_paths(adapter, raw))
    assert set(fields['leaf_paths']) == {'name', 'rd', 'interfaces[0]', 'state'}
    assert any(e['key'] == 'Loopback101' for e in fields['entries'])


def test_stitching_is_not_claimed_as_an_ordinary_target():
    record = task('ios', 'vrf_address_family', af_args(route_target={'exports': [{'rt_value': '65001:101', 'stitching': True}]}))
    plan = planning.build_plan([record], HOSTVARS)
    assert {item.kind for item in plan.obligations} == {'vrf_af.active'}
    leaves = [item for item in plan.coverage if item['path'] and '.route_target.' in item['path']]
    assert len(leaves) == 2 and all(item['reason'] == 'uncertified_read' for item in leaves)


def test_ios_legacy_raw_non_mapping_is_withheld():
    plan = planning.build_plan([task('ios', 'vrf', {'vrfs': ['CV_A'], 'state': 'present'})], HOSTVARS)
    assert not plan.obligations
    assert plan.coverage[0]['disposition'] == 'unclaimed'


def test_import_slot_conflict_is_withheld_and_export_slots_are_independent():
    args = af_args(import_config={'map': 'A', 'ipv4': {'unicast': {'map': 'B'}}})
    plan = planning.build_plan([task('ios', 'vrf_address_family', args)], HOSTVARS)
    assert next(item for item in plan.obligations if item.kind == 'vrf_af.maps').expected == {'import_map': 'A', 'import_form': 'plain'}
    assert next(item for item in plan.coverage if item['path'] and '.ipv4.' in item['path'])['reason'] == 'no_admission_for_leaf'
    args = af_args(export={'map': 'A', 'ipv4': {'unicast': {'map': 'B'}}})
    plan = planning.build_plan([task('ios', 'vrf_address_family', args)], HOSTVARS)
    maps = next(item for item in plan.obligations if item.kind == 'vrf_af.maps')
    assert maps.expected == {'export_map': 'A'}
    assert f.vrf_key('CV_A')


def legacy_spec(vendor):
    """Read only the literal spec-building statements in the installed legacy main."""
    import ast
    from copy import deepcopy

    namespace = 'cisco' if vendor == 'ios' else 'arista'
    path = VENDOR / namespace / vendor / f'plugins/modules/{vendor}_vrf.py'
    tree = ast.parse(path.read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    nodes = []
    for node in function.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'module' for target in node.targets):
            break
        nodes.append(node)

    def remove_default_spec(spec):
        for option in spec.values():
            option.pop('default', None)

    namespace = {'deepcopy': deepcopy, 'remove_default_spec': remove_default_spec}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)  # noqa: S102
    return namespace['argument_spec']


LEGACY_LEAVES = [(vendor, path) for vendor in ('ios', 'eos') for path in leaves(legacy_spec(vendor))]


@pytest.mark.parametrize('vendor,path', LEGACY_LEAVES, ids=[vendor + '/' + path for vendor, path in LEGACY_LEAVES])
def test_every_legacy_argspec_leaf_has_written_coverage(vendor, path):
    spec = legacy_spec(vendor)
    definition = spec
    for part in path.split('/'):
        option = definition[part]
        definition = option.get('options', {})
    kind = option.get('type', 'str')
    value = (False if kind == 'bool' else 1 if kind == 'int' else
             'present' if path.endswith('state') else '65001:101' if path.endswith('rd') or 'route_' in path else
             'Loopback101' if path.endswith('interfaces') else 'ipv4' if path.endswith('afi') else 'CV_A')
    args = merge({'name': 'CV_A', 'rd': '65001:101', 'state': 'present'}, argument(spec, path.split('/'), value))
    if path.startswith('aggregate/'):
        args.pop('name', None)
        args['aggregate'][0].setdefault('name', 'CV_A')
    if path == 'vrfs':
        args.pop('name', None)
    record = task(vendor, 'vrf', args)
    adapter = adapters.for_action(record['action'])
    classified = classify.classify(CapturedTask(**record), {vendor + '-01': adapter.platform})
    coverage = classify.coverage_for(CapturedTask(**record), classified)
    target = [item for item in coverage if item['path'] and re.sub(r'\[\d+\]', '', item['path']).replace('.', '/') == path]
    assert len(target) == 1, (path, args, coverage)
    assert target[0]['disposition'] in ('verified', 'unclaimed')
    normalized = re.sub(r'\[\d+\]', '[]', target[0]['path'])
    if vendor == 'ios' and path == 'interfaces':
        assert target[0]['disposition'] == 'unclaimed' and target[0]['reason'] == 'no_reader_for_mode'
    elif normalized in adapter.claimed_fields:
        assert target[0]['disposition'] == 'verified', (path, classified)
    else:
        assert target[0]['disposition'] == 'unclaimed' and target[0]['reason']


@pytest.mark.parametrize('vendor,collection', [('ios', 'vrfs'), ('eos', 'aggregate')])
def test_legacy_aggregate_inherits_common_rd_and_interfaces(vendor, collection):
    adapter = adapters.for_action(f'{"cisco" if vendor == "ios" else "arista"}.{vendor}.{vendor}_vrf')
    raw = {collection: [{'name': 'CV_A'}, {'name': 'CV_B', 'rd': '65001:102'}],
           'rd': '65001:101', 'interfaces': ['lo101'], 'state': 'present'}
    validated = adapting.task_module_arguments(adapter, raw)
    fields = adapter.extract(validated, written=adapting.written_paths(adapter, raw))
    parents = [item for item in fields['entries'] if item['category'] == 'vrf']
    assert [item['values']['rd'] for item in parents] == ['65001:101', '65001:102']
    members = [item for item in fields['entries'] if item['category'] == 'vrf_interface']
    assert len(members) == 2 and all(item['key'] == 'Loopback101' for item in members)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_legacy_associated_interfaces_claim_each_listed_member(vendor):
    record = task(vendor, 'vrf', {'name': 'CV_A', 'associated_interfaces': ['lo101'], 'state': 'present'})
    plan = planning.build_plan([record], HOSTVARS)
    members = [item for item in plan.obligations if item.kind == 'vrf_interface.member']
    assert len(members) == 1 and members[0].peer == 'Loopback101' and members[0].expected == {'vrf': 'CV_A'}
    routed = [item for item in plan.obligations if item.kind == 'vrf_interface.routed']
    assert [(item.peer, dict(item.expected)) for item in routed] == [('Loopback101', {'vrf': 'CV_A'})]
    leaf = next(item for item in plan.coverage if item['path'] == 'associated_interfaces[0]')
    assert leaf['disposition'] == 'verified'



def test_missing_target_gap_names_only_its_written_entry():
    args = {'config': [{'name': 'lo101'}, {'name': 'lo102', 'vrf_name': 'CV_B'}], 'state': 'merged'}
    plan = planning.build_plan([task('ios', 'vrf_interfaces', args)], HOSTVARS)
    assert [(item.kind, item.peer) for item in plan.obligations] == [
        ('vrf_interface.member', 'Loopback102'), ('vrf_interface.routed', 'Loopback102')]
    by_path = {item['path']: item for item in plan.coverage}
    assert by_path['config[0].name']['disposition'] == 'unclaimed'
    assert by_path['config[0].name']['reason'] == 'no_admission_for_leaf'
    assert by_path['config[1].name']['disposition'] == 'verified'
    assert by_path['config[1].vrf_name']['disposition'] == 'verified'
