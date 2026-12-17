"""Check coverage when the installed cisco.ios release adds or removes options.

Each task runs through the capture callback, so its arguments are rebuilt and validated
by the installed vendor argument spec. On cisco.ios 11.4.2 the new options do not exist:
the module would reject the task, and converg withholds its arguments as a whole.
"""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from direct_execution import run_module
from test_capture_arguments import callback, make_result, records  # noqa: F401
from test_seal_logic import HOSTVARS
from test_vrf_coverage import installed_version

L3 = 'cisco.ios.ios_l3_interfaces'
BGP = 'cisco.ios.ios_bgp_global'
# Whether the installed cisco.ios argument spec accepts the new options.
ACCEPTS_NEW_LEAVES = {'11.4.2': False, '11.7.0': True, '11.7.1': True, '12.0.0': True}


def l3(state='merged', **leaves):
    return {'config': [{'name': 'Loopback101', 'ipv4': [{'address': '10.1.1.1/24'}],
                        'ipv6': [{'address': '2001:db8::1/64'}], **leaves}], 'state': state}


def bgp(neighbor=None, **config):
    peer = {'neighbor_address': '10.0.0.2', 'remote_as': '65002', **(neighbor or {})}
    return {'config': {'as_number': '65001', 'neighbors': [peer], **config}, 'state': 'merged'}


CASES = {
    'l3-tcp_adjust_mss': (L3, l3(), l3(tcp_adjust_mss=1360), 'no_reader_for_leaf'),
    'l3-ipv6_tcp_adjust_mss': (L3, l3(), l3(ipv6_tcp_adjust_mss=1340), 'no_reader_for_leaf'),
    'l3-both-replaced': (L3, l3('replaced'), l3('replaced', tcp_adjust_mss=1360, ipv6_tcp_adjust_mss=1340),
                         'no_reader_for_leaf'),
    'bgp-bmp_servers': (BGP, bgp(), bgp(bmp={'servers': [
        {'number': 1, 'activate': True, 'address': {'host': '10.9.9.9', 'port': 5000},
         'description': 'collector', 'failure_retry_delay': 30, 'flapping_delay': 60, 'initial_delay': 5,
         'set_ip_dscp': 10, 'stats_reporting_period': 300, 'update_source': 'Loopback0'}]}),
        'no_admission_for_leaf'),
    'bgp-neighbor-bmp_activate-servers': (BGP, bgp(), bgp({'bmp_activate': {'servers': [1, 2]}}),
                                          'no_admission_for_leaf'),
    'bgp-neighbor-local_as-asdot': (BGP, bgp(), bgp({'local_as': {'set': True, 'number': '501.65083'}}),
                                    'no_admission_for_leaf'),
}


def plan_for(callback, action, args):  # noqa: F811
    callback.v2_runner_on_ok(make_result(action, args))
    # Each plan holds one task; the same sequence keeps the two plans comparable.
    record = {**records()[-1], 'host': 'ios-01', 'sequence': 1}
    return record, planning.build_plan([record], HOSTVARS)


def without_coverage(plan):
    # The proof section lists every leaf, so proof_adds_only checks it on its own.
    return {key: value for key, value in plan.to_dict().items() if key not in ('coverage', 'proof')}


def proof_adds_only(base, plan, new_paths, reason):
    """The proof keeps each base leaf and resolution and adds one unclaimed leaf per new path."""
    if base.proof is None:
        assert plan.proof is None
        return
    before, after = base.proof, plan.proof
    # The source hashes the captured task records, which now hold the new leaf.
    changed = ('leaves', 'resolutions', 'source')
    assert ({key: value for key, value in after.items() if key not in changed}
            == {key: value for key, value in before.items() if key not in changed})
    label = {'disposition': 'unclaimed', 'reason': reason}
    for part, key in (('leaves', lambda item: item['id']), ('resolutions', lambda item: (item['sequence'], item['path']))):
        old = {key(item): item for item in before[part]}
        new = {key(item): item for item in after[part]}
        assert len(new) == len(after[part]) == len(before[part]) + len(new_paths), part
        assert all(new.get(name) == item for name, item in old.items()), part
        added = [item for name, item in new.items() if name not in old]
        assert sorted(item['path'] for item in added) == new_paths, part
        if part == 'leaves':
            assert all(item['label'] == label and 'requirement' not in item for item in added), added
        else:
            assert all({name: item[name] for name in label} == label for item in added), added


@pytest.mark.parametrize('case', CASES)
def test_new_leaf_is_named_and_other_intent_is_unchanged(callback, case):  # noqa: F811
    version = installed_version('ios')
    assert version in ACCEPTS_NEW_LEAVES, f'no expectation for cisco.ios {version}'
    action, base_args, leaf_args, reason = CASES[case]
    base_record, base = plan_for(callback, action, base_args)
    record, plan = plan_for(callback, action, leaf_args)
    assert base_record['args_available'] and base.obligations and not base.problems
    if not ACCEPTS_NEW_LEAVES[version]:
        assert not record['args_available'] and not plan.obligations
        assert [(item['path'], item['disposition'], item['reason']) for item in plan.coverage] == [
            (None, 'unclaimed', 'arguments_withheld')]
        return
    assert record['args_available'] and not record['fields'].get('invalid')
    assert without_coverage(plan) == without_coverage(base)
    added = [item for item in plan.coverage if item not in base.coverage]
    assert [item for item in plan.coverage if item not in added] == base.coverage
    new_paths = sorted(set(record['fields']['leaf_paths']) - set(base_record['fields']['leaf_paths']))
    assert new_paths and sorted(item['path'] for item in added) == new_paths
    assert all(item['disposition'] == 'unclaimed' and item['reason'] == reason for item in added), added
    proof_adds_only(base, plan, new_paths, reason)


@pytest.mark.parametrize('args', [
    bgp(bmp={'server': 1}),
    bgp(bmp={'server': 1, 'server_options': {'activate': True}}),
    bgp({'bmp_activate': {'server': 1}}),
], ids=['bmp-server', 'bmp-server-options', 'neighbor-bmp-server'])
def test_removed_bmp_options_cannot_claim_a_neighbor(callback, args):  # noqa: F811
    """cisco.ios 12 removed the singular BGP Monitoring Protocol server options."""
    version = installed_version('ios')
    assert version in ACCEPTS_NEW_LEAVES, f'no expectation for cisco.ios {version}'
    result = run_module(BGP, args, request_invocation=False)
    if version == '12.0.0':
        assert result['failed'] and 'server' in result['msg']
        record, plan = plan_for(callback, BGP, args)
        assert not record['args_available'] and not plan.obligations
        assert [(item['path'], item['disposition'], item['reason']) for item in plan.coverage] == [
            (None, 'unclaimed', 'arguments_withheld')]
        callback.v2_runner_on_failed(make_result(BGP, args, result), ignore_errors=True)
        failed = {**records()[-1], 'host': 'ios-01'}
        rejected = planning.build_plan([failed], HOSTVARS)
        assert not rejected.obligations
        assert [code for code, _ in rejected.problems] == ['AUTOMATION_FAILED']
        return
    assert not result.get('failed')
    record, plan = plan_for(callback, BGP, args)
    _, base = plan_for(callback, BGP, bgp())
    assert record['args_available'] and base.obligations
    assert without_coverage(plan) == without_coverage(base)
    added = [item for item in plan.coverage if item not in base.coverage]
    assert added and all(item['disposition'] == 'unclaimed' and item['reason'] == 'no_admission_for_leaf'
                         for item in added)


def test_integer_local_as_keeps_the_same_named_coverage_on_both_versions(callback):  # noqa: F811
    # cisco.ios 11.6.0 changed local_as.number from int to str; an integer still validates.
    _base_record, base = plan_for(callback, BGP, bgp())
    record, plan = plan_for(callback, BGP, bgp({'local_as': {'set': True, 'number': 65010}}))
    assert record['args_available'] and without_coverage(plan) == without_coverage(base)
    named = {item['path']: item['reason'] for item in plan.coverage if item not in base.coverage}
    assert named == {'config.neighbors[0].local_as.number': 'no_admission_for_leaf',
                     'config.neighbors[0].local_as.set': 'no_admission_for_leaf'}
    proof_adds_only(base, plan, sorted(named), 'no_admission_for_leaf')


def test_peer_group_declaration_is_named_and_the_plain_neighbor_keeps_its_claims(callback):  # noqa: F811
    version = installed_version('ios')
    assert version in ACCEPTS_NEW_LEAVES, f'no expectation for cisco.ios {version}'
    _base_record, base = plan_for(callback, BGP, bgp())
    args = bgp()
    args['config']['neighbors'].append({'neighbor_address': 'PG1', 'peer_group_declaration': True})
    record, plan = plan_for(callback, BGP, args)
    if not ACCEPTS_NEW_LEAVES[version]:
        assert not record['args_available'] and not plan.obligations
        assert [(item['path'], item['reason']) for item in plan.coverage] == [(None, 'arguments_withheld')]
        return
    # A peer group entry makes no claim. The neighbor beside it is verified as before.
    assert record['args_available'] and base.obligations
    assert without_coverage(plan) == without_coverage(base)
    added = [item for item in plan.coverage if item not in base.coverage]
    assert [item for item in plan.coverage if item not in added] == base.coverage
    assert sorted(item['path'] for item in added) == [
        'config.neighbors[1].neighbor_address', 'config.neighbors[1].peer_group_declaration']
    assert all(item['disposition'] == 'unclaimed' and item['reason'] == 'peer_group_entry' for item in added), added
    proof_adds_only(base, plan, sorted(item['path'] for item in added), 'peer_group_entry')
