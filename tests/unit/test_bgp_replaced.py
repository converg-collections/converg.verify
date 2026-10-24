"""replaced on bgp_global: every neighbor the run does not name is absent from the configuration."""
import json
from dataclasses import replace
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    classify,
    deciding,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from support.ledger import anchor_run
from test_bgp_config import planted
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock

FIXTURES = Path(__file__).parent / 'fixtures'
CONFIG = FIXTURES / 'bgp_config'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
HOSTVARS = {'ios-01': {'ansible_network_os': IOS}, 'eos-01': {'ansible_network_os': EOS}, 'localhost': {}}
GLOBAL = {IOS: 'cisco.ios.ios_bgp_global', EOS: 'arista.eos.eos_bgp_global'}
POLICY = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=4, required_samples=1)
CVAF = c.Cell.from_dict({'vrf': 'CVAF', 'afi': 'ipv4', 'safi': 'unicast'})


def global_task(platform, as_number, neighbors=(), *, state='replaced', vrfs=None, sequence=1):
    key = 'neighbors' if platform == IOS else 'neighbor'
    config = {'as_number': as_number, key: [dict(item) for item in neighbors]}
    if vrfs is not None:
        config['vrfs'] = [{'vrf': name, key: [dict(item) for item in items]} for name, items in vrfs.items()]
    args = {'config': config, 'state': state}
    return {'sequence': sequence, 'action': GLOBAL[platform], 'host': 'ios-01' if platform == IOS else 'eos-01',
            'args_available': True, 'arg_keys': sorted(args),
            'fields': adapters.for_action(GLOBAL[platform]).extract(args)}


def af_task(peer, afi, *, sequence=1):
    args = {'config': {'as_number': '65002', 'address_family': [
        {'afi': afi, 'neighbor': [{'peer': peer, 'activate': True}]}]}, 'state': 'merged'}
    action_name = 'arista.eos.eos_bgp_address_family'
    return {'sequence': sequence, 'action': action_name, 'host': 'eos-01', 'args_available': True,
            'arg_keys': sorted(args), 'fields': adapters.for_action(action_name).extract(args)}


def peer(address, remote_as, **extra):
    return {'neighbor_address': address, 'remote_as': str(remote_as), **extra}


def plan_for(*tasks):
    plan = planning.build_plan(list(tasks), HOSTVARS, sampling_policy=POLICY, preservation_enabled=False)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'bgp-replaced', 0
    return plan


def observe(plan, captures):
    """Observe each device of the plan from captures keyed by command."""
    fragments, observations = [], []
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    for device in plan.devices:
        platform = plan.packs[device]

        def reader(command, timeout):
            if command == 'show clock | json':
                return (FIXTURES / 'eos_clock_silent.json').read_text()
            return captures[command]

        clock = Clock()
        observed, _ = observing.observe_device(
            device, packs.for_platform(platform), [item.to_dict() for item in plan.obligations if item.device == device],
            reader, reads=[read for read in plan.reads if read.device == device], policy=plan.sampling_policy,
            started_at=0, now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-21T00:00:00Z')
        observations.extend(observed)
        fragments.append({'device': device, 'plan_digest': sealed['digest'],
                          'observations': [item.to_dict() for item in observed]})
    return sealed, fragments, observations


def commands(platform, config, summary, cell=bgp.CELL):
    return {bindings.read_for(platform, bgp.CONFIG_READ, cell).command: config,
            bindings.read_for(platform, 'bgp.summary', cell).command_for(
                {'vrf': cell.to_dict()['vrf']} if cell != bgp.CELL else {}, cell): summary}


def unnamed(plan):
    return [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]


def finding(decision, obligation):
    return next(item for item in decision.findings if item.obligation_id == obligation.obligation_id)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_global_replaced_is_supported_and_resets_only_what_the_module_writes(platform):
    adapter = adapters.for_action(GLOBAL[platform])
    assert adapter.states == frozenset({'merged', 'replaced'})
    assert set(adapter.state_reasons) == {'deleted', 'overridden'}
    # Measured on the installed modules: replaced strips a named neighbor's other leaves and
    # removes it without a remote AS; it never touches the address family activation lines.
    assert adapter.resets == frozenset({'local_as', 'remote_as', 'enabled'})
    task = global_task(platform, '65001', [peer('10.100.0.2', 65002)])
    result = classify.classify(CapturedTask.from_dict(planning._normalize(task)), planning.network_hosts(HOSTVARS))
    assert result.klass == classify.SUPPORTED_CONFIG, result.reason


def test_replaced_derives_one_unnamed_absence_row_first_in_its_cell():
    plan = plan_for(global_task(IOS, '65001', [peer('10.100.0.2', 65002)]))
    first = plan.obligations[0]
    assert unnamed(plan) == [first]
    assert (first.peer, dict(first.expected), first.cell) == ('', {'named': ('10.100.0.2',)}, bgp.CELL)
    (row,) = first.rows
    assert isinstance(row, c.SetRow)
    assert row.scope == c.Scope('ios-01', bgp.CELL, (c.FieldIn('key', frozenset({'10.100.0.2'}), negated=True),))
    assert (row.field, row.expected, row.polarity, row.at_least) == ('present', c.Equals(False), c.Polarity.ABSENT, 0)
    assert row.empty_detail == 'no unnamed neighbor is configured'
    assert [plan_read.read_id for plan_read in plan.reads if plan_read.read in first.reads] == [bgp.CONFIG_READ]
    assert {item.kind for item in plan.obligations[1:]} == {
        bgp.PROCESS_PRESENT, bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED}


@pytest.mark.parametrize('expected', [
    {'named': ('10.100.0.3', '10.100.0.2')},
    {'named': ('10.100.0.2', '10.100.0.2')},
    {'named': ('not an address',)},
    {'named': '10.100.0.2'},
    {'named': ('10.100.0.2',), 'remote_as': 65002},
])
def test_unnamed_rows_refuse_a_malformed_expectation(expected):
    (first,) = unnamed(plan_for(global_task(IOS, '65001', [peer('10.100.0.2', 65002)])))
    with pytest.raises(ValueError, match='must list the named neighbors in order'):
        bgp.rows_for(replace(first, expected=expected))


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_merged_derives_no_unnamed_absence_and_never_reads_the_configuration(platform):
    plan = plan_for(global_task(platform, '65001', [peer('10.100.0.2', 65002)], state='merged'))
    assert unnamed(plan) == []
    assert all(read.read_id != bgp.CONFIG_READ for read in plan.reads)


def test_af_replaced_alone_derives_no_unnamed_absence():
    action_name = 'arista.eos.eos_bgp_address_family'
    args = {'config': {'as_number': '65002', 'address_family': [
        {'afi': 'ipv4', 'neighbor': [{'peer': '10.100.0.1', 'activate': True}]}]}, 'state': 'replaced'}
    task = {'sequence': 1, 'action': action_name, 'host': 'eos-01', 'args_available': True,
            'arg_keys': sorted(args), 'fields': adapters.for_action(action_name).extract(args)}
    assert unnamed(plan_for(task)) == []


def test_af_activation_survives_a_later_global_replaced():
    tasks = [af_task('10.100.0.1', 'ipv4', sequence=1),
             global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2)]
    plan = plan_for(*tasks)
    (composed,) = [item for item in plan.intents if item.peer == '10.100.0.1' and item.cell == bgp.CELL]
    assert composed.state == 'replaced' and composed.get('activated') is True
    assert composed.resets == frozenset({'local_as', 'remote_as', 'enabled'})
    gaps = {item['path'] for item in plan.coverage if item.get('reason') == 'no_platform_default'}
    assert 'activated' not in gaps and 'enabled' in gaps


def test_named_set_holds_every_neighbor_the_run_names_in_the_vrf():
    plan = plan_for(af_task('10.100.0.9', 'ipv6', sequence=1),
                    global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2))
    (item,) = unnamed(plan)
    assert dict(item.expected) == {'named': ('10.100.0.1', '10.100.0.9')}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_replaced_with_no_unnamed_neighbor_passes(tmp_path, monkeypatch, platform):
    vendor = 'ios' if platform == IOS else 'eos'
    address, remote, local = ('10.100.0.2', 65002, '65001') if platform == IOS else ('10.100.0.1', 65001, '65002')
    plan = plan_for(global_task(platform, local, [peer(address, remote)]))
    sealed, fragments, _ = observe(plan, commands(
        platform, (FIXTURES / f'{vendor}_running_bgp_established.txt').read_text(),
        (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if platform == IOS else 'json'}").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'PASS', decision.summary
    assert 'no unnamed neighbor is configured' in finding(decision, unnamed(plan)[0]).detail
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == 'PASS'
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()


def test_replaced_fails_naming_an_unnamed_neighbor_the_summary_does_not_list(tmp_path, monkeypatch):
    # The same session: 10.255.93.4 and the IPv6 neighbor are configured, not activated in
    # IPv4 unicast, so the summary lists neither. Only the configuration proves them present.
    summary = (CONFIG / 'ios_summary_no_default_ipv4.txt').read_text()
    assert '10.255.93.4' not in summary
    plan = plan_for(global_task(IOS, '65001', [peer('10.255.93.3', 65093), peer('10.255.93.7', 65097)]))
    sealed, fragments, _ = observe(plan, commands(IOS, (CONFIG / 'ios_no_default_ipv4.txt').read_text(), summary))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL' and 'STATE_MISMATCH' in decision.codes
    text = json.dumps(finding(decision, unnamed(plan)[0]).__dict__, default=str)
    assert 'a neighbor the run does not name is still configured in VRF default on ios-01: 10.255.93.4' in text
    spool.close_run()
    try:
        decided_run(tmp_path, monkeypatch, sealed, fragments)
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_replaced_in_a_vrf_fails_naming_the_unnamed_vrf_neighbor():
    plan = plan_for(global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.2', 65092)]}))
    (item,) = unnamed(plan)
    assert item.cell == CVAF and dict(item.expected) == {'named': ('10.255.92.2',)}
    sealed, fragments, _ = observe(plan, commands(
        EOS, (CONFIG / 'eos_vrf_noif.txt').read_text(),
        (FIXTURES / 'bgp_vrf' / 'eos_ipv4_nointerface.json').read_text(), CVAF))
    decision = deciding.reconcile(sealed, fragments)
    text = json.dumps(finding(decision, item).__dict__, default=str)
    assert 'still configured in VRF CVAF on eos-01: 10.255.92.3' in text


def test_a_vrf_the_configuration_does_not_print_has_no_unnamed_neighbor():
    plan = plan_for(global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.2', 65092)]}))
    sealed, fragments, _ = observe(plan, commands(
        EOS, (FIXTURES / 'eos_running_bgp_established.txt').read_text(),
        (FIXTURES / 'bgp_vrf' / 'eos_ipv4_nointerface.json').read_text(), CVAF))
    decision = deciding.reconcile(sealed, fragments)
    assert 'no unnamed neighbor is configured' in finding(decision, unnamed(plan)[0]).detail


@pytest.fixture
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('damage', [None, 'unnamed_neighbor', 'bad_process'])
def test_planted_secrets_through_observe_decide_publish_and_enforce(monkeypatch, tmp_path, capsys, clean_spool,
                                                                    platform, damage):
    raw, tokens = planted(platform)
    vendor = 'ios' if platform == IOS else 'eos'
    address, remote, local = ('10.100.0.2', 65002, '65001') if platform == IOS else ('10.100.0.1', 65001, '65002')
    indent = ' ' if platform == IOS else '   '
    if damage == 'unnamed_neighbor':
        # A second, unnamed neighbor carrying its own secrets: the failure must name it, never them.
        raw = raw.replace(f'{indent}neighbor {address} remote-as {remote}\n', (
            f'{indent}neighbor {address} remote-as {remote}\n'
            f'{indent}neighbor 192.0.2.77 remote-as 65077\n'
            f'{indent}neighbor 192.0.2.77 password 7 0822455D0A16\n'
            f'{indent}neighbor 192.0.2.77 description {tokens[1]}\n'))
    if damage == 'bad_process':
        raw = raw.replace(f'router bgp {local}\n', f'router bgp {tokens[3]}\n')
    plan = plan_for(global_task(platform, local, [peer(address, remote)]))
    device = plan.devices[0]
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)
    captures = commands(platform, raw, (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if platform == IOS else 'json'}").read_text())
    captures['show clock | json'] = (FIXTURES / 'eos_clock_silent.json').read_text()

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            return captures[command]

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = device
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observed = observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(device))
    result = deciding.reconcile(spool.read_document(run, 'plan'), [fragment])
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    try:
        enforced = action(enforce_action, monkeypatch).run()
        error = ''
    except AnsibleError as caught:
        error, enforced = str(caught), None
    captured = capsys.readouterr()
    surfaces = [str(observed), str(published), str(enforced), error, result.summary, captured.out, captured.err]
    paths = [path for path in tmp_path.rglob('*') if path.is_file()]
    assert any(path.name.startswith('observations_') for path in paths)
    assert any(path.name.startswith('converg-') and path.suffix == '.json' for path in paths)
    surfaces += [path.read_bytes().decode(errors='replace') for path in paths]
    for token in tokens:
        assert all(token not in surface for surface in surfaces), 'configuration text escaped'
    if damage is None:
        assert result.status == 'PASS' and enforced['converg_status'] == 'PASS', result.summary
    else:
        assert result.status == 'FAIL' and error and enforced is None
        if damage == 'unnamed_neighbor':
            assert '192.0.2.77' in result.summary or '192.0.2.77' in error
