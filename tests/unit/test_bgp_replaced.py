"""replaced on bgp_global: every neighbor the run does not name is absent from the configuration."""
import json
from dataclasses import replace
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

import bgp_detail
import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    classify,
    deciding,
    engine,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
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
    # On IOS, each neighbor the summary lists also answers the neighbor detail read, with no timer.
    details = bgp_detail.for_summary(summary) if platform == IOS else {}
    return {bindings.read_for(platform, bgp.CONFIG_READ, cell).command: config,
            bindings.read_for(platform, 'bgp.summary', cell).command_for(
                {'vrf': cell.to_dict()['vrf']} if cell != bgp.CELL else {}, cell): summary, **details}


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
    plan = plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)]),
                    af_task('10.100.0.9', 'ipv6', sequence=2))
    (item,) = unnamed(plan)
    assert dict(item.expected) == {'named': ('10.100.0.1', '10.100.0.9'), 'explain_configured_through': True}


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
    (item,) = [claim for claim in unnamed(plan) if claim.cell == CVAF]
    assert item.cell == CVAF and dict(item.expected) == {'named': ('10.255.92.2',), 'explain_configured_through': True}
    sealed, fragments, _ = observe(plan, reached_vrf_captures((CONFIG / 'eos_vrf_noif.txt').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    text = json.dumps(finding(decision, item).__dict__, default=str)
    assert 'still configured in VRF CVAF on eos-01: 10.255.92.3' in text


def test_a_vrf_the_configuration_does_not_print_has_no_unnamed_neighbor():
    plan = plan_for(global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.2', 65092)]}))
    sealed, fragments, _ = observe(plan, reached_vrf_captures((FIXTURES / 'eos_running_bgp_established.txt').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    (item,) = [claim for claim in unnamed(plan) if claim.cell == CVAF]
    assert 'no unnamed neighbor is configured' in finding(decision, item).detail


@pytest.fixture
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize('platform,damage', [
    pytest.param(platform, damage, id=f'{damage}-{vendor}')
    for damage in (None, 'unnamed_neighbor', 'bad_process') for platform, vendor in ((IOS, 'ios'), (EOS, 'eos'))
] + [pytest.param(EOS, 'unnamed_vrf', id='unnamed_vrf-eos')])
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
    if damage == 'unnamed_vrf':
        # SYNTHETIC unnamed VRF carrying the same planted secrets as the default block.
        raw += (f'   vrf PRIVATE\n      neighbor 192.0.2.77 remote-as 65077\n'
                f'      neighbor 192.0.2.77 password 7 {tokens[0]}\n'
                f'      neighbor 192.0.2.77 description {tokens[1]}\n')
    if damage == 'bad_process':
        raw = raw.replace(f'router bgp {local}\n', f'router bgp {tokens[3]}\n')
    task = global_task(platform, local, [peer(address, remote)])
    plan = plan_for(task)
    device = plan.devices[0]
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.append_task(run, task)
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
        if damage == 'unnamed_vrf':
            assert 'PRIVATE' in result.summary or 'PRIVATE' in error


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_rewrite_retires_an_earlier_neighbor_and_passes_the_complete_path(tmp_path, monkeypatch, platform):
    vendor = 'ios' if platform == IOS else 'eos'
    address, remote, local = ('10.100.0.2', 65002, '65001') if platform == IOS else ('10.100.0.1', 65001, '65002')
    retired = '10.100.0.9'
    earlier = global_task(platform, local, [peer(address, remote), peer(retired, 65009)], state='merged')
    rewrite = global_task(platform, local, [peer(address, remote)], sequence=2)
    plan = plan_for(earlier, rewrite)
    sealed, fragments, _ = observe(plan, commands(
        platform, (FIXTURES / f'{vendor}_running_bgp_established.txt').read_text(),
        (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if platform == IOS else 'json'}").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    # Before block retirement this is a false FAIL: the plan still claims the
    # removed neighbor is configured. The captured configuration and summary agree.
    assert decision.status == 'PASS', decision.summary
    assert {item.peer for item in plan.intents if item.peer} == {address}
    assert dict(unnamed(plan)[0].expected) == {
        'named': (address,), **({'explain_configured_through': True} if platform == EOS else {})}
    assert not any(item.peer == retired for item in plan.obligations)
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == 'PASS'
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()


def test_retired_neighbor_still_in_configuration_fails_the_complete_path(tmp_path, monkeypatch):
    kept = [peer('10.255.93.3', 65093), peer('10.255.93.7', 65097)]
    retired = '10.255.93.4'
    earlier = global_task(IOS, '65001', [*kept, peer(retired, 65094)], state='merged')
    rewrite = global_task(IOS, '65001', kept, sequence=2)
    plan = plan_for(earlier, rewrite)
    sealed, fragments, _ = observe(plan, commands(
        IOS, (CONFIG / 'ios_no_default_ipv4.txt').read_text(),
        (CONFIG / 'ios_summary_no_default_ipv4.txt').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL' and 'STATE_MISMATCH' in decision.codes
    item = finding(decision, unnamed(plan)[0])
    assert 'a neighbor the run does not name is still configured in VRF default on ios-01: 10.255.93.4' in item.detail
    assert retired not in unnamed(plan)[0].expected['named']
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == 'FAIL'
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_rewrite_retires_the_subjects_of_a_dropped_vrf(monkeypatch):
    earlier = global_task(EOS, '65002', vrfs={'CVAF': [peer('10.100.0.9', 65009)]}, state='merged')
    rewrite = global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2)
    audit = []
    items = planning.intent_module.compile_intent(
        [planning.captured_task(item) for item in (earlier, rewrite)], retirement_audit=audit)
    assert not any(item.cell == CVAF for item in items)
    # The merge also created the VRF block carrier, which this rewrite retires.
    assert audit[0].retired == (c.SubjectKey('eos-01', CVAF, ''),
                                c.SubjectKey('eos-01', CVAF, '10.100.0.9'))
    assert CVAF in audit[0].reached_cells
    # The later VRF-absence commit supplies this cover. Removing it must still
    # refuse sealing, both before and after that claim is available.
    derive = planning.obligations_module.derive
    monkeypatch.setattr(planning.obligations_module, 'derive', lambda intents: [
        item for item in derive(intents) if item.kind != 'bgp.vrf.unnamed_absent'])
    plan = planning.build_plan([earlier, rewrite], HOSTVARS, preservation_enabled=False)
    assert [code for code, _ in plan.problems] == ['INTEGRITY_FAILED']
    assert 'CVAF' in plan.problems[0][1] and '10.100.0.9' not in plan.problems[0][1]


def test_eos_rewrite_retires_an_earlier_activation_claim():
    plan = plan_for(af_task('10.100.0.9', 'ipv4'),
                    global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2))
    assert not any(item.peer == '10.100.0.9' for item in plan.intents)
    assert not any(item.peer == '10.100.0.9' for item in plan.obligations)
    assert unnamed(plan)[0].expected['named'] == ('10.100.0.1',)


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_later_merged_task_recreates_a_retired_neighbor_with_its_fresh_claim(platform):
    address, remote, local = ('10.100.0.2', 65002, '65001') if platform == IOS else ('10.100.0.1', 65001, '65002')
    retired = '10.100.0.9'
    plan = plan_for(
        global_task(platform, local, [peer(address, remote), peer(retired, 65009)], state='merged'),
        global_task(platform, local, [peer(address, remote)], sequence=2),
        global_task(platform, local, [peer(retired, 65009)], state='merged', sequence=3))
    fresh, = [item for item in plan.intents if item.peer == retired]
    assert fresh.state == 'merged' and fresh.sources == (3,)
    assert any(item.kind == bgp.NEIGHBOR_CONFIGURED and item.peer == retired for item in plan.obligations)
    assert retired in unnamed(plan)[0].expected['named']


def test_ios_real_block_declaration_keeps_a_vrf_address_family_claim(monkeypatch):
    adapter = adapters.for_action(GLOBAL[IOS])
    produce = adapter.to_assertions

    def with_vrf_claim(device, fields, binding):
        # SYNTHETIC earlier claim for address-family ipv4 vrf CVAF, which the IOS
        # adapter does not admit yet. The rewrite uses its real block declaration.
        return [replace(item, subject=replace(item.subject, cell=CVAF))
                if fields['state'] == 'merged' and item.peer == '10.100.0.9' else item
                for item in produce(device, fields, binding)]

    monkeypatch.setattr(adapter, 'to_assertions', with_vrf_claim)
    tasks = [global_task(IOS, '65001', [peer('10.100.0.9', 65009)], state='merged'),
             global_task(IOS, '65001', [peer('10.100.0.2', 65002)], sequence=2)]
    items = planning.intent_module.compile_intent([planning.captured_task(task) for task in tasks])
    kept, = [item for item in items if item.peer == '10.100.0.9']
    assert kept.cell == CVAF and kept.state == 'merged' and kept.sources == (1,)
    assert kept.remote_as == 65009 and kept.present is True
    rewritten, = [item for item in items if item.peer == '10.100.0.2']
    assert rewritten.block == ('vrf',)


def test_rewrite_refuses_retirement_without_absence_in_the_retired_family_cell():
    tasks = [af_task('10.100.0.9', 'ipv6'),
             global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2)]
    plan = planning.build_plan(tasks, HOSTVARS, preservation_enabled=False)
    assert [code for code, _ in plan.problems] == ['INTEGRITY_FAILED']
    assert 'afi=ipv6' in plan.problems[0][1] and '10.100.0.9' not in plan.problems[0][1]


def test_global_rewrite_is_identified_by_block_not_attribute_resets():
    plan = plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)]))
    item, = [item for item in plan.intents if item.peer]
    assert item.block == ()
    assert bgp._replaced_by_global(replace(item, resets=frozenset()))
    assert not bgp._replaced_by_global(replace(item, block=None, resets=bgp.GLOBAL_RESETS))


def reached_vrf_tasks():
    from test_bgp_activation import af_task as captured_af_task

    # The captured peer .3 is administratively shut down. Later family tasks name
    # only the captured activation states of the three other CVAF neighbors.
    return [
        global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.3', 65093, shutdown=True)]}),
        captured_af_task(2, [{'afi': 'ipv4', 'vrf': 'CVAF', 'neighbor': [
            {'peer': '10.255.92.2', 'activate': True},
            {'peer': '10.255.92.4', 'activate': False},
            {'peer': '10.255.92.5', 'activate': True},
        ]}]),
    ]


def reached_vrf_captures(raw):
    root = FIXTURES / 'bgp_vrf'
    return {
        **commands(EOS, raw, (root / 'eos_summary_default_estab.json').read_text()),
        **commands(EOS, raw, (root / 'eos_ipv4_nointerface.json').read_text(), CVAF),
        'show bgp summary vrf CVAF | json': (root / 'eos_activation_cvaf_noif.json').read_text(),
    }


@pytest.mark.parametrize('clean', [False, True], ids=['default-neighbors-remain', 'default-empty'])
@pytest.mark.parametrize('earlier_default', [False, True], ids=['rewrite-only', 'retire-default-subject'])
def test_eos_vrf_only_rewrite_claims_default_absence_through_enforce(tmp_path, monkeypatch, clean, earlier_default):
    # SYNTHETIC clean fixture: remove only default-VRF neighbor and activation
    # lines from eos_vrf_noif.txt. The CVAF block and all summaries are captures.
    name = 'eos_vrf_no_default_neighbors.txt' if clean else 'eos_vrf_noif.txt'
    raw = (CONFIG / name).read_text()
    assert raw.split('   vrf CVAF\n', 1)[1] == (CONFIG / 'eos_vrf_noif.txt').read_text().split('   vrf CVAF\n', 1)[1]
    tasks = reached_vrf_tasks()
    if earlier_default:
        tasks = [global_task(EOS, '64512', [peer('10.255.93.3', 65093)], state='merged'),
                 *[{**task, 'sequence': task['sequence'] + 1} for task in tasks]]
    plan = plan_for(*tasks)
    assert not any(item.peer == '10.255.93.3' for item in plan.intents)
    sealed, fragments, _ = observe(plan, reached_vrf_captures(raw))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == ('PASS' if clean else 'FAIL'), decision.summary
    default, = [item for item in plan.intents if item.cell == bgp.CELL and not item.peer]
    assert default.block == () and default.present is True and default.local_as == 64512
    first = plan.obligations[0]
    assert first.kind == bgp.NEIGHBOR_UNNAMED_ABSENT and first.cell == bgp.CELL
    assert first.expected['named'] == ()
    if not clean:
        assert '10.255.93.3' in finding(decision, first).detail
        assert 'STATE_MISMATCH' in decision.codes
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == decision.status
        if clean:
            assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
        else:
            with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
                action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def as_only_task(platform):
    local = '65001' if platform == IOS else '65002'
    args = {'config': {'as_number': local}, 'state': 'replaced'}
    return {**global_task(platform, local), 'fields': adapters.for_action(GLOBAL[platform]).extract(args)}


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('configured', [False, True], ids=['empty', 'neighbor-remains'])
def test_as_only_rewrite_claims_an_empty_cell(tmp_path, monkeypatch, platform, configured):
    task = as_only_task(platform)
    result = classify.classify(planning.captured_task(task), planning.network_hosts(HOSTVARS))
    assert result.klass == classify.SUPPORTED_CONFIG, result.reason
    vendor = 'ios' if platform == IOS else 'eos'
    state = 'established' if configured else 'no_neighbors'
    plan = plan_for(task)
    assert plan.intents and all(not item.peer for item in plan.intents)
    assert [item.kind for item in plan.obligations if item.kind != 'bgp.vrf.unnamed_absent'] == [
        bgp.NEIGHBOR_UNNAMED_ABSENT, bgp.PROCESS_PRESENT]
    sealed, fragments, observations = observe(plan, commands(
        platform, (FIXTURES / f'{vendor}_running_bgp_{state}.txt').read_text(),
        (FIXTURES / f"{vendor}_bgp_summary_{state}.{'txt' if platform == IOS else 'json'}").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    empty_ios = platform == IOS and not configured
    assert decision.status == ('FAIL' if configured or empty_ios else 'PASS'), decision.summary
    if configured:
        address = '10.100.0.2' if platform == IOS else '10.100.0.1'
        assert address in finding(decision, unnamed(plan)[0]).detail
    else:
        assert finding(decision, unnamed(plan)[0]).status == 'met'
    if empty_ios:
        reason = ('the IOS summary prints nothing when the process has no neighbors in this family, '
                  'so converg cannot read the local AS from it')
        obligation, = [item for item in plan.obligations if item.kind == bgp.PROCESS_PRESENT]
        assert decision.codes == ['EVIDENCE_UNAVAILABLE']
        assert finding(decision, obligation).detail == (
            '/ local_as: unreadable (field_unreadable); evidence needed from bgp.summary / local_as '
            f'to evaluate equals on ios-01; {reason}')
        assert obligation.obligation_id in decision.scope['intent']['obligations']
        assert obligation.obligation_id not in decision.scope['intent']['proven']
        index = FactIndex(plan.reads, observations, plan.obligations)
        context = index.history(obligation)[-1].family.context
        assert context.values['local_as'] is None
        assert engine.evaluate_row(obligation.rows[0], context) == c.RowOutcome(
            c.RowStatus.UNKNOWN, 'field_unreadable')
        spool.close_run()
        try:
            run = decided_run(tmp_path, monkeypatch, sealed, fragments)
            published = spool.read_document(run, 'verdict')
            assert published['status'] == 'FAIL' and published['failure_codes'] == ['EVIDENCE_UNAVAILABLE']
            assert reason in published['summary']
            with pytest.raises(AnsibleError, match='EVIDENCE_UNAVAILABLE') as refused:
                action(enforce_action, monkeypatch).run()
            assert reason in str(refused.value)
        finally:
            spool.close_run()
    process = {'router_id', 'log_neighbor_changes', 'default_ipv4_unicast'} if platform == IOS else {'router_id'}
    gaps = [item for item in plan.coverage if item.get('reason') == 'no_platform_default']
    assert len(gaps) == len(process) and {item['path'] for item in gaps} == process
    assert all(item['sequence'] == 1 and item['device'] == task['host'] for item in gaps)
    assert all(name in decision.summary for name in process), decision.summary


def test_process_gaps_are_named_once_per_rewrite_with_multiple_reached_cells():
    plan = plan_for(*reached_vrf_tasks())
    assert {item.cell for item in plan.intents if not item.peer} == {bgp.CELL, CVAF}
    gaps = [item for item in plan.coverage if item.get('reason') == 'no_platform_default']
    assert gaps == [{'sequence': 1, 'device': 'eos-01', 'action': GLOBAL[EOS], 'path': 'router_id',
                     'disposition': 'unclaimed', 'reason': 'no_platform_default'}]
    process_names = {'router_id', 'log_neighbor_changes', 'default_ipv4_unicast'}
    assert not any(assertion.attribute in process_names for item in plan.intents for assertion in item.assertions)
    for platform in (IOS, EOS):
        assert not any(admission.attribute in process_names for admission in bindings.get('bgp', platform).admissions)


def test_reached_default_cell_ends_with_a_summary_claim_for_preservation():
    plan = planning.build_plan(reached_vrf_tasks(), HOSTVARS, sampling_policy=POLICY, preservation_enabled=True)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'reached-default', 0
    default = [item for item in plan.obligations if item.cell == bgp.CELL]
    assert default and default[-1].kind == bgp.PROCESS_PRESENT
    raw = (CONFIG / 'eos_vrf_no_default_neighbors.txt').read_text()
    sealed, fragments, _ = observe(plan, reached_vrf_captures(raw))
    decision = deciding.reconcile(sealed, fragments)
    assert not [item for item in decision.preservation['findings']
                if item.get('vrf') == 'default' and item.get('exclusion_reason') == 'unread_cell']


def test_merged_vrf_carrier_adds_only_presence_and_no_process_reset_gap():
    task = global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.2', 65092)]}, state='merged')
    plan = plan_for(task)
    carrier, = [item for item in plan.intents if not item.peer and item.cell == bgp.CELL]
    assert carrier.block is None and carrier.resets is None
    # A merged non-default VRF names the block as well as its neighbors.
    block, = [item for item in plan.intents if not item.peer and item.cell == CVAF]
    assert block.block is None and block.resets is None
    assert block.present is True and block.local_as == 64512
    assert [(item.kind, item.cell, item.peer, dict(item.expected)) for item in plan.obligations] == [
        (bgp.PROCESS_PRESENT, CVAF, '', {'local_as': 64512}),
        (bgp.NEIGHBOR_CONFIGURED, CVAF, '10.255.92.2', {'remote_as': 65092}),
        (bgp.SESSION_ESTABLISHED, CVAF, '10.255.92.2', {'remote_as': 65092}),
    ]
    assert not [item for item in plan.coverage if item.get('reason') == 'no_platform_default']
    ios = plan_for(global_task(IOS, '65001', [peer('10.100.0.2', 65002)], state='merged'))
    assert all(item.peer for item in ios.intents)


def test_bare_replaced_vrf_without_a_process_cannot_pass():
    # SYNTHETIC task shape: the vendor writes no VRF block for a bare named VRF.
    plan = plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)], vrfs={'CVAF': []}))
    assert {item.cell for item in plan.intents if not item.peer} == {bgp.CELL, CVAF}
    raw = (FIXTURES / 'eos_running_bgp_established.txt').read_text()
    captures = {
        **commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()),
        **commands(EOS, raw, (FIXTURES / 'bgp_vrf' / 'eos_missing.json').read_text(), CVAF),
    }
    sealed, fragments, _ = observe(plan, captures)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in decision.codes
    process, = [item for item in plan.obligations if item.kind == bgp.PROCESS_PRESENT and item.cell == CVAF]
    assert finding(decision, process).status != 'met'


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_block_and_neighbor_intents_compose_without_a_conflict(platform):
    plan = plan_for(global_task(platform, '65001', [peer('10.100.0.2', 65002)]))
    assert {item.peer for item in plan.intents} == {'', '10.100.0.2'}
    carrier, = [item for item in plan.intents if not item.peer]
    neighbor, = [item for item in plan.intents if item.peer]
    assert carrier.present is True and carrier.local_as == neighbor.local_as == 65001
    assert carrier.remote_as is None and neighbor.remote_as == 65002
    assert bgp.conflicts(plan.intents) is None


def test_process_reset_attributes_have_closed_domains_and_no_defaults():
    router = bgp.CATEGORY.attribute('router_id')
    assert router.kind is c.Kind.SCALAR and router.defaults == ()
    assert router.domain(None) and router.domain('192.0.2.1')
    assert not any(router.domain(value) for value in ('2001:db8::1', 'not-an-address', True, 1))
    for name in ('log_neighbor_changes', 'default_ipv4_unicast'):
        attribute = bgp.CATEGORY.attribute(name)
        assert attribute.kind is c.Kind.SCALAR and attribute.defaults == ()
        assert attribute.domain(True) and attribute.domain(False)
        assert not any(attribute.domain(value) for value in (None, 0, 1, 'true'))


def vrf_absence(plan):
    claims = [item for item in plan.obligations if item.kind == 'bgp.vrf.unnamed_absent']
    assert len(claims) == 1
    return claims[0]


def test_eos_unnamed_vrf_is_reported_by_the_configuration_claim():
    plan = plan_for(global_task(EOS, '64512', [peer('10.255.93.3', 65093)]))
    claim = vrf_absence(plan)
    assert claim.cell == bgp.CELL and dict(claim.expected) == {'named': ('default',)}
    sealed, fragments, _ = observe(plan, commands(
        EOS, (CONFIG / 'eos_vrf_noif.txt').read_text(),
        (FIXTURES / 'bgp_vrf' / 'eos_summary_default_estab.json').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    result = finding(decision, claim)
    assert decision.status == 'FAIL' and 'STATE_MISMATCH' in decision.codes
    assert result.status == 'failed'
    assert 'a VRF the run does not name still holds BGP configuration on eos-01' in result.detail
    assert 'observed configured_vrfs' in result.detail and 'CVAF' in result.detail


@pytest.mark.parametrize('earlier_kind', ['global', 'ipv4', 'ipv6'])
def test_eos_dropped_vrf_retirement_seals_and_passes_with_the_vrf_cover(tmp_path, monkeypatch, earlier_kind):
    from test_bgp_activation import af_task as captured_af_task

    if earlier_kind == 'global':
        earlier = global_task(EOS, '65002', vrfs={'CVAF': [peer('10.255.95.1', 65001)]}, state='merged')
    else:
        earlier = captured_af_task(1, [{'afi': earlier_kind, 'vrf': 'CVAF', 'neighbor': [
            {'peer': '10.255.95.1', 'activate': True}]}], as_number='65002')
    rewrite = global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2)
    plan = plan_for(earlier, rewrite)
    assert all(item.cell.to_dict()['vrf'] == 'default' for item in plan.intents)
    claim = vrf_absence(plan)
    assert claim.expected['named'] == ('default',)
    sealed, fragments, _ = observe(plan, commands(
        EOS, (FIXTURES / 'eos_running_bgp_established.txt').read_text(),
        (FIXTURES / 'eos_bgp_summary_established.json').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'PASS' and finding(decision, claim).status == 'met', decision.summary
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == 'PASS'
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()


def test_named_vrf_is_allowed_while_its_unnamed_neighbor_still_fails():
    plan = plan_for(global_task(EOS, '64512', vrfs={'CVAF': [peer('10.255.92.2', 65092)]}))
    claim = vrf_absence(plan)
    assert claim.expected['named'] == ('CVAF', 'default')
    raw = (CONFIG / 'eos_vrf_noif.txt').read_text()
    captures = {
        **commands(EOS, raw, (FIXTURES / 'bgp_vrf' / 'eos_summary_default_estab.json').read_text()),
        **commands(EOS, raw, (FIXTURES / 'bgp_vrf' / 'eos_ipv4_nointerface.json').read_text(), CVAF),
    }
    sealed, fragments, _ = observe(plan, captures)
    decision = deciding.reconcile(sealed, fragments)
    assert finding(decision, claim).status == 'met'
    cvaf, = [item for item in unnamed(plan) if item.cell == CVAF]
    assert finding(decision, cvaf).status == 'failed'
    assert '10.255.92.3' in finding(decision, cvaf).detail


@pytest.mark.parametrize('with_neighbor', [True, False], ids=['new-neighbor', 'bare-vrf'])
def test_later_merged_vrf_widens_the_allowed_set_without_requiring_its_creation(with_neighbor):
    # SYNTHETIC bare-VRF task shape. The NEW config fixture extends the established
    # default capture; its summary copies the captured established CVAF peer under NEW.
    first = global_task(EOS, '65002', [peer('10.100.0.1', 65001)])
    later = global_task(EOS, '65002', vrfs={'NEW': [peer('10.255.95.1', 65001)] if with_neighbor else []},
                        state='merged', sequence=2)
    plan = plan_for(first, later)
    claim = vrf_absence(plan)
    assert claim.expected['named'] == ('NEW', 'default')
    name = CONFIG / 'eos_with_new_vrf.txt' if with_neighbor else FIXTURES / 'eos_running_bgp_established.txt'
    raw = name.read_text()
    captures = commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text())
    if with_neighbor:
        new_cell = c.Cell.from_dict({**bgp.CELL.to_dict(), 'vrf': 'NEW'})
        summary = json.loads((FIXTURES / 'bgp_vrf' / 'eos_established.json').read_text())
        section = summary['vrfs'].pop('CVAF')
        section['vrf'] = 'NEW'
        summary['vrfs']['NEW'] = section
        captures.update(commands(EOS, raw, json.dumps(summary), new_cell))
    else:
        assert not any(item.cell.to_dict()['vrf'] == 'NEW' for item in plan.obligations)
    sealed, fragments, _ = observe(plan, captures)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'PASS' and finding(decision, claim).status == 'met', decision.summary


def test_vrf_name_from_a_later_family_intent_is_allowed():
    from test_bgp_activation import af_task as captured_af_task

    plan = plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)]),
                    captured_af_task(2, [{'afi': 'ipv4', 'vrf': 'NEW', 'neighbor': [
                        {'peer': '10.255.95.1', 'activate': True}]}], as_number='65002'))
    assert vrf_absence(plan).expected['named'] == ('NEW', 'default')
    state = next(row for row in plan.coverage if (row['sequence'], row['path']) == (1, 'state'))
    assert (state['disposition'], state['reason']) == ('unclaimed', 'no_reader_for_leaf')


def test_vrfs_is_not_admitted_or_claimed_on_ios():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine

    assert bgp.CATEGORY.attribute('vrfs').kind is c.Kind.SET
    plan = plan_for(global_task(IOS, '65001', [peer('10.100.0.2', 65002)]))
    assert not any(item.kind == 'bgp.vrf.unnamed_absent' for item in plan.obligations)
    with pytest.raises(ValueError, match='admitted'):
        engine.assert_named(bgp.CATEGORY, bindings.get('bgp', IOS), c.SubjectKey('ios-01', bgp.CELL, ''),
                            {'present': True, 'local_as': 65001, 'vrfs': frozenset({'default'})})


@pytest.mark.parametrize('missing', [False, True], ids=['unreadable', 'no-router-block'])
def test_vrf_absence_cannot_pass_without_readable_configuration(missing):
    plan = plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)]))
    claim = vrf_absence(plan)
    # SYNTHETIC unplaceable neighbor token, derived from the established capture.
    raw = ('!\n' if missing else (FIXTURES / 'eos_running_bgp_established.txt').read_text()
           + '   neighbor UNKNOWN-NAME remote-as 65099\n')
    sealed, fragments, _ = observe(plan, commands(
        EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    result = finding(decision, claim)
    assert decision.status == 'FAIL' and result.status != 'met'
    if missing:
        assert 'no router bgp block is configured on eos-01' in result.detail
    else:
        assert 'EVIDENCE_UNAVAILABLE' in decision.codes
        assert 'unplaceable_line' in result.detail


@pytest.mark.parametrize('expected', [
    {'named': ('CVAF',)}, {'named': ('default', 'CVAF')}, {'named': ('default', 'default')},
    {'named': 'default'}, {'named': ('bad name', 'default')}, {'named': ('default',), 'extra': True},
])
def test_vrf_absence_refuses_malformed_named_sets(expected):
    claim = vrf_absence(plan_for(global_task(EOS, '65002', [peer('10.100.0.1', 65001)])))
    with pytest.raises(ValueError):
        bgp.rows_for(replace(claim, expected=expected))


def test_configuration_contexts_hold_the_same_configured_vrf_set():
    raw = (CONFIG / 'eos_vrf_noif.txt').read_text()
    value = bindings.read_for(EOS, bgp.CONFIG_READ, bgp.CELL).parse(raw)
    for cell in (bgp.CELL, CVAF):
        family = bgp.configuration_family('eos-01', value, cell)
        assert family.context.values['configured_vrfs'] == ('CVAF', 'default')


def test_vrf_set_declarations_have_closed_names_and_no_default():
    attribute = bgp.CATEGORY.attribute('vrfs')
    field = bgp._declared('configured_vrfs')
    assert attribute.kind is c.Kind.SET and attribute.defaults == ()
    assert attribute.domain(frozenset({'default', 'CVAF'}))
    assert attribute.domain(['CVAF', 'default']) and attribute.domain(('CVAF', 'default'))
    assert not any(attribute.domain(value) for value in ({'default'}, 'default', frozenset({'bad name'}), frozenset({1})))
    assert field.role is c.Role.CONFIG and field.optional
    assert field.domain(('CVAF', 'default'))
    assert not any(field.domain(value) for value in (['default'], 'default', ('bad name',), (1,)))


def explained_eos_plan(*, preservation_enabled=False):
    tasks = [global_task(EOS, '65002', [peer('10.100.0.1', 65001)])]
    plan = planning.build_plan(tasks, HOSTVARS, sampling_policy=POLICY, preservation_enabled=preservation_enabled)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'neighbor-explanation', 0
    return plan


def test_eos_peer_group_explanation_is_published_and_enforced(tmp_path, monkeypatch):
    plan = explained_eos_plan()
    raw = (CONFIG / 'eos_peer_group_only.txt').read_text()
    sealed, fragments, _ = observe(plan, commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    claim, = unnamed(plan)
    detail = finding(decision, claim).detail
    assert decision.status == 'FAIL' and 'STATE_MISMATCH' in decision.codes
    assert 'through a peer group membership line; the global module never removes a group member as a whole' in detail
    assert '10.9.9.9' in detail
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert 'through a peer group membership line' in spool.read_document(run, 'verdict')['summary']
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_activation_only_neighbor_has_the_captured_explanation():
    plan = plan_for(global_task(EOS, '65002', vrfs={'CVAF': [peer('10.255.95.1', 65001)]}))
    raw = (CONFIG / 'eos_vrf_families.txt').read_text()
    captures = {
        **commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()),
        **commands(EOS, raw, (FIXTURES / 'bgp_vrf' / 'eos_established.json').read_text(), CVAF),
    }
    sealed, fragments, _ = observe(plan, captures)
    decision = deciding.reconcile(sealed, fragments)
    claim, = [item for item in unnamed(plan) if item.cell == CVAF]
    detail = finding(decision, claim).detail
    assert decision.status == 'FAIL' and 'STATE_MISMATCH' in decision.codes
    assert ('through an address family activation line only; the global module never writes address family lines'
            in detail)
    assert '10.255.92.6' in detail


def test_saved_rows_replay_both_mixed_refutations_and_keep_the_explanation_last(tmp_path, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import engine

    plan = explained_eos_plan()
    claim, = unnamed(plan)
    assert len(claim.rows) == 3
    # SYNTHETIC: add an unnamed neighbor with its own line beside the group member.
    raw = (CONFIG / 'eos_peer_group_only.txt').read_text() + '   neighbor 192.0.2.77 remote-as 65077\n'
    sealed, fragments, _ = observe(plan, commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()))
    decision = deciding.reconcile(sealed, fragments)
    detail = finding(decision, claim).detail
    assert 'through a peer group membership line' in detail and '10.9.9.9' in detail
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        path, = (run.path / 'artifacts').glob('converg-*.json')
        body = json.loads(path.read_text())
        stored, = [item for item in body['obligations'] if item['kind'] == bgp.NEIGHBOR_UNNAMED_ABSENT]
        read, = [item for item in body['reads'] if item['read_id'] == bgp.CONFIG_READ]
        observed, = [item for item in body['observations'] if item['read'] == read['read']]
        family = bgp.configuration_family('eos-01', observed['rounds'][-1]['value'])
        outcomes = [engine.evaluate_set_row(c.row_from_dict(row), family) for row in stored['rows']]
        assert [item.status for item in outcomes] == [c.RowStatus.REFUTED, c.RowStatus.REFUTED, c.RowStatus.PROVEN]
        # EACH reports its first refuted member. Both records and all three rows
        # remain in the artifact, so the own-lines failure can also be replayed.
        assert '10.9.9.9' in outcomes[0].detail
        assert '10.9.9.9' in outcomes[1].detail
        own, = [record for record in family.records if record.subject.key == '192.0.2.77']
        own_outcome = engine.evaluate_set_row(c.row_from_dict(stored['rows'][0]), c.FamilyFacts((own,), family.context))
        assert own_outcome.status is c.RowStatus.REFUTED and '192.0.2.77' in own_outcome.detail
        saved, = [item for item in body['findings'] if item['obligation_id'] == claim.obligation_id]
        assert 'through a peer group membership line' in saved['detail']
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_exact_explanation_texts_survive_sanitizing():
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import (
        sanitize_message,
    )

    claim, = unnamed(explained_eos_plan())
    assert len(claim.rows) == 3
    expected = (
        'a neighbor the run does not name is still configured in VRF default on eos-01',
        ('a neighbor the run does not name stays configured in VRF default on eos-01 through a peer group '
         'membership line; the global module never removes a group member as a whole'),
        ('a neighbor the run does not name stays configured in VRF default on eos-01 through an address family '
         'activation line only; the global module never writes address family lines'),
    )
    assert tuple(row.detail for row in claim.rows) == expected
    assert all(sanitize_message(text) == text for text in expected)


def test_explanation_flag_is_sealed_and_accepts_only_true():
    claim, = unnamed(explained_eos_plan())
    assert dict(claim.expected) == {'named': ('10.100.0.1',), 'explain_configured_through': True}
    for invalid in (False, 1, 'true', None):
        with pytest.raises(ValueError):
            bgp.rows_for(replace(claim, expected={'named': ('10.100.0.1',), 'explain_configured_through': invalid}))


def test_ios_unnamed_claim_keeps_its_generic_text():
    claim, = unnamed(plan_for(global_task(IOS, '65001', [peer('10.100.0.2', 65002)])))
    assert len(claim.rows) == 1 and dict(claim.expected) == {'named': ('10.100.0.2',)}
    assert claim.rows[0].detail == 'a neighbor the run does not name is still configured in VRF default on ios-01'


def test_explanation_rows_keep_the_preservation_population(monkeypatch):
    plan = explained_eos_plan(preservation_enabled=True)
    claim, = unnamed(plan)
    assert len(claim.rows) == 3
    # SYNTHETIC: copy the captured established peer under the group member's address.
    summary = json.loads((FIXTURES / 'eos_bgp_summary_established.json').read_text())
    peers = summary['vrfs']['default']['peers']
    peers['10.9.9.9'] = {**peers['10.100.0.1'], 'asn': '65010'}
    raw = (CONFIG / 'eos_peer_group_only.txt').read_text()
    captures = commands(EOS, raw, json.dumps(summary))
    sealed, fragments, _ = observe(plan, captures)
    current = deciding.reconcile(sealed, fragments)
    original = bgp._unnamed_rows
    monkeypatch.setattr(bgp, '_unnamed_rows', lambda item: original(item)[:1])
    legacy = explained_eos_plan(preservation_enabled=True)
    old_sealed, old_fragments, _ = observe(legacy, captures)
    previous = deciding.reconcile(old_sealed, old_fragments)
    assert current.preservation == previous.preservation
    assert '10.9.9.9' in peers
    assert not [item for item in current.preservation['findings'] if item.get('peer') == '10.9.9.9']
