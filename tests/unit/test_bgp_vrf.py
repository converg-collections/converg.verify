"""Measured VRF reads retain their cell identity through the real evidence gate."""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    deciding,
    intent,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ip
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from assertion_fixtures import bgp_intent
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task

EOS = 'arista.eos.eos'
FIXTURES = Path(__file__).parent / 'fixtures' / 'bgp_vrf'


def cell(vrf='CVAF', afi='ipv4'):
    return c.Cell.from_dict({'vrf': vrf, 'afi': afi, 'safi': 'unicast'})


def task(vrf='CVAF', peer='10.255.95.1', remote=65001, local=65002, shutdown=None):
    item = bgp_task(1, 'eos-01', peer, str(remote), str(local))
    neighbor = {'neighbor_address': peer, 'remote_as': remote}
    if shutdown is not None:
        neighbor['shutdown'] = shutdown
    config = {'as_number': local, 'vrfs': [{'vrf': vrf, 'neighbor': [neighbor]}]}
    item['fields'] = adapters.for_action(item['action']).extract({'config': config, 'state': 'merged'})
    item.update(start_status='paired', started_monotonic=0, ended_monotonic=1)
    return item


def observe(tasks, responses):
    plan = planning.build_plan(tasks, HOSTVARS)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'vrf-test', 10
    clock = Clock()
    clock.seconds = 10
    commands = []

    def reader(command, timeout):
        commands.append(command)
        if command == 'show clock | json':
            return (FIXTURES.parent / 'eos_clock_silent.json').read_text()
        return responses[command]

    observed, _ = observing.observe_device('eos-01', packs.for_platform(EOS),
        [o.to_dict() for o in plan.obligations], reader, reads=plan.reads, policy=plan.sampling_policy,
        started_at=10, now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-07T03:00:00Z')
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'eos-01', 'plan_digest': plan.digest(), 'observations': [o.to_dict() for o in observed]}
    return plan, sealed, fragment, observed, commands


@pytest.mark.parametrize('capture,status', [('eos_established.json', 'PASS'), ('eos_missing.json', 'FAIL')])
def test_vrf_real_actions_and_replay(monkeypatch, tmp_path, capture, status):
    plan, sealed, fragment, observed, commands = observe([task()], {
        'show bgp ipv4 unicast summary vrf CVAF | json': (FIXTURES / capture).read_text()})
    decision = deciding.reconcile(sealed, [fragment])
    assert decision.status == status, decision
    assert commands and commands[0] == 'show bgp ipv4 unicast summary vrf CVAF | json'
    assert plan.reads[0].parameters == {'vrf': 'CVAF'}
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    artifact.write(tmp_path, 'vrf', decision, body, {})
    assert artifact.recomputed_result(decision, body)['status'] == status
    run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
    public = spool.read_document(run, 'verdict')
    assert public['status'] == status
    if status == 'PASS':
        assert not action(enforce_action, monkeypatch).run().get('failed', False)
    else:
        assert 'EVIDENCE_UNAVAILABLE' in decision.codes and 'INTEGRITY_FAILED' not in decision.codes
        assert 'cell_not_readable' in decision.summary
        assert all(not entry.family.enumerated for entry in FactIndex(plan.reads, observed, plan.obligations).history(plan.obligations[0]))
        assert len(decision.preservation['findings']) == 1
        assert decision.preservation['findings'][0]['exclusion_reason'] == 'unread_cell'
        with pytest.raises(AnsibleError, match='EVIDENCE_UNAVAILABLE'):
            action(enforce_action, monkeypatch).run()
    spool.close_run()


def test_two_cells_same_peer_have_distinct_obligations_and_reads(monkeypatch, tmp_path):
    default = bgp_task(1, 'eos-01', '10.100.0.1', '65001', '65002')
    vrf = task(peer='10.100.0.1', remote=65009)
    vrf['sequence'] = 2
    raw = json.loads((FIXTURES.parent / 'eos_bgp_summary_established.json').read_text())
    section = raw['vrfs']['default']
    section['vrf'] = 'CVAF'
    section['peers']['10.100.0.1']['asn'] = '65009'
    plan, sealed, fragment, _observed, _commands = observe([default, vrf], {
        'show ip bgp summary vrf default | json': (FIXTURES.parent / 'eos_bgp_summary_established.json').read_text(),
        'show bgp ipv4 unicast summary vrf CVAF | json': json.dumps({'vrfs': {'CVAF': section}})})
    assert len(plan.intents) == 4 and len(plan.obligations) == 6
    assert len([item for item in plan.intents if item.peer]) == 2
    carrier, = [item for item in plan.intents if not item.peer and item.cell == bgp.CELL]
    assert carrier.block is None
    # The extra subject is exactly the merged CVAF block; process rows are deduplicated.
    block, = [item for item in plan.intents if not item.peer and item.cell != bgp.CELL]
    assert block.cell.to_dict() == {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'CVAF'}
    assert block.present is True and block.local_as == 65002
    assert block.block is None and block.resets is None
    assert len({o.obligation_id for o in plan.obligations}) == 6
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == 'PASS', result
    assert 'CVAF' in next(h['detail'] for h in result.preservation['open'] if h['reason'] == 'unread_cells')
    decided_run(tmp_path, monkeypatch, sealed, [fragment])
    assert not action(enforce_action, monkeypatch).run().get('failed', False)
    spool.close_run()


def test_measured_nointerface_ipv6_and_admin():
    for filename, afi in [('eos_ipv4_nointerface.json', 'ipv4'), ('eos_ipv6_nointerface.json', 'ipv6')]:
        read = bindings.read_for(EOS, 'bgp.summary', cell(afi=afi))
        parsed = read.parse((FIXTURES / filename).read_text())
        assert not parsed.unreadable
        family = bgp.decode('eos-01', {'bgp.summary': parsed.value}, cell(afi=afi))
        assert family.enumerated
        if afi == 'ipv6':
            assert family.get(c.SubjectKey('eos-01', cell(afi=afi), '2001:db8:92::9')).values['state'] == 'Idle'
        else:
            assert family.get(c.SubjectKey('eos-01', cell(), '10.255.92.3')).values['state'] == 'Idle (Admin)'
    assert is_canonical_ip('2001:db8::1')
    assert not is_canonical_ip('2001:DB8::1') and not is_canonical_ip('fe80::1%eth0')


def test_vrf_identity_mismatch_is_integrity_failure():
    _plan, sealed, fragment, _observed, _commands = observe([task(vrf='OTHER')], {
        'show bgp ipv4 unicast summary vrf OTHER | json': (FIXTURES / 'eos_established.json').read_text()})
    assert 'INTEGRITY_FAILED' in deciding.reconcile(sealed, [fragment]).codes


def test_missing_vrf_name_is_named_at_intake():
    adapter = adapters.for_action('arista.eos.eos_bgp_global')
    fields = adapter.extract({'config': {'as_number': 65002, 'vrfs': [{'neighbor': []}]}, 'state': 'merged'})
    assert 'config.vrfs[0].vrf' in adapter.invalid_fields(fields)


@pytest.mark.parametrize('attribute,other', [('remote_as', 65009), ('enabled', False)])
def test_cross_family_conflict_hook(monkeypatch, attribute, other):
    first = bgp_intent('eos-01', '10.0.0.1', local_as=65002, remote_as=65001,
                       enabled=True, present=True, activated=None, cell=cell())
    second = replace(first, subject=replace(first.subject, cell=cell(afi='ipv6')),
        assertions=tuple(replace(a, value=other) if a.attribute == attribute else a for a in first.assertions))
    adapter = adapters.for_action('arista.eos.eos_bgp_global')
    monkeypatch.setattr(adapter, 'to_assertions', lambda *args: [first, second])
    with pytest.raises(intent.IntentConflict, match=attribute):
        intent.compile_intent([CapturedTask.from_dict(task())])
    bgp.conflicts([first, replace(second, subject=replace(second.subject, cell=cell('OTHER', 'ipv6')))])
    assert bgp._identifier('eos-01', 'x', 'p', cell()) != bgp._identifier('eos-01', 'x', 'p', cell(afi='ipv6'))


@pytest.mark.parametrize('absence', [False, True])
def test_whole_cell_missing_subject_is_unavailable(monkeypatch, absence):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories, verdict

    plan, _sealed, _fragment, observed, _commands = observe([task()], {
        'show bgp ipv4 unicast summary vrf CVAF | json': (FIXTURES / 'eos_missing.json').read_text()})
    index = FactIndex(plan.reads, observed, plan.obligations)
    item = next(o for o in plan.obligations if o.peer)
    entry = index.history(item)[-1]
    if absence:
        row = c.Row(item.subject, 'present', c.Equals(False), c.Polarity.ABSENT, 'point', 'point', 'summary')
        monkeypatch.setitem(categories.REGISTRY, 'bgp', replace(bgp.CATEGORY, rows=lambda item: (row,)))
        item = replace(item, rows=())
    failures = verdict._row_failures(item, entry, index)
    assert set(failures) == {'EVIDENCE_UNAVAILABLE'}
    assert 'cell_not_readable' in failures['EVIDENCE_UNAVAILABLE']


def test_missing_cell_does_not_hide_other_cell_results():
    default = bgp_task(1, 'eos-01', '10.100.0.1', '65001', '65002')
    vrf = task()
    vrf['sequence'] = 2
    plan, sealed, fragment, _observed, _commands = observe([default, vrf], {
        'show ip bgp summary vrf default | json': (FIXTURES.parent / 'eos_bgp_summary_established.json').read_text(),
        'show bgp ipv4 unicast summary vrf CVAF | json': (FIXTURES / 'eos_missing.json').read_text()})
    result = deciding.reconcile(sealed, [fragment])
    by_id = {o.obligation_id: o for o in plan.obligations}
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    for finding in result.findings:
        assert finding.status == ('met' if by_id[finding.obligation_id].cell == bgp.CELL else 'failed')


def test_ios_address_family_module_remains_unadmitted():
    assert adapters.for_action('cisco.ios.ios_bgp_address_family') is None
