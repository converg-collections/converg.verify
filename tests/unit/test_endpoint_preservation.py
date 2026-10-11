"""Endpoint health and transition counters never claim an unobserved window."""
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    deciding,
    observing,
    packs,
    planning,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import _plain
from ospf_set_gate import EOS, IOS, raw, reconcile
from test_deciding import action, decided_run, enforce_action
from test_evidence_declarations import ospf_evidence
from test_gate_replay import rewrite_verdict
from test_observing import Clock
from test_preservation import integrated
from test_seal_logic import HOSTVARS, bgp_task


@pytest.fixture(autouse=True)
def point_only_binding(monkeypatch):
    """Endpoint guards require a point-only source. EOS BGP itself now has an anchor."""
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
    binding = replace(eos_bgp.BINDING, reads=tuple(replace(r, witnesses=()) for r in eos_bgp.READS))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def bgp_survivors(vendor='eos', state='established'):
    task = bgp_task(1, f'{vendor}-01', '10.100.0.9',
                    '65002' if vendor == 'ios' else '65001', '65001' if vendor == 'ios' else '65002')
    task.update(start_status='paired', started_monotonic=0, ended_monotonic=1,
                started_at='2026-09-24T00:00:00Z', ended_at='2026-09-24T00:00:01Z')
    plan = planning.build_plan([task], HOSTVARS)
    plan.run_id, plan.observation_started_at = 'survivor', 10
    text = (Path(__file__).parent / 'fixtures' / f'{vendor}_bgp_summary_{state}.{ "txt" if vendor == "ios" else "json"}').read_text()
    clock = Clock()
    clock.seconds = 10
    device = plan.devices[0]
    observed, _ = observing.observe_device(device, packs.for_platform(plan.packs[device]),
        [item.to_dict() for item in plan.obligations], lambda command, timeout: text,
        reads=plan.reads, policy=plan.sampling_policy, started_at=10, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: '2026-09-24T00:00:20Z')
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': device, 'plan_digest': plan.digest(), 'observations': [o.to_dict() for o in observed]}]
    return deciding.reconcile(sealed, fragments), sealed, fragments


def test_eos_endpoint_health_is_published_and_replayed(tmp_path, monkeypatch):
    result, plan, fragments = bgp_survivors()
    finding, = result.preservation['findings']
    assert finding['status'] == 'HEALTHY_AT_READ' and finding['claim'] == 'healthy_at_read'
    assert finding['evidence_scope'] == 'point' and finding['healthy_at_start'] == 'UNKNOWN'
    assert finding['in_scope'] and finding['exclusion_reason'] is None
    assert result.preservation['counts']['healthy_at_read'] == 1
    assert '1 healthy at the final read' in result.summary
    assert 'the EOS clock basis is uncertified' in finding['detail']
    body, _ = deciding.build_body_and_counts(plan, fragments)
    artifact.write(tmp_path, 'endpoint', result, body, {})
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    assert spool.read_document(run, 'verdict')['preservation'] == result.preservation
    with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
        action(enforce_action, monkeypatch).run()


def test_unhealthy_endpoint_stays_unknown():
    result, _, _ = bgp_survivors(state='remote_shutdown')
    by_peer = {finding['peer']: finding for finding in result.preservation['findings']}
    assert by_peer['10.100.253.1']['status'] == 'UNKNOWN'
    assert by_peer['10.100.253.1']['exclusion_reason'] == 'uncertified_clock_basis'
    assert by_peer['10.100.255.1']['status'] == 'HEALTHY_AT_READ'


def test_record_age_cell_can_only_claim_endpoint_health(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(n) for n in names],
        captured_names=names, preservation=True)
    from ospf_set_gate import CATEGORY, CELL

    assert preservation.claim_kind(CATEGORY, IOS, CELL) == 'point'
    finding, = result.preservation['findings']
    assert finding['status'] == 'HEALTHY_AT_READ' and finding['evidence_scope'] == 'point'
    assert 'record age needs a pre-change read' in finding['detail']
    assert result.findings[0].evidence_basis == 'record_age'
    assert 'preservation evaluated for OSPF neighbors' in result.summary


def test_point_cell_cannot_be_labelled_preserved(monkeypatch):
    monkeypatch.setattr(preservation, 'claim_kind', lambda *args: 'point')
    result, _, _ = integrated()
    assert result.codes == ['INTEGRITY_FAILED']
    assert 'a point cell cannot prove preservation' in result.summary


def counter_survivors(monkeypatch, counters=None):
    if counters is None:
        names = [f'ios_ospf_neighbor_detail_refute_{n}.txt' for n in range(3)]
        edit = None
    else:
        names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]

        def edit(observed):
            rounds = []
            for acquisition, counter in zip(observed[1].rounds, counters):
                value = _plain(acquisition.value)
                value['10.100.255.2/GigabitEthernet5']['state_changes'] = counter
                rounds.append(replace(acquisition, value=value))
            observed[1] = replace(observed[1], rounds=tuple(rounds))
            return observed

    return reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw('ios_ospf_interface_loopback_drother.txt'),
        [raw(n) for n in names], captured_names=names, preservation=True, edit_observations=edit)


def test_survivor_counter_increase_refutes_and_enforce_refuses(monkeypatch, tmp_path):
    result, plan, observed = counter_survivors(monkeypatch)
    finding = next(f for f in result.preservation['findings'] if f['peer'] == '10.100.255.2/GigabitEthernet5')
    assert finding['status'] == 'REFUTED' and finding['evidence_scope'] == 'points'
    assert finding['in_scope'] and finding['exclusion_reason'] is None
    assert finding['evidence']['counter'] == {'field': 'state_changes', 'values': [6, 7],
                                            'reads': [0, 1], 'direction': 'increase'}
    assert 'PRESERVATION_REFUTED' in result.codes
    assert 'counter rose from 6 at read 0 to 7 at read 1' in finding['detail']
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                  'observations': [o.to_dict() for o in observed]}]
    decided_run(tmp_path, monkeypatch, sealed, fragments)
    with pytest.raises(AnsibleError, match='PRESERVATION_REFUTED'):
        action(enforce_action, monkeypatch).run()


def test_survivor_counter_decrease_is_unknown(monkeypatch):
    result, _, _ = counter_survivors(monkeypatch, [10, 9, 9])
    finding = next(f for f in result.preservation['findings'] if f['peer'] == '10.100.255.2/GigabitEthernet5')
    assert finding['status'] == 'UNKNOWN' and finding['evidence_scope'] == 'none'
    assert finding['exclusion_reason'] == 'counter_reset_in_window' and not finding['in_scope']
    assert finding['evidence']['counter']['direction'] == 'decrease'
    preservation.validate_result(result.preservation, result.status, result.codes)


def test_reset_cannot_hide_a_later_counter_refutation(monkeypatch):
    result, _, _ = counter_survivors(monkeypatch, [10, 9, 10])
    finding = next(f for f in result.preservation['findings'] if f['peer'] == '10.100.255.2/GigabitEthernet5')
    assert finding['status'] == 'REFUTED' and finding['evidence']['counter']['reads'] == [1, 2]
    assert 'PRESERVATION_REFUTED' in result.codes


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_conditional_health_fields_survive_publication(monkeypatch, tmp_path, platform):
    local, peer, interface = (
        ('ios_ospf_interface_loopback_drother.txt', 'ios_ospf_neighbor_detail_2way_drother.txt', 'GigabitEthernet2')
        if platform == IOS else ('eos_ospf_interface_drother.json', 'eos_ospf_neighbor_detail_2ways.json', 'Ethernet9'))
    result, plan, observed = reconcile(monkeypatch, platform, [interface], raw(local), [raw(peer)]*3, preservation=True)
    findings = result.preservation['findings']
    assert len(findings) == 2 and all(f['status'] == 'HEALTHY_AT_READ' for f in findings)
    assert {f['evidence']['fields']['state'] for f in findings} == {'FULL', '2WAY'}
    assert all(set(f['evidence']['fields']) == {'state', 'pair_role', 'kind'} for f in findings)
    preservation.validate_result(result.preservation, result.status, result.codes)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                  'observations': [o.to_dict() for o in observed]}]
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    artifact.write(tmp_path, 'conditional', result, body, {})
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_unhealthy_endpoint_cannot_be_relabelled_healthy():
    result, _, _ = bgp_survivors(state='remote_shutdown')
    report = result.preservation
    finding = next(f for f in report['findings'] if f['status'] == 'UNKNOWN')
    finding.update(status='HEALTHY_AT_READ', claim='healthy_at_read', evidence_scope='point',
                   in_scope=True, exclusion_reason=None)
    report['counts']['healthy_at_read'] += 1
    report['counts']['unknown'] -= 1
    with pytest.raises(ValueError, match='healthy at read contradicts'):
        preservation.validate_result(report, result.status, result.codes)


def test_counter_refutation_cannot_be_relabelled_unknown(monkeypatch):
    result, _, _ = counter_survivors(monkeypatch)
    report = result.preservation
    finding = next(f for f in report['findings'] if f['status'] == 'REFUTED')
    finding.update(status='UNKNOWN', evidence_scope='none', in_scope=False,
                   exclusion_reason='no_certified_age_witness')
    report['counts']['refuted'] -= 1
    report['counts']['unknown'] += 1
    with pytest.raises(ValueError, match='contradicts its retained counter'):
        preservation.validate_result(report, 'FAIL', [code for code in result.codes if code != 'PRESERVATION_REFUTED'])


def test_endpoint_scope_must_be_point_through_enforce(monkeypatch, tmp_path):
    _, _, plan, fragments = ospf_evidence(monkeypatch, EOS)
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    record = spool.read_document(run, 'verdict')
    record['preservation']['findings'][0]['evidence_scope'] = 'interval'
    rewrite_verdict(run, record)
    with pytest.raises(AnsibleError, match='finding evidence scope does not fit its status'):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize('damage', ['fields', 'field', 'values', 'reads', 'direction'])
def test_counter_evidence_has_a_declared_shape(monkeypatch, damage):
    result, _, _ = counter_survivors(monkeypatch)
    counter = next(f['evidence']['counter'] for f in result.preservation['findings'] if f['status'] == 'REFUTED')
    if damage == 'fields':
        counter['extra'] = 'not evidence'
    elif damage == 'field':
        counter['field'] = 'priority'
    elif damage == 'values':
        counter['values'] = [True, 7]
    elif damage == 'reads':
        counter['reads'] = [1, 0]
    else:
        counter['direction'] = 'decrease'
    with pytest.raises(ValueError):
        preservation.validate_result(result.preservation, result.status, result.codes)


def test_health_evidence_rejects_undeclared_fields(monkeypatch):
    result, _, _, _ = ospf_evidence(monkeypatch, EOS)
    finding = result.preservation['findings'][0]
    finding['evidence']['fields']['other'] = 'not health evidence'
    with pytest.raises(ValueError, match='retained health fields'):
        preservation.validate_result(result.preservation, result.status, result.codes)


def test_refute_capture_unknown_role_cannot_claim_health(monkeypatch):
    result, _, _ = counter_survivors(monkeypatch)
    finding = next(f for f in result.preservation['findings'] if f['peer'] == '10.100.255.3/GigabitEthernet5')
    assert finding['status'] == 'UNKNOWN' and finding['exclusion_reason'] == 'record_age_needs_baseline'
    assert finding['evidence']['fields'] == {'state': '2WAY', 'pair_role': 'DROTHER/NONE', 'kind': 'adjacency'}
    preservation.validate_result(result.preservation, result.status, result.codes)


@pytest.mark.parametrize('damage', ['claim', 'start', 'excluded'])
def test_endpoint_claim_cannot_describe_window_health(damage):
    result, _, _ = bgp_survivors()
    finding = result.preservation['findings'][0]
    if damage == 'claim':
        finding['claim'] = 'healthy_before_implies_healthy_after'
    elif damage == 'start':
        finding['healthy_at_start'] = 'PROVEN'
    else:
        finding.update(in_scope=False, exclusion_reason='no_certified_age_witness')
    with pytest.raises(ValueError):
        preservation.validate_result(result.preservation, result.status, result.codes)


def test_unreadable_counter_cannot_refute_a_survivor(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]
    peer = '10.100.255.2/GigabitEthernet5'

    def unreadable(observed):
        rounds = []
        for number, acquisition in enumerate(observed[1].rounds):
            value = _plain(acquisition.value)
            value[peer]['state_changes'] = 10 + number
            part = c.Unreadable(peer, frozenset({'state_changes'}), 'unknown_word', 'unread', 'a readable counter')
            rounds.append(replace(acquisition, value=c.ParseResult(value, (part,))))
        observed[1] = replace(observed[1], rounds=tuple(rounds))
        return observed

    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw('ios_ospf_interface_loopback_drother.txt'),
        [raw(n) for n in names], captured_names=names, preservation=True, edit_observations=unreadable)
    finding = next(f for f in result.preservation['findings'] if f['peer'] == peer)
    assert finding['status'] == 'HEALTHY_AT_READ' and finding['evidence']['counter'] is None
    assert 'PRESERVATION_REFUTED' not in result.codes


def test_ospf_preservation_scope_retains_requested_count():
    from ospf_set_gate import CATEGORY, CELL

    assert CATEGORY.preservation.scope(CELL, 2) == '2 OSPF neighbors present at read'
    assert CATEGORY.preservation.scope(CELL) == 'OSPF neighbors present at read'
