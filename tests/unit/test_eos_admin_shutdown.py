"""Local and remote shutdown captures reach reconciliation and real enforcement."""
import hashlib
import json
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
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
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / 'fixtures'
PLATFORM = 'arista.eos.eos'
PEER = '10.100.253.1'


def shutdown_run(raw):
    task = bgp_task(1, 'eos-01', PEER, '65001', '65002')
    task['fields'] = adapters.for_action(task['action']).extract({
        'state': 'merged', 'config': {'as_number': '65002', 'neighbor': [
            {'neighbor_address': PEER, 'remote_as': '65001', 'shutdown': True}]}})
    policy = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=4)
    plan = planning.build_plan([task], HOSTVARS, sampling_policy=policy, preservation_enabled=False)
    plan.run_id = 'eos-admin'
    plan.observation_started_at = 0
    assert not plan.problems
    clock = Clock()
    observations, _ = observing.observe_device('eos-01', packs.for_platform(PLATFORM),
        [i.to_dict() for i in plan.obligations],
        lambda command, timeout: (FIXTURES / 'eos_clock_silent.json').read_text() if command == 'show clock | json' else raw,
        reads=plan.reads, policy=policy, now=clock.now, sleep=clock.sleep)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'eos-01', 'plan_digest': plan.digest(),
                'observations': [o.to_dict() for o in observations]}
    return plan, sealed, fragment, observations


@pytest.mark.parametrize('fixture,state,status', [
    ('eos_bgp_summary_admin_down.json', 'Idle (Admin)', 'PASS'),
    ('eos_bgp_summary_remote_shutdown.json', 'Idle', 'FAIL'),
])
def test_eos_shutdown_capture_reconciles_and_enforces(tmp_path, monkeypatch, fixture, state, status):
    raw = (FIXTURES / fixture).read_text()
    parsed = bindings.declared_read(PLATFORM, 'bgp.summary').parse(raw)
    assert parsed.value['neighbors'][PEER]['state'] == state
    assert parsed.unreadable == ()
    plan, sealed, fragment, observations = shutdown_run(raw)
    session = next(i for i in plan.obligations if i.kind == bgp.SESSION_ADMIN_DOWN)
    index = FactIndex(plan.reads, observations, plan.obligations)
    fact = index.history(session)[-1].family.get(session.subject)
    row = next(r for r in bgp.rows_for(session) if r.field == 'state')
    assert engine.evaluate_row(row, fact).status is (c.RowStatus.PROVEN if status == 'PASS' else c.RowStatus.REFUTED)
    assert deciding.reconcile(sealed, [fragment]).status == status
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
        assert spool.read_document(run, 'verdict')['status'] == status
        if status == 'PASS':
            assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
        else:
            with pytest.raises(AnsibleError):
                action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_unknown_idle_reason_is_unreadable(tmp_path, monkeypatch):
    payload = json.loads((FIXTURES / 'eos_bgp_summary_admin_down.json').read_text())
    payload['vrfs']['default']['peers'][PEER]['peerStateIdleReason'] = 'FutureReason'
    raw = json.dumps(payload)
    parsed = bindings.declared_read(PLATFORM, 'bgp.summary').parse(raw)
    assert parsed.unreadable == (c.Unreadable(PEER, frozenset({'state'}), 'unknown_word',
                                            'FutureReason', 'P-E-BGP-idle-reason'),)
    plan, sealed, fragment, observations = shutdown_run(raw)
    session = next(i for i in plan.obligations if i.kind == bgp.SESSION_ADMIN_DOWN)
    index = FactIndex(plan.reads, observations, plan.obligations)
    fact = index.history(session)[-1].family.get(session.subject)
    row = next(r for r in bgp.rows_for(session) if r.field == 'state')
    assert engine.evaluate_row(row, fact) == c.RowOutcome(c.RowStatus.UNKNOWN, 'unknown_word')
    # Transient values and stored parts carry the same refusal reason.
    live = {**fragment, 'observations': [o.to_dict() for o in observations]}
    for record, observation in zip(live['observations'], observations):
        for acquisition, source in zip(record['rounds'], observation.rounds):
            acquisition['value'] = c.ParseResult(acquisition['value'], source.value.unreadable)
    assert 'EVIDENCE_UNAVAILABLE' in deciding.reconcile(sealed, [live]).codes
    assert deciding.reconcile(sealed, [fragment]).status == 'FAIL'
    spool.close_run()
    try:
        decided_run(tmp_path, monkeypatch, sealed, [fragment])
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_admin_reason_requires_idle_state():
    payload = json.loads((FIXTURES / 'eos_bgp_summary_admin_down.json').read_text())
    payload['vrfs']['default']['peers'][PEER]['peerState'] = 'Active'
    parsed = bindings.declared_read(PLATFORM, 'bgp.summary').parse(json.dumps(payload))
    assert parsed.value['neighbors'][PEER]['state'] == 'Idle'


@pytest.mark.parametrize('reason', [None, '', 3, True, {}])
def test_eos_malformed_idle_reason_refuses_read(reason):
    payload = json.loads((FIXTURES / 'eos_bgp_summary_admin_down.json').read_text())
    payload['vrfs']['default']['peers'][PEER]['peerStateIdleReason'] = reason
    with pytest.raises(PackError, match='peerStateIdleReason'):
        bindings.declared_read(PLATFORM, 'bgp.summary').parse(json.dumps(payload))


def unsafe_reason_run():
    payload = json.loads((FIXTURES / 'eos_bgp_summary_admin_down.json').read_text())
    payload['vrfs']['default']['peers'][PEER]['peerStateIdleReason'] = 'FutureReason password=do-not-retain'
    return shutdown_run(json.dumps(payload))


def test_eos_unreadable_diagnostic_keeps_existing_storage_sanitization(tmp_path, monkeypatch):
    _, sealed, fragment, observations = unsafe_reason_run()
    assert observations[0].rounds[0].value.unreadable[0].text == 'FutureReason password=do-not-retain'
    assert fragment['observations'][0]['error'] == 'observation deadline expired'
    assert fragment['observations'][0]['rounds'][0]['parts'][0]['text'] == (
        'FutureReason password=do-not-retain')
    decision = deciding.reconcile(sealed, [fragment])
    assert 'do-not-retain' not in decision.summary
    assert 'unknown_word' in decision.summary and 'FutureReason' not in decision.summary
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
        record = spool.read_document(run, 'verdict')
        assert record['status'] == 'FAIL' and 'INTEGRITY_FAILED' not in record['failure_codes']
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_eos_unreadable_live_summary_keeps_existing_sanitization():
    _, sealed, fragment, observations = unsafe_reason_run()
    for record, observation in zip(fragment['observations'], observations):
        for acquisition, source in zip(record['rounds'], observation.rounds):
            acquisition['value'] = c.ParseResult(acquisition['value'], source.value.unreadable)
    decision = deciding.reconcile(sealed, [fragment])
    assert 'EVIDENCE_UNAVAILABLE' in decision.codes
    assert 'do-not-retain' not in decision.summary
    assert 'unknown_word' in decision.summary and 'FutureReason' not in decision.summary


@pytest.mark.parametrize("name,digest", [
    ('eos_bgp_summary_admin_down.json', '50f743e856a3aa15ab6b4cf23acc15b90d2d4f6250f9eabf0508216550c016f0'),
    ('eos_bgp_summary_remote_shutdown.json', 'bedb8ad3e349176ac42ed1b5b1e9bc02f84f146fa21e84680893a68cd9077308'),
])
def test_eos_shutdown_fixtures_are_captured_bytes(name, digest):
    assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == digest
