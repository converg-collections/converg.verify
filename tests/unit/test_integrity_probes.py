"""Timing and value edits that turn a FAIL into a PASS must fail through the real consumers."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
)
from ios_proof import complete_summary_proof
from read_fixtures import bgp_read, record, timing
from support.ledger import anchor_run
from test_deciding import action, decide_action, enforce_action, seal
from test_device_schedule import PACK, fragment_for, sealed_plan
from test_fact_index import value
from test_observing import Clock
from test_preservation import context, observation

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


def samples(case):
    plan = sealed_plan(planning.SamplingPolicy(overall_horizon=300))
    if case == 'final-bracket':
        item = replace(record(value(), count=0), rounds=(
            Acquisition(0, value('Idle'), timing(100, 100)),
            Acquisition(1, value(seconds=100), timing(105, 105))))
        original = fragment_for(plan, [item])
        edited = deepcopy(original)
        edited['observations'][0]['rounds'][1]['timing'] = timing(209, 209)
    elif case == 'first-bracket':
        from pathlib import Path
        fixtures = Path(__file__).with_name('fixtures')
        idle = (fixtures / 'ios_bgp_summary_idle.txt').read_text()
        healthy = (fixtures / 'ios_bgp_summary_established.txt').read_text().replace(
            '00:01:57', '00:01:40')
        plan = sealed_plan(planning.SamplingPolicy())
        clock = Clock()
        clock.seconds = 135
        calls = []

        def reader(*args):
            calls.append(args)
            return idle if len(calls) == 1 else healthy

        observed, _ = observing.observe_device('ios-01', PACK, plan['obligations'], reader,
            reads=[bgp_read()], policy=planning.SamplingPolicy(), started_at=0,
            now=clock.now, sleep=clock.sleep)
        original = fragment_for(plan, observed)
        edited = deepcopy(original)
        edited['observations'][0]['error'] = None
        edited['observations'][0]['rounds'][0]['timing'].update(
            read_started_monotonic=35, read_ended_monotonic=35)
    elif case == 'bounded-bracket':
        plan['observation_started_at'] = 10
        plan['preservation'] = context()
        seal(plan)
        normalized = value(seconds=100)
        normalized['neighbors'].update(observation('Idle', 5).to_dict()['rounds'][0]['value']['neighbors'])
        original = fragment_for(plan, [record(normalized, count=1, bracket=timing(30, 32))])
        edited = deepcopy(original)
        edited['observations'][0]['rounds'][0]['timing'] = timing(15, 17)
    else:
        original = fragment_for(plan, [record(value('Idle'), count=3)])
        edited = fragment_for(plan, [record(value(), count=3)])
    # Keep independent timer proof aligned with each synthetic timeline, including
    # the forged one. The consumer must still detect the signed-fragment edits.
    base = next(Obligation(**item) for item in plan['obligations'] if item['kind'] == bgp.SESSION_ESTABLISHED)
    for fragment in (original, edited):
        _claim, _detail_read, detail = complete_summary_proof(base, Observation(**fragment['observations'][0]))
        fragment['observations'].append(detail.to_dict())
    seal(plan)
    for fragment in (original, edited):
        fragment['plan_digest'] = plan['digest']
    return plan, original, edited


@pytest.mark.parametrize('case', ['final-bracket', 'first-bracket', 'bounded-bracket'])
@pytest.mark.parametrize('consumer', ['decide', 'enforce'])
def test_an_edit_that_turns_fail_into_pass_is_refused(tmp_path, monkeypatch, case, consumer):
    plan, original, edited = samples(case)
    assert deciding.reconcile(plan, [original]).status == 'FAIL'
    assert deciding.reconcile(plan, [edited]).status == 'PASS'
    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(tmp_path)
    spool.seal_run(run)
    plan = seal({**plan, 'run_id': run.token})
    original['plan_digest'] = edited['plan_digest'] = plan['digest']
    spool.write_document(run, 'plan', plan)
    name = observing.observation_document_name('ios-01')
    written = spool.write_document(run, name, original)
    anchor_run(run)
    if consumer == 'enforce':
        action(decide_action, monkeypatch).run()
        anchor_run(run)
    written.path.write_text(json.dumps(edited))
    if consumer == 'decide':
        result = action(decide_action, monkeypatch).run()['converg_result']
        assert result['status'] == 'FAIL'
        assert result['failure_codes'][0] == 'INTEGRITY_FAILED'
        assert 'observations_' in result['summary']
        # Deliver the new verdict receipt, without re-anchoring the edited fragment.
        verdict_path = run.path / 'verdict.json'
        import hashlib
        spool.anchor_document(run, 'verdict', reported_sha256=hashlib.sha256(verdict_path.read_bytes()).hexdigest())
        artifact_path = next((run.path / 'artifacts').glob('*.json'))
        spool.anchor_file(run, artifact_path, reported_sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest())
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch).run()
    spool.close_run()
