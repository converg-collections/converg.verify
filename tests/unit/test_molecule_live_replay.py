# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay retained live runs and explicitly updated historical inputs."""
import hashlib
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    categories,
    deciding,
    proof,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

FIXTURES = Path(__file__).parent / 'fixtures/molecule-2026-10-21'
# The IOS run used cisco.ios.ios_vrf_global and cisco.ios.ios_l3_interfaces, whose plan now
# needs a proof section.
STALE_IOS = 'the stored IOS live recording predates the proof contract; it must be recorded again on a device'
PREDATES = ('sealed plan integrity failed: the plan predates the converg.proof.v2 proof contract; '
            'capture the run again with this converg version')
README = Path(__file__).resolve().parents[2] / 'extensions/molecule/README.md'


# The live run had no baseline and predates the kept address and VRF deletion fields.
# Current projections render their scope and state which configuration was not compared.
LIVE_SCOPE = 'VRF interfaces outside intent'
KEPT_SCOPE = 'VRF interfaces outside intent; interfaces must keep their primary IPv4 address unless the play sets it'
NOT_COMPARED = (' Kept configuration fields are not compared: no baseline; '
                'add the converg.verify.baseline play before the first change.')


def live_preservation(report, platform):
    """The replayed report in the live run's words, after checking each difference is the expected one."""
    report = json.loads(json.dumps(report))
    assert KEPT_SCOPE in report['scope']
    report['scope'] = report['scope'].replace(KEPT_SCOPE, LIVE_SCOPE).replace(
        'VRFs outside intent must not start being deleted in', 'VRFs outside intent in')
    for finding in report['findings']:
        unread = finding['evidence'].get('unreadable', [])
        if 'parent_being_deleted' in unread:
            assert platform == 'ios' and finding['peer'] in {
                'GigabitEthernet2', 'GigabitEthernet3', 'GigabitEthernet4', 'GigabitEthernet5', 'Loopback0'}
            assert unread == ['parent_being_deleted']
            del finding['evidence']['unreadable']
        if finding['category'] in ('vrf', 'vrf_interface') and finding['peer'] is not None:
            assert finding['detail'].endswith(NOT_COMPARED), finding['detail']
            finding['detail'] = finding['detail'][:-len(NOT_COMPARED)]
    return report


def current_inputs(platform):
    """SYNTHETIC current-contract copy of the provenance-tracked recording.

    Add the parent dependency to each interface claim and rederive its rows.
    EOS's retained state is explicitly up: reproject that observed state into
    being_deleted, without assuming a missing parent is healthy. No read, round,
    obligation, or device value is invented.
    """
    stored = json.loads((FIXTURES / f'swapped_replay_{platform}.json').read_text())
    plan, fragments = stored['plan'], stored['fragments']
    table = next(item['read'] for item in plan['reads'] if item['read_id'] == 'vrf.table' and item['cell'] == {})
    for item in plan['obligations']:
        if item['category'] == 'vrf_interface':
            item['reads'].append(table)
            item['rows'] = [row.to_dict() for row in categories.get(item['category']).rows(Obligation(**item))]
    if platform == 'eos':
        for fragment in fragments:
            for observation in fragment['observations']:
                if observation['read'] == table:
                    for acquisition in observation['rounds']:
                        for record in acquisition['value']['vrfs'].values():
                            assert record['state'] == 'up'
                            record['being_deleted'] = False
    payload = {key: value for key, value in plan.items() if key != 'digest'}
    plan['digest'] = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    for fragment in fragments:
        fragment['plan_digest'] = plan['digest']
    return stored


@pytest.mark.parametrize('platform', ['eos', 'ios'])
def test_stored_plans_without_parent_checks_are_rejected(platform):
    stored = json.loads((FIXTURES / f'swapped_replay_{platform}.json').read_text())
    decision = deciding.reconcile(stored['plan'], stored['fragments'])
    if platform == 'ios':
        # The IOS plan has verified ios_vrf_global rows and no proof section: refused first.
        assert decision.codes == ['INTEGRITY_FAILED', 'NO_VERIFIABLE_INTENT']
        assert decision.summary.startswith('INTEGRITY_FAILED: ' + PREDATES)
    else:
        assert decision.status == 'FAIL' and decision.codes == ['INTEGRITY_FAILED', 'EVIDENCE_UNAVAILABLE']
        # The claim whose rows predate the parent checks fails the row check, and the obligation
        # comparison names the same claim as changed from the one its intent derives. No other
        # finding counts as proven, since the obligations differ from their intents.
        assert all((item.status, item.code) == ('failed', 'INTEGRITY_FAILED') for item in decision.findings)
        [altered] = [item for item in decision.findings
                     if item.detail == 'sealed obligation rows differ from the admitted derivation']
        changed = (f'the sealed obligations differ from their intents: obligation {altered.obligation_id} '
                   'is changed from the one the sealed intents derive')
        assert ('INTEGRITY_FAILED', changed) in decision.problems
    body, _ = deciding.build_body_and_counts(stored['plan'], stored['fragments'])
    with pytest.raises(artifact.ArtifactError, match='altered obligation rows'):
        artifact.recomputed_result(decision, body)
    if platform == 'ios':
        # Repairing only the missing parent reads/rows and their plan digest keeps the same
        # observations, but cannot give the plan the proof section it never had.
        repaired = current_inputs(platform)
        assert repaired['fragments'][0]['observations'] == stored['fragments'][0]['observations']
        refused = deciding.reconcile(repaired['plan'], repaired['fragments'])
        assert refused.codes == ['INTEGRITY_FAILED', 'NO_VERIFIABLE_INTENT']
        assert refused.summary.startswith('INTEGRITY_FAILED: ' + PREDATES)


def replay(platform, tmp_path):
    stored = current_inputs(platform)
    plan, fragments = stored['plan'], stored['fragments']
    decision = deciding.reconcile(plan, fragments, run_id=plan['run_id'])
    body, _counts = deciding.build_body_and_counts(plan, fragments)
    projected = artifact.recomputed_result(decision, body)
    assert projected['summary'] == decision.summary
    assert projected['scope'] == decision.scope
    assert decision.status == 'FAIL' and decision.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'set the address after the interface joins the VRF' in decision.summary
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    original = json.loads((FIXTURES / f'swapped_order_{platform}.json').read_text())
    for key in ('status', 'failure_codes'):
        assert projected[key] == original[key]
    assert live_preservation(projected['preservation'], platform) == original['preservation']
    # Keep the live scope's facts, but render their descriptions with the current code.
    intent = projected['scope']['intent']
    assert {key: value for key, value in intent.items() if key != 'domain'} == {
        key: value for key, value in original['scope']['intent'].items() if key != 'domain'}
    assert intent['domain'] == verdict.render_domains(intent['domains'])
    assert projected['scope']['unclaimed'] == original['scope']['unclaimed']
    assert [finding.to_dict() for finding in decision.findings if finding.status == 'failed'] == original['failed_findings']
    written = artifact.write(tmp_path / platform, plan['run_id'], decision, body, runtime={})
    evidence = json.loads(written.path.read_text())
    assert evidence['observations'] == [item for fragment in stored['fragments'] for item in fragment['observations']]
    for key in ('status', 'failure_codes', 'scope', 'summary'):
        assert evidence['result'][key] == projected[key]
    assert evidence['result']['summary'] == verdict.bounded_summary(
        decision.summary.split('; scope: ', 1)[0], decision.scope, decision.preservation)
    return decision


@pytest.mark.parametrize('platform', ['eos', pytest.param('ios', marks=pytest.mark.xfail(strict=True, reason=STALE_IOS))])
def test_readme_quotes_the_swapped_order_replay(platform, tmp_path):
    line = 'converg FAIL: ' + replay(platform, tmp_path).summary
    print(line)
    assert line in README.read_text(), line


def replay_cause(platform, tmp_path):
    decision = replay(platform, tmp_path)
    (failure,) = [finding for finding in decision.findings if finding.status == 'failed']
    cause = f'{failure.code}: {failure.detail}'
    assert decision.summary.startswith(cause + '; ')
    return cause


def test_the_eos_swapped_order_replay_states_its_failure_first(tmp_path):
    assert replay_cause('eos', tmp_path)


@pytest.mark.xfail(strict=True, reason=STALE_IOS)
def test_swapped_order_replays_keep_the_same_explanation(tmp_path):
    causes = [replay_cause(platform, tmp_path) for platform in ('eos', 'ios')]
    # Extra decoded fields can add context, but the judged V1 failure stays unchanged.
    assert causes[0] == causes[1]


NOVEMBER_FIXTURES = Path(__file__).parent / 'fixtures/molecule-2026-11-17'
# These IOS runs were recorded without a proof section, and both their VRF and their L3
# actions now need one.
STALE_NOVEMBER = 'the November IOS live recordings predate the proof contract; they must be recorded again on a device'
NOVEMBER_RUNS = (
    'floor-clean-converge', 'floor-clean-idempotence',
    'newest-clean-converge', 'newest-clean-idempotence',
    'floor-stray-converge', 'newest-stray-converge',
    'floor-swapped-converge', 'newest-swapped-converge',
)


# A refused recording has no preservation report, so the replay stops at that key.
@pytest.mark.xfail(strict=True, raises=KeyError, reason=STALE_NOVEMBER)
@pytest.mark.parametrize('name', NOVEMBER_RUNS)
def test_november_ios_live_recordings_replay_without_changes(name, tmp_path):
    stored = json.loads((NOVEMBER_FIXTURES / f'{name}.json').read_text())
    plan, fragments = stored['plan'], stored['fragments']
    decision = deciding.reconcile(plan, fragments, run_id=plan['run_id'])
    body, _counts = deciding.build_body_and_counts(plan, fragments)
    projected = artifact.recomputed_result(decision, body)
    assert {key: projected[key] for key in stored['expected']} == stored['expected']
    assert len(plan['obligations']) == 6
    assert sum(len(fragment['observations']) for fragment in fragments) == 7
    written = artifact.write(tmp_path / name, plan['run_id'], decision, body, runtime={})
    evidence = json.loads(written.path.read_text())
    assert evidence['observations'] == [item for fragment in fragments for item in fragment['observations']]
    assert evidence['preservation'] == stored['expected']['preservation']
    for key in ('status', 'failure_codes', 'summary', 'scope'):
        assert evidence['result'][key] == stored['expected'][key]
    if 'swapped' in name:
        assert 'converg FAIL: ' + projected['summary'] in README.read_text()


@pytest.mark.parametrize('name', NOVEMBER_RUNS)
def test_november_ios_live_recordings_are_refused_until_recorded_again(name):
    stored = json.loads((NOVEMBER_FIXTURES / f'{name}.json').read_text())
    plan, fragments = stored['plan'], stored['fragments']
    assert 'proof' not in plan
    assert {row['action'] for row in plan['coverage'] if row['disposition'] == 'verified'
            and proof.is_migrated(row['action'])} == {'cisco.ios.ios_vrf_global', 'cisco.ios.ios_l3_interfaces'}
    decision = deciding.reconcile(plan, fragments, run_id=plan['run_id'])
    assert decision.status == 'FAIL' and decision.codes == ['INTEGRITY_FAILED', 'NO_VERIFIABLE_INTENT']
    assert decision.summary.startswith('INTEGRITY_FAILED: ' + PREDATES)
    # The recording itself is kept as it was.
    assert stored['expected']['status'] == ('PASS' if 'clean' in name else 'FAIL')
