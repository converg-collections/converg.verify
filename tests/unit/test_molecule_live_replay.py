# SPDX-License-Identifier: GPL-3.0-or-later
"""The README quotes decisions replayed from the live Molecule run's stored inputs."""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, verdict

FIXTURES = Path(__file__).parent / 'fixtures/molecule-2026-10-21'
README = Path(__file__).resolve().parents[2] / 'extensions/molecule/README.md'


def replay(platform, tmp_path):
    stored = json.loads((FIXTURES / f'swapped_replay_{platform}.json').read_text())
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
    for key in ('status', 'failure_codes', 'preservation'):
        assert projected[key] == original[key]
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


@pytest.mark.parametrize('platform', ['eos', 'ios'])
def test_readme_quotes_the_swapped_order_replay(platform, tmp_path):
    line = 'converg FAIL: ' + replay(platform, tmp_path).summary
    print(line)
    assert line in README.read_text(), line


def test_swapped_order_replays_keep_the_same_explanation(tmp_path):
    causes = []
    for platform in ('eos', 'ios'):
        decision = replay(platform, tmp_path)
        (failure,) = [finding for finding in decision.findings if finding.status == 'failed']
        cause = f'{failure.code}: {failure.detail}'
        assert decision.summary.startswith(cause + '; ')
        causes.append(cause)
    # Extra decoded fields can add context, but the judged V1 failure stays unchanged.
    assert causes[0] == causes[1]
