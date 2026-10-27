# SPDX-License-Identifier: GPL-3.0-or-later
"""The README quotes decisions replayed from the live Molecule run's stored inputs."""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, verdict

FIXTURES = Path(__file__).parent / 'fixtures/molecule-2026-10-21'
README = Path(__file__).resolve().parents[2] / 'extensions/molecule/README.md'


# The live run had no baseline and predates the kept address on VRF interfaces. Current code
# renders that scope phrase and says on each VRF interface finding that the address was not compared.
LIVE_SCOPE = 'VRF interfaces outside intent'
KEPT_SCOPE = 'VRF interfaces outside intent; interfaces must keep their primary IPv4 address unless the play sets it'
NOT_COMPARED = (' Kept configuration fields are not compared: no baseline; '
                'add the converg.verify.baseline play before the first change.')


def live_preservation(report):
    """The replayed report in the live run's words, after checking each difference is the expected one."""
    report = json.loads(json.dumps(report))
    assert KEPT_SCOPE in report['scope']
    report['scope'] = report['scope'].replace(KEPT_SCOPE, LIVE_SCOPE)
    for finding in report['findings']:
        if finding['category'] == 'vrf_interface' and finding['peer'] is not None:
            assert finding['detail'].endswith(NOT_COMPARED), finding['detail']
            finding['detail'] = finding['detail'][:-len(NOT_COMPARED)]
    return report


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
    for key in ('status', 'failure_codes'):
        assert projected[key] == original[key]
    assert live_preservation(projected['preservation']) == original['preservation']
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
