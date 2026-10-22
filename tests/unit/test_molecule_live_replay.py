# SPDX-License-Identifier: GPL-3.0-or-later
"""The README quotes decisions replayed from the live Molecule run's stored inputs."""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, verdict

FIXTURES = Path(__file__).parent / 'fixtures/molecule-2026-10-21'
README = Path(__file__).resolve().parents[2] / 'extensions/molecule/README.md'


def replay(platform):
    stored = json.loads((FIXTURES / f'swapped_replay_{platform}.json').read_text())
    plan, fragments = stored['plan'], stored['fragments']
    decision = deciding.reconcile(plan, fragments, run_id=plan['run_id'])
    body, _counts = deciding.build_body_and_counts(plan, fragments)
    projected = artifact.recomputed_result(decision, body)
    assert projected['summary'] == decision.summary
    assert decision.status == 'FAIL' and decision.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'set the address after the interface joins the VRF' in decision.summary
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    original = json.loads((FIXTURES / f'swapped_order_{platform}.json').read_text())
    for key in ('status', 'failure_codes', 'scope', 'preservation'):
        assert projected[key] == original[key]
    return decision.summary


@pytest.mark.parametrize('platform', ['eos', 'ios'])
def test_readme_quotes_the_swapped_order_replay(platform):
    line = 'converg FAIL: ' + replay(platform)
    assert line in README.read_text(), line


def test_swapped_order_replays_keep_the_same_explanation():
    assert replay('eos').split('; scope: ', 1)[0] == replay('ios').split('; scope: ', 1)[0]
