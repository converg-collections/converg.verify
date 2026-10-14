"""The real opening role anchors baseline reads before a stubbed device change."""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, baseline, deciding
from test_persistent_replay_integration import _replay, run_playbook


@pytest.fixture
def replay(tmp_path):
    yield from _replay(tmp_path, direct_execution=False)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_baseline_role_anchors_and_replays(replay, vendor):
    def opening(playbook, root):
        playbook.insert(0, {'name': 'Read before the change', 'hosts': f'{vendor}-01',
                            'gather_facts': False, 'roles': ['converg.verify.baseline']})
    run = run_playbook(replay, vendor=vendor, transform=opening)
    assert run.process.returncode == 0, run.output
    plan = json.loads((run.run / 'plan.json').read_text())
    name = baseline.document_name(run.host)
    document = json.loads((run.run / f'{name}.json').read_text())
    assert plan['baseline'][run.host]['sha256'] == baseline.digest(document)
    assert plan['baseline'][run.host]['read_ended_monotonic'] <= plan['preservation']['started_monotonic']
    public = json.loads((run.root / 'published.json').read_text())
    evidence = json.loads((run.root / 'evidence' / public['artifact']['filename']).read_text())
    assert evidence['baseline'] == [document]
    fragments = [json.loads(path.read_text()) for path in run.run.glob('observations_*.json')]
    result = deciding.reconcile(plan, fragments, baseline=[document])
    body, counts = deciding.build_body_and_counts(plan, [*fragments, document])
    recomputed = artifact.recomputed_result(result, body)
    assert all(public[key] == value for key, value in recomputed.items())
    assert all(public['counts'][key] == value for key, value in counts.items())
    assert f'deletions covered on {run.host} (baseline)' in public['summary']
    # The final ledger head is independently recomputed from all anchored documents.
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    witness = spool.parse_evidence_line(run.output)
    checked = spool.recompute_witness(run.run, run.root / 'evidence' / public['artifact']['filename'])
    assert checked['head'] == witness['head']
    assert checked['documents'][name] == plan['baseline'][run.host]['sha256']
