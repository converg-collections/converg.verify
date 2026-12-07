"""External task edits exercised through real Ansible actions and callback.

Each case runs a real playbook whose hostile task edits stored evidence at one
point between converg's actions, and checks that the next converg action
refuses the edit and names the document it refuses.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import deciding
from test_persistent_replay_integration import CAPTURES, replay, run_playbook  # noqa: F401

EDIT = Path(__file__).with_name('support') / 'edit_evidence.py'
FAILING_CHANGE = {'flags', 'delete', 'verdict_fail'}
BEFORE_SEAL = {'flags', 'delete'}
AFTER_SEAL = {'early_plan'}
AFTER_OBSERVE = {'value', 'rounds', 'plan', 'stream', 'extra', 'unobserved'}
AFTER_DECIDE = {'timing', 'verdict', 'verdict_fail', 'evidence'}
# Edits that converg refuses even without the controller's anchors, through another
# check. They stay as rejection tests; the verdict is not recomputed from them.
REFUSED_WITHOUT_LEDGER = {'rounds', 'delete', 'extra', 'verdict'}
# The document each refusal must name.
NAMES = {'value': 'observations_', 'rounds': 'observations_', 'timing': 'observations_',
         'plan': 'plan differs from the bytes the controller anchored', 'early_plan': 'plan', 'flags': 'tasks', 'stream': 'tasks',
         'extra': 'observations_', 'unobserved': 'observations_', 'verdict': 'verdict',
         'verdict_fail': 'verdict', 'evidence': 'evidence', 'censored': 'no_log'}


def direct_tasks(playbook, root, case):
    hostile = {'name': 'Edit retained evidence', 'ansible.builtin.command': {
        'argv': [sys.executable, str(EDIT), str(root), case]}}
    tasks = []
    if case in FAILING_CHANGE:
        playbook[0]['tasks'].append({'ansible.builtin.fail': {'msg': 'deliberate failure'},
                                     'ignore_errors': True})
    if case in BEFORE_SEAL:
        tasks.append(hostile)
    tasks.append({'name': 'Seal', 'converg.verify.seal': {'preservation': False},
                  'register': 'sealed'})
    if case in AFTER_SEAL:
        tasks.append(hostile)
    observe = {'name': 'Observe', 'converg.verify.observe': {},
               'loop': '{{ sealed.converg_devices }}',
               'loop_control': {'loop_var': 'device'}, 'delegate_to': '{{ device }}',
               'no_log': case == 'censored'}
    if case == 'unobserved':
        observe['when'] = "device != 'ios-02'"
    tasks.append(observe)
    if case in AFTER_OBSERVE:
        tasks.append(hostile)
    tasks.append({'name': 'Decide', 'converg.verify.decide': {
        'artifact_dir': str(root / 'evidence')}, 'register': 'decision'})
    if case in AFTER_DECIDE:
        tasks.append(hostile)
    tasks.append({'name': 'Enforce', 'converg.verify.enforce': {
        'mode': 'audit' if case == 'verdict_fail' else 'enforce'}, 'register': 'enforced'})
    tasks.append({'name': 'Export the enforce result', 'ansible.builtin.copy': {
        'content': '{{ enforced | to_nice_json }}', 'dest': str(root / 'enforced.json'),
        'mode': '0600'}})
    playbook[1]['tasks'] = tasks


def edited_inputs(run):
    """The plan and fragments exactly as the edit left them on disk."""
    plan = json.loads((run.run / 'plan.json').read_bytes())
    fragments = [json.loads(path.read_bytes()) for path in sorted(run.run.glob('observations_*.json'))]
    return plan, fragments


def evidence_observations(run):
    paths = list((run.root / 'evidence').glob('*.json'))
    return json.loads(paths[0].read_bytes())['observations'] if paths else []


def use_fixture(replay, case):  # noqa: F811
    directory = replay.root / 'fixtures'
    directory.mkdir()
    source = 'ios_bgp_summary_idle.txt' if case == 'value' else 'ios_bgp_summary_established.txt'
    raw = (CAPTURES / source).read_text()
    # Synthetic age forces three complete rounds for the reorder regression.
    (directory / 'ios_bgp_summary_established.txt').write_text(raw.replace('00:01:57', '00:00:00'))
    # The neighbor detail read is replayed from its own capture, unchanged.
    (directory / 'bgp_timer').mkdir()
    detail = 'bgp_timer/no_timer_detail.txt'
    (directory / detail).write_bytes((CAPTURES / detail).read_bytes())
    replay.environment['CONVERG_TEST_FIXTURE_DIR'] = str(directory)


@pytest.mark.parametrize('case', [
    'rounds', 'timing', 'plan', 'early_plan', 'flags', 'delete', 'stream', 'extra',
    'unobserved', 'verdict', 'verdict_fail', 'evidence', 'censored',
    pytest.param('value', marks=pytest.mark.slow),
])
def test_external_edit_is_refused(replay, case):  # noqa: F811
    if case in {'rounds', 'value'}:
        use_fixture(replay, case)
    run = run_playbook(replay, transform=lambda p, r: direct_tasks(p, r, case), timeout=240,
                       devices=2 if case == 'unobserved' else 1)

    # 1. Recomputing the verdict from the edited files gives PASS, so only the
    # anchors can refuse the edit. Edits another check refuses are not recomputed.
    if case in {'value', 'timing', 'unobserved', 'plan'}:
        plan, fragments = edited_inputs(run)
        if case == 'value':
            original = [json.loads(path.read_bytes()) for path in sorted(run.run.glob('observations_*.before'))]
            assert original
            verdict = deciding.reconcile(plan, original, run_id=run.run.name)
            assert verdict.status == 'FAIL'
            # The idle session never settles, so only its deadline may fail the original. A
            # failed read is a broken observation, not the outcome this edit hides.
            assert verdict.codes == ['CONVERGENCE_TIMEOUT'], verdict.findings
        if case == 'plan':
            # The policy and every claim that takes it now ask for one sample instead of more.
            before = json.loads((run.run / 'plan.before').read_bytes())
            assert before['sampling_policy']['required_samples'] > 1
            assert plan['sampling_policy']['required_samples'] == 1
            assert any(item['required_samples'] == 1 for item in plan['obligations'])
        assert deciding.reconcile(plan, fragments, run_id=run.run.name).status == 'PASS'
    elif case == 'stream':
        plan, fragments = edited_inputs(run)
        assert deciding.reconcile(plan, fragments, run_id=run.run.name).status == 'PASS'
        assert (run.run / 'tasks.before').read_bytes() != (run.run / 'tasks.jsonl').read_bytes()
    elif case == 'flags':
        # The seal built its plan from the edited stream, so the failure is gone from it.
        before = [json.loads(line) for line in (run.run / 'tasks.before').read_text().splitlines()]
        assert any(record['failed'] for record in before)
        plan, _ = edited_inputs(run)
        assert not any(problem['code'] == 'AUTOMATION_FAILED' for problem in plan['problems'])

    # 2. The play fails and says why, naming the document.
    assert run.process.returncode != 0, run.output
    if case == 'delete':
        assert 'sequence' in run.output or 'INTEGRITY_FAILED' in run.output
        return
    assert 'INTEGRITY_FAILED' in run.output, run.output
    assert NAMES[case] in run.output, run.output
    # 3. No PASS anywhere.
    assert not re.search(r'converg PASS|"converg_status": "PASS"|"status": "PASS"', run.output)
    if case == 'early_plan':
        assert not (run.root / 'rpc.jsonl').exists()
    # 4. When the edit precedes decide, the published verdict leads with the code.
    if case in AFTER_OBSERVE or case == 'censored':
        verdict = json.loads((run.run / 'verdict.json').read_text())
        assert verdict['status'] == 'FAIL'
        assert verdict['failure_codes'][0] == 'INTEGRITY_FAILED'
        if case == 'censored':
            assert 'no_log' in verdict['summary']
    # 5. The evidence file never carries the edited device values.
    if case in {'value', 'rounds', 'unobserved'}:
        _, fragments = edited_inputs(run)
        edited = [observation for fragment in fragments for observation in fragment['observations']
                  if case != 'unobserved' or fragment['device'] == 'ios-02']
        recorded = evidence_observations(run)
        assert not any(observation in recorded for observation in edited)
    if case in AFTER_DECIDE:
        # The edited file differs from what the controller anchored; the line says so.
        line = re.search(r'converg evidence: run \S+ head \S+ evidence \S+ sha256 (\S+)', run.output)
        assert line is not None, run.output
        if case == 'evidence':
            evidence = next((run.root / 'evidence').glob('*.json')).read_bytes()
            assert hashlib.sha256(evidence).hexdigest() != line[1]


def test_control_run_publishes_witness_and_matches_role(replay):  # noqa: F811
    run = run_playbook(replay, transform=lambda p, r: direct_tasks(p, r, 'control'), timeout=240)
    assert run.process.returncode == 0, run.output
    verdict = json.loads((run.run / 'verdict.json').read_text())
    assert verdict['status'] == 'PASS'
    enforced = json.loads((run.root / 'enforced.json').read_text())
    line = re.search(r'converg evidence: run (\S+) head (\S+) evidence (\S+) sha256 (\S+) '
                     r'hardening=(\S+)', run.output)
    assert line is not None, run.output
    assert enforced['converg_evidence_head'] == line[2]
    assert enforced['converg_anchors']['evidence'] == line[4]
    assert enforced['converg_hardening'] == line[5] == 'nondumpable'
    assert set(enforced['converg_anchors']) == {
        'run', 'seal', 'plan', 'verdict', 'evidence',
        *(path.stem for path in run.run.glob('observations_*.json'))}
    seal = json.loads((run.run / 'seal.json').read_text())
    assert enforced['converg_task_checkpoint'] == {
        'record_count': seal['record_count'], 'sha256': seal['tasks_sha256']}

    # The same inputs through the role give the same evidence, timing aside. The
    # role's own two localhost tasks before seal are the only other difference.
    role = run_playbook(replay, scenario='role', preservation=False)
    assert role.process.returncode == 0, role.output
    role_tasks = {'ansible.builtin.include_role', 'ansible.builtin.validate_argument_spec'}

    def comparable(path, original):
        text = path.read_text().replace(path.stem.removeprefix('converg-'), 'RUN')
        evidence = json.loads(text)
        for observation in evidence['observations']:
            for acquisition in observation['rounds']:
                acquisition.pop('timing')
        evidence['preservation']['context'].pop('started_monotonic')
        seal = json.loads((original.run / 'seal.json').read_text())
        source = evidence['proof']['source']
        assert source.pop('capture') == {key: seal[key] for key in ('record_count', 'tasks_sha256')}
        records = (original.run / 'tasks.jsonl').read_bytes().splitlines()
        for record in source['records']:
            assert record.pop('sha256') == hashlib.sha256(records[record['sequence'] - 1]).hexdigest()
        assert evidence['envelope']['coverage'] == evidence['coverage']
        evidence['envelope']['coverage'] = [row for row in evidence['coverage'] if row['action'] not in role_tasks]
        evidence['coverage'] = [item for item in evidence['coverage']
                                if item['action'] not in role_tasks]
        return evidence

    direct, = (run.root / 'evidence').glob('*.json')
    by_role, = (role.root / 'evidence').glob('*.json')
    assert comparable(direct, run) == comparable(by_role, role)
