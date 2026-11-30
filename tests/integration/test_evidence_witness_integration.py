"""The published witness, the controller's process boundary, and the evidence check.

Real ansible-playbook runs of the role over the replay transport. One run passes
and one fails; each test reads what it needs from those runs.
"""
import errno
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from types import SimpleNamespace

import pytest
import yaml
from ansible_collections.converg.verify.plugins.plugin_utils import spool
from test_persistent_replay_integration import ANSIBLE_PLAYBOOK, REPO, SUPPORT, replay, run_playbook

ANSIBLE = ANSIBLE_PLAYBOOK.with_name('ansible')
SENTINEL = 'PRIVATE-WITNESS-SENTINEL-7731'
LINE = re.compile(r'^converg evidence: .*$', re.MULTILINE)
REPORT = re.compile(r'converg (PASS|FAIL): .*; evidence head at decide: ([0-9a-f]{64}|unavailable)')


def recipe():
    """The recipe exactly as the design document prints it."""
    path = REPO / 'docs' / 'design' / 'design.md'
    text = path.read_text()
    section = text[text.index('### The evidence witness and the check after the run'):]
    start = section.index('```python\n') + len('```python\n')
    code = section[start:section.index('\n```', start)]
    namespace = {}
    exec(compile(code, str(path), 'exec'), namespace)  # noqa: S102
    return namespace['evidence_heads']


def with_probe_and_secret(playbook, root):
    tasks = playbook[1]['tasks']
    tasks.insert(0, {'name': 'Try to read the controller process', 'ansible.builtin.command': {
        'argv': [sys.executable, str(SUPPORT / 'probe_controller.py'), str(root / 'probe.json')]}})
    tasks.insert(0, {'name': 'Use a secret', 'no_log': True, 'ansible.builtin.command': {
        'argv': ['true', SENTINEL]}, 'changed_when': False})


@pytest.fixture(scope='module')
def witness_replay(tmp_path_factory):
    fixture = replay.__wrapped__(tmp_path_factory.mktemp('witness'))
    try:
        yield next(fixture)
    finally:
        fixture.close()


def finished(run):
    run.line = LINE.findall(run.output)
    run.report = REPORT.findall(run.output)
    run.evidence = next((run.root / 'evidence').glob('*.json'))
    return run


@pytest.fixture(scope='module')
def pass_run(witness_replay):
    return finished(run_playbook(witness_replay, scenario='witness', transform=with_probe_and_secret))


@pytest.fixture(scope='module')
def fail_run(witness_replay):
    return finished(run_playbook(witness_replay, scenario='ignored_failure'))


def without_socket_on_second_device(playbook, root):
    """ios-02 is changed and planned, but has no persistent socket, so observe fails."""
    (root / 'host_vars').mkdir()
    (root / 'host_vars' / 'ios-02.yml').write_text('ansible_connection: local\n')


def test_rescue_report_carries_decide_head(witness_replay):
    run = run_playbook(witness_replay, scenario='rescue', devices=2,
                       transform=without_socket_on_second_device)
    assert run.process.returncode != 0, run.output
    assert 'converg could not complete verification' in run.output
    assert 'no persistent connection socket for ios-02' in run.output
    evidence = next((run.root / 'evidence').glob('*.json'))
    at_decide, final = recipe()(run.run, evidence)
    assert REPORT.findall(run.output) == [('FAIL', at_decide)], run.output
    # The recovery result is witnessed too, though the play still fails.
    lines = LINE.findall(run.output)
    assert len(lines) == 1, run.output
    assert spool.parse_evidence_line(lines[0])['head'] == final


@pytest.mark.parametrize('outcome', ['pass', 'fail'])
def test_evidence_line_present_on_pass_and_fail(request, outcome):
    run = request.getfixturevalue(f'{outcome}_run')
    assert (run.process.returncode == 0) is (outcome == 'pass'), run.output
    verdict = json.loads((run.run / 'verdict.json').read_text())
    assert verdict['status'] == outcome.upper()
    assert len(run.line) == 1, run.output
    fields = spool.parse_evidence_line(run.line[0])
    assert run.line[0] == (f"converg evidence: run {fields['run_id']} head {fields['head']} "
                           f"evidence {fields['evidence']} sha256 {fields['sha256']} "
                           f"hardening={fields['hardening']}")
    assert fields['run_id'] == run.run.name
    assert fields['evidence'] == run.evidence.name
    assert fields['sha256'] == hashlib.sha256(run.evidence.read_bytes()).hexdigest()
    assert fields['hardening'] == 'nondumpable'
    # The report line carries the head at decide, as the recipe recomputes it.
    at_decide, _ = recipe()(run.run, run.evidence)
    assert run.report == [(outcome.upper(), at_decide)], run.output


def test_documented_recipe_reproduces_head(pass_run):
    at_decide, final = recipe()(pass_run.run, pass_run.evidence)
    assert pass_run.report == [('PASS', at_decide)]
    assert spool.parse_evidence_line(pass_run.line[0])['head'] == final
    recomputed = spool.recompute_witness(pass_run.run, pass_run.evidence)
    assert (recomputed['decide_head'], recomputed['head']) == (at_decide, final)


def test_enforce_head_includes_verdict_anchor(pass_run):
    at_decide, final = recipe()(pass_run.run, pass_run.evidence)
    published = spool.parse_evidence_line(pass_run.line[0])['head']
    assert published == final != at_decide
    # Without the verdict and the evidence file the final head is the decide head.
    recomputed = spool.recompute_witness(pass_run.run, pass_run.evidence)
    documents = {name: value for name, value in recomputed['documents'].items()
                 if name not in {'verdict', 'evidence'}}
    assert spool.evidence_head(pass_run.run.name, documents, recomputed['tasks']) == at_decide


def test_task_cannot_read_controller_process(pass_run):
    probe = json.loads((pass_run.root / 'probe.json').read_text())
    # The process the probe found is the one this test started.
    assert probe['controller_parent'] == os.getpid()
    if probe['cap_sys_ptrace']:
        pytest.skip('the test runs with CAP_SYS_PTRACE, which the hardening cannot refuse')
    assert probe['environ_errno'] == errno.EACCES, probe
    assert probe['mem_errno'] == errno.EACCES, probe


def check(environment, workdir, **arguments):
    """The one documented command, run as a user would run it."""
    text = ' '.join(f"{key}='{value}'" for key, value in arguments.items())
    process = subprocess.run(
        [str(ANSIBLE), '-i', 'localhost,', '-c', 'local', 'localhost',
         '-m', 'converg.verify.check_evidence', '-a', text],
        cwd=workdir, env={key: value for key, value in environment.items()
                          if key != 'ANSIBLE_CALLBACKS_ENABLED'},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    stdout = process.stdout
    marker = re.search(r'^localhost \| (SUCCESS|FAILED!) => \{', stdout, re.MULTILINE)
    assert marker is not None, stdout + process.stderr
    result = json.loads(stdout[marker.end() - 1:stdout.rindex('}') + 1])
    return process.returncode, result, stdout + process.stderr


def test_checker_one_command(pass_run, witness_replay, tmp_path):
    environment = witness_replay.environment
    code, result, output = check(environment, tmp_path, run_dir=pass_run.run,
                                 evidence=pass_run.evidence, line=pass_run.line[0])
    assert code == 0, output
    assert result['converg_check'] == 'MATCH' and result['matched'] == 'final'
    assert result['differences'] == []
    assert result['converg_status'] == 'PASS'

    # A decide-time head does not cover the verdict: the default refuses to call it a PASS.
    at_decide = pass_run.report[0][1]
    code, result, output = check(environment, tmp_path, run_dir=pass_run.run,
                                 evidence=pass_run.evidence, head=at_decide)
    assert code != 0 and result['matched'] == 'decide', output
    assert 'a decide-time head does not cover the verdict' in result['msg']
    assert 'converg_result' not in result
    code, result, output = check(environment, tmp_path, run_dir=pass_run.run,
                                 evidence=pass_run.evidence, head=at_decide, require='MATCH')
    assert code == 0 and result['matched'] == 'decide', output
    assert 'converg_result' not in result and 'converg_status' not in result

    # A copy edited after the run, as a later task or a person could.
    run_dir = tmp_path / pass_run.run.name
    shutil.copytree(pass_run.run, run_dir)
    evidence = tmp_path / pass_run.evidence.name
    shutil.copyfile(pass_run.evidence, evidence)
    code, result, output = check(environment, tmp_path, run_dir=run_dir, evidence=evidence,
                                 line=pass_run.line[0])
    assert code == 0, output
    fragment = next(run_dir.glob('observations_*.json'))
    fragment.write_bytes(fragment.read_bytes().replace(b'Established', b'Establishes', 1))
    code, result, output = check(environment, tmp_path, run_dir=run_dir, evidence=evidence,
                                 line=pass_run.line[0])
    assert code != 0 and result['converg_check'] == 'MISMATCH', output
    assert result['differences'] == ['head']
    shutil.copyfile(pass_run.run / fragment.name, fragment)
    evidence.write_bytes(evidence.read_bytes() + b'\n')
    code, result, output = check(environment, tmp_path, run_dir=run_dir, evidence=evidence,
                                 line=pass_run.line[0])
    assert code != 0 and result['differences'] == ['head', 'sha256'], output


def test_no_secret_reaches_the_witness(pass_run, witness_replay, tmp_path):
    _, _, checked = check(witness_replay.environment, tmp_path, run_dir=pass_run.run, evidence=pass_run.evidence,
                          line=pass_run.line[0])
    spool_dirs = combine(tmp_path / 'combined', pass_run)
    _, _, directory = check_json(witness_replay.environment, tmp_path, capture_dir=spool_dirs.captures,
                                 artifact_dir=spool_dirs.artifacts, line=pass_run.line[0])
    assert pass_run.process.returncode == 0, pass_run.output
    assert 'Use a secret' in pass_run.output
    stored = [path.read_bytes().decode() for path in pass_run.run.iterdir() if path.is_file()]
    for text in [pass_run.output, checked, directory, pass_run.evidence.read_text(), *stored]:
        assert SENTINEL not in text
        assert hashlib.sha256(SENTINEL.encode()).hexdigest() not in text


def check_json(environment, workdir, **arguments):
    """The same command with arguments as JSON, so a whole log can be passed as the line."""
    process = subprocess.run(
        [str(ANSIBLE), '-i', 'localhost,', '-c', 'local', 'localhost',
         '-m', 'converg.verify.check_evidence', '-a',
         json.dumps({key: str(value) for key, value in arguments.items()})],
        cwd=workdir, env={key: value for key, value in environment.items()
                          if key != 'ANSIBLE_CALLBACKS_ENABLED'},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    stdout = process.stdout
    marker = re.search(r'^localhost \| (SUCCESS|FAILED!) => \{', stdout, re.MULTILINE)
    assert marker is not None, stdout + process.stderr
    result = json.loads(stdout[marker.end() - 1:stdout.rindex('}') + 1])
    return process.returncode, result, stdout + process.stderr


def opened_at(run):
    return datetime.fromisoformat(json.loads((run.run / 'run.json').read_text())['opened_at'])


def combine(root, *runs):
    """A capture directory and an artifact directory holding copies of the given runs."""
    captures, artifacts = root / '.converg', root / 'converg-artifacts'
    captures.mkdir(parents=True)
    artifacts.mkdir()
    for run in runs:
        shutil.copytree(run.run, captures / run.run.name)
        shutil.copyfile(run.evidence, artifacts / run.evidence.name)
    return SimpleNamespace(root=root, captures=captures, artifacts=artifacts)


def published_summary(run):
    return json.loads((run.root / 'published.json').read_text())['summary']


def witnessed_last(run, other, root):
    """Directories for a witness text whose last line names run.

    With both runs present, the last line is only valid when its run opened later.
    When run opened first, the directories hold run alone.
    """
    if opened_at(run) > opened_at(other):
        return combine(root, run, other), {run.run.name, other.run.name}
    return combine(root, run), {run.run.name}


def test_directory_mode_fail_line_last(pass_run, fail_run, witness_replay, tmp_path):
    dirs, listed = witnessed_last(fail_run, pass_run, tmp_path / 'combined')
    text = '\n'.join(['job log', pass_run.line[0], 'more', fail_run.line[0], 'end'])
    code, result, output = check_json(witness_replay.environment, tmp_path, capture_dir=dirs.captures,
                                      artifact_dir=dirs.artifacts, line=text)
    assert code != 0, output
    assert (result['converg_check'], result['matched']) == ('MATCH', 'final'), output
    assert result['msg'].startswith('converg FAIL: '), output
    assert result['run_id'] == fail_run.run.name
    assert {entry['run_id'] for entry in result['runs']} == listed
    assert {entry['state'] for entry in result['runs']} == {'completed'}
    code, result, output = check_json(witness_replay.environment, tmp_path, capture_dir=dirs.captures,
                                      artifact_dir=dirs.artifacts, line=text, require='MATCH')
    assert code == 0, output
    assert (result['converg_check'], result['converg_status']) == ('MATCH', 'FAIL')
    assert result['converg_failure_codes'] == ['AUTOMATION_FAILED']
    assert result['converg_summary'] == published_summary(fail_run)


def test_directory_mode_pass_line_last(pass_run, fail_run, witness_replay, tmp_path):
    dirs, listed = witnessed_last(pass_run, fail_run, tmp_path / 'combined')
    text = '\n'.join([fail_run.line[0], pass_run.line[0]])
    code, result, output = check_json(witness_replay.environment, tmp_path, capture_dir=dirs.captures,
                                      artifact_dir=dirs.artifacts, line=text)
    assert code == 0, output
    assert (result['converg_check'], result['matched'], result['converg_status']) == ('MATCH', 'final', 'PASS')
    assert result['converg_result']['summary'] == published_summary(pass_run)
    assert result['converg_result'] == json.loads((pass_run.run / 'verdict.json').read_text())
    assert {entry['run_id'] for entry in result['runs']} == listed


def test_directory_mode_refuses_an_older_run_on_the_last_line(pass_run, fail_run, witness_replay, tmp_path):
    older, newer = sorted((pass_run, fail_run), key=opened_at)
    dirs = combine(tmp_path / 'both', pass_run, fail_run)
    text = '\n'.join([newer.line[0], older.line[0]])
    code, result, output = check_json(witness_replay.environment, tmp_path, capture_dir=dirs.captures,
                                      artifact_dir=dirs.artifacts, line=text, require='MATCH')
    assert code != 0 and result['converg_check'] == 'REFUSED', output
    assert result['reason'] == (f'run {newer.run.name} completed after the witnessed run but is '
                                'not the last evidence line in the witness text')
    assert {entry['run_id'] for entry in result['runs']} == {pass_run.run.name, fail_run.run.name}


@pytest.mark.parametrize('marker', [None, 'missing_verdict'])
def test_directory_mode_refuses_a_newer_run_without_a_verdict(pass_run, fail_run, witness_replay, tmp_path, marker):
    dirs = combine(tmp_path / 'combined', pass_run, fail_run)
    newer = spool.open_run(dirs.captures)
    try:
        if marker:
            spool.write_document(newer, marker, {'run_id': newer.token})
    finally:
        spool.close_run()
    text = '\n'.join([pass_run.line[0], fail_run.line[0]])
    code, result, output = check_json(witness_replay.environment, tmp_path, capture_dir=dirs.captures,
                                      artifact_dir=dirs.artifacts, line=text, require='MATCH')
    assert code != 0, output
    assert result['converg_check'] == 'REFUSED' and result['differences'] == []
    assert f'a newer run {newer.token} opened at' in result['reason']
    assert f'did not reach a verdict ({marker or "incomplete"})' in result['reason']
    assert {entry['run_id'] for entry in result['runs']} == {
        pass_run.run.name, fail_run.run.name, newer.token}


def test_run_mode_picks_the_line_by_run_id(pass_run, fail_run, witness_replay, tmp_path):
    text = '\n'.join([pass_run.line[0], fail_run.line[0]])
    code, result, output = check_json(witness_replay.environment, tmp_path, run_dir=pass_run.run,
                                      evidence=pass_run.evidence, line=text)
    assert code == 0, output
    assert (result['converg_check'], result['converg_status']) == ('MATCH', 'PASS')
    assert result['published']['run_id'] == pass_run.run.name
    renamed = tmp_path / 'not-a-run-id'
    shutil.copytree(pass_run.run, renamed)
    code, result, output = check_json(witness_replay.environment, tmp_path, run_dir=renamed,
                                      evidence=pass_run.evidence, line=text)
    assert code != 0, output
    assert result['converg_check'] == 'REFUSED'
    assert result['reason'] == 'the run directory must be named by its 32 character run id'
    assert 'recomputed' not in result and 'published' not in result


def test_directory_mode_leaves_out_the_invocations_own_run(pass_run, fail_run, witness_replay, tmp_path):
    dirs = combine(tmp_path / 'combined', pass_run, fail_run)
    log = tmp_path / 'ansible-job.log'
    log.write_text('\n'.join([pass_run.line[0], fail_run.line[0]]) + '\n')
    playbook = tmp_path / 'verify.yml'
    playbook.write_text(yaml.safe_dump([{
        'name': 'Check the evidence with the capture callback on',
        'hosts': 'localhost', 'gather_facts': False,
        'tasks': [
            {'name': 'Check the newest witnessed run', 'converg.verify.check_evidence': {
                'capture_dir': str(dirs.captures), 'artifact_dir': str(dirs.artifacts),
                'line': "{{ lookup('ansible.builtin.file', '" + str(log) + "') }}", 'require': 'MATCH'},
             'register': 'checked'},
            {'name': 'Keep the result', 'ansible.builtin.copy': {
                'content': '{{ checked | to_nice_json }}', 'dest': str(tmp_path / 'checked.json'),
                'mode': '0600'}},
        ]}], sort_keys=False))
    environment = {**witness_replay.environment, 'CONVERG_CAPTURE_DIR': str(dirs.captures)}
    process = subprocess.run(
        [str(ANSIBLE_PLAYBOOK), '-i', 'localhost,', '-c', 'local', str(playbook)], cwd=tmp_path,
        env=environment, capture_output=True, text=True, timeout=120, check=False)
    output = process.stdout + process.stderr
    assert process.returncode == 0, output
    result = json.loads((tmp_path / 'checked.json').read_text())
    assert (result['converg_check'], result['run_id']) == ('MATCH', fail_run.run.name)
    own = [entry for entry in result['runs'] if entry['state'] == 'own_invocation']
    assert len(own) == 1 and own[0]['run_id'] not in (pass_run.run.name, fail_run.run.name)
    assert (dirs.captures / own[0]['run_id'] / 'missing_verdict.json').is_file()
    assert output.count('converg captured tasks but never reached a verdict') == 1
