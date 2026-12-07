"""The published evidence witness, the hardening record, and the evidence check."""
import errno
import hashlib
import json
import os
import re
import shutil

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import check_evidence
from ansible_collections.converg.verify.plugins.callback import capture
from ansible_collections.converg.verify.plugins.plugin_utils import observing, spool
from support.ledger import anchor_run
from test_capture import make_result
from test_deciding import (
    action,
    decide_action,
    decided_run,
    enforce_action,
    fragment,
    neighbor_plan,
    seal,
    shared_plan,
)

SENTINEL = 'PRIVATE-LEDGER-SENTINEL-4412'


@pytest.fixture(autouse=True)
def reset():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.fixture()
def printed(monkeypatch):
    lines = []
    monkeypatch.setattr(enforce_action.display, 'display', lambda message, *a, **k: lines.append(message))
    return lines


def evidence_path(run):
    return next((run.path / 'artifacts').glob('*.json'))


def test_evidence_head_is_order_independent():
    anchors = {'run': 'a' * 64, 'plan': 'b' * 64, 'observations_x': 'c' * 64}
    first = spool.Ledger('0' * 32, os.getpid())
    second = spool.Ledger('0' * 32, os.getpid())
    for name, digest in anchors.items():
        first.anchors[name] = spool.Anchor(name, digest)
    for name, digest in reversed(anchors.items()):
        second.anchors[name] = spool.Anchor(name, digest)
    assert list(first.documents()) != list(second.documents())
    assert first.head() == second.head()
    payload = {'schema_version': 'converg.v1', 'run_id': '0' * 32, 'documents': anchors,
               'tasks': None}
    assert first.head() == hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def test_head_covers_task_checkpoint():
    current = spool.Ledger('0' * 32, os.getpid())
    unsealed = current.head()
    current.sealed_tasks = (2, 'd' * 64)
    assert current.tasks_checkpoint() == {'record_count': 2, 'sha256': 'd' * 64}
    sealed = current.head()
    current.sealed_tasks = (3, 'd' * 64)
    assert len({unsealed, sealed, current.head()}) == 3


def test_seal_records_task_checkpoint(tmp_path):
    run = spool.open_run(tmp_path)
    spool.append_task(run, {'sequence': 1})
    spool.append_task(run, {'sequence': 2})
    written = spool.seal_run(run)
    callback = capture.CallbackModule()
    callback.v2_runner_on_ok(make_result('converg.verify.seal', 'localhost', {},
                             payload_updates={'converg_anchors': {'seal': written.sha256}}))
    assert not callback.capture_failed, callback.capture_error
    digest = hashlib.sha256(b'{"sequence":1}\n{"sequence":2}\n').hexdigest()
    assert spool.ledger().tasks_checkpoint() == {'record_count': 2, 'sha256': digest}
    # The seal's own record follows; the checkpoint stays at the seal.
    assert len(spool.ledger().stream_digests) == 4


def test_evidence_line_format_is_frozen(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    current = spool.ledger()
    current.hardening = 'nondumpable'
    evidence = evidence_path(run)
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    line = spool.evidence_line(current, current.head())
    assert line == (f'converg evidence: run {run.token} head {current.head()} '
                    f'evidence converg-{run.token}.json sha256 {digest} hardening=nondumpable')
    assert spool.parse_evidence_line(f'noise\n{line}\nmore') == {
        'run_id': run.token, 'head': current.head(), 'evidence': f'converg-{run.token}.json',
        'sha256': digest, 'hardening': 'nondumpable'}
    for text in ['', f'{line}\n{line}', line.replace('hardening=', 'hardening ')]:
        with pytest.raises(spool.SpoolError, match='exactly one'):
            spool.parse_evidence_line(text)


def test_no_evidence_line_before_decide(tmp_path):
    spool.open_run(tmp_path)
    assert spool.evidence_line(spool.ledger(), spool.ledger().head()) is None


@pytest.mark.parametrize('case', ['pass', 'fail-enforce', 'fail-audit', 'integrity'])
def test_enforce_prints_line_before_judging(tmp_path, monkeypatch, printed, case):
    fragments = [fragment(state='Idle')] if case.startswith('fail') else None
    run = decided_run(tmp_path, monkeypatch, fragments=fragments)
    if case == 'integrity':
        path = next(run.path.glob('observations_*.json'))
        path.write_bytes(path.read_bytes() + b' ')
    plugin = action(enforce_action, monkeypatch, args={'mode': 'audit' if case == 'fail-audit' else 'enforce'})
    if case in {'fail-enforce', 'integrity'}:
        with pytest.raises(AnsibleError, match='INTEGRITY_FAILED' if case == 'integrity' else 'did not pass'):
            plugin.run()
    else:
        result = plugin.run()
        assert result['converg_evidence_head'] == spool.ledger().head()
        assert result['converg_anchors'] == spool.ledger().documents()
        assert result['converg_task_checkpoint'] == spool.ledger().tasks_checkpoint()
    assert printed == [spool.evidence_line(spool.ledger(), spool.ledger().head())]


def test_decide_returns_head_before_its_own_anchors(tmp_path, monkeypatch):
    run = spool.open_run(tmp_path / 'spool')
    plan = seal({**shared_plan(), 'run_id': run.token})
    from test_deciding import decision_inputs
    for record in decision_inputs[plan['proof']['source']['capture']['tasks_sha256']]:
        spool.append_task(run, record)
    spool.seal_run(run)
    spool.write_document(run, 'plan', plan)
    spool.write_document(run, observing.observation_document_name('ios-01'),
                         fragment(digest=plan['digest']))
    anchor_run(run)
    at_decide = spool.ledger().head()
    result = action(decide_action, monkeypatch).run()
    assert result['converg_evidence_head'] == at_decide
    anchor_run(run)
    assert spool.recompute_witness(run.path, evidence_path(run))['decide_head'] == at_decide
    assert spool.recompute_witness(run.path, evidence_path(run))['head'] == spool.ledger().head()


def test_recompute_witness_uses_the_seal_prefix(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    expected = spool.ledger().head()
    # converg's own role tasks append after the seal.
    with (run.path / 'tasks.jsonl').open('a') as handle:
        handle.write('{"sequence":1}\n')
    assert spool.recompute_witness(run.path, evidence_path(run))['head'] == expected


def test_hardening_reported_when_unavailable(tmp_path, monkeypatch, printed):
    monkeypatch.setattr(capture, '_prctl', lambda option: (-1, errno.EPERM))
    callback = capture.CallbackModule()
    warnings = []
    monkeypatch.setattr(callback._display, 'warning', warnings.append)
    options = {'base_dir': str(tmp_path / 'spool'), 'playbooks': []}
    monkeypatch.setattr(callback, 'get_option', options.__getitem__)
    callback.v2_playbook_on_start(None)
    run = spool.current_run()
    assert spool.ledger().hardening == 'unavailable:prctl-eperm'
    assert 'non-dumpable' in warnings[0]
    plan = seal({**shared_plan(), 'run_id': run.token})
    from test_deciding import decision_inputs
    for record in decision_inputs[plan['proof']['source']['capture']['tasks_sha256']]:
        spool.append_task(run, record)
    spool.seal_run(run)
    spool.write_document(run, 'plan', plan)
    spool.write_document(run, observing.observation_document_name('ios-01'),
                         fragment(digest=plan['digest']))
    anchor_run(run)
    action(decide_action, monkeypatch).run()
    anchor_run(run)
    result = action(enforce_action, monkeypatch).run()
    assert result['converg_status'] == 'PASS'
    assert result['converg_hardening'] == 'unavailable:prctl-eperm'
    assert printed[0].endswith(' hardening=unavailable:prctl-eperm')


@pytest.mark.parametrize('values, expected', [
    ({4: (0, 0), 3: (1, 0)}, 'unavailable:still-dumpable'),
    ({4: (0, 0), 3: (0, 0)}, 'nondumpable'),
], ids=['still-dumpable', 'nondumpable'])
def test_hardening_is_read_back(monkeypatch, values, expected):
    monkeypatch.setattr(capture, '_prctl', values.__getitem__)
    assert capture.disable_dumping() == expected


def test_hardening_unavailable_off_linux(monkeypatch):
    monkeypatch.setattr(capture.sys, 'platform', 'darwin')
    monkeypatch.setattr(capture, '_prctl', lambda option: pytest.fail('prctl called'))
    assert capture.disable_dumping() == 'unavailable:not-linux'


def test_disable_dumping_on_this_host():
    """Measured in a child, so the test process keeps its own flag."""
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        state = capture.disable_dumping()
        after = capture._prctl(capture.PR_GET_DUMPABLE)[0]
        os.write(write, f'{state} {after}'.encode())
        os._exit(0)
    os.close(write)
    os.waitpid(pid, 0)
    with os.fdopen(read) as handle:
        assert handle.read() == 'nondumpable 0'


def test_no_secret_reaches_ledger_or_line(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    callback = capture.CallbackModule()
    callback.v2_runner_on_ok(make_result('ansible.builtin.command', 'localhost',
                                         {'argv': ['true', SENTINEL]}, no_log=True))
    callback.v2_runner_on_ok(make_result('converg.verify.observe', 'localhost', {'password': SENTINEL},
                                         no_log=True, payload_updates={'secret': SENTINEL}))
    assert not callback.capture_failed, callback.capture_error
    current = spool.ledger()
    text = repr(vars(current)) + spool.evidence_line(current, current.head())
    text += (run.path / 'tasks.jsonl').read_text()
    assert SENTINEL not in text


def check(monkeypatch, **args):
    return action(check_evidence, monkeypatch, args=args).run()


def witnessed_run(tmp_path, monkeypatch):
    """A decided run whose seal covers two task records."""
    run = spool.open_run(tmp_path / 'spool')
    extra = {'sequence': 2, 'host': 'ios-01', 'action': 'ansible.builtin.debug', 'failed': False}
    plan = seal({**neighbor_plan(extra), 'run_id': run.token})
    from test_deciding import decision_inputs
    for record in decision_inputs[plan['proof']['source']['capture']['tasks_sha256']]:
        spool.append_task(run, record)
    spool.seal_run(run)
    spool.write_document(run, 'plan', plan)
    spool.write_document(run, observing.observation_document_name('ios-01'),
                         fragment(digest=plan['digest']))
    anchor_run(run)
    action(decide_action, monkeypatch).run()
    anchor_run(run)
    assert spool.ledger().tasks_checkpoint()['record_count'] == 2
    return run


def test_checker_matches_published_line_and_heads(tmp_path, monkeypatch):
    run = witnessed_run(tmp_path, monkeypatch)
    current = spool.ledger()
    line = spool.evidence_line(current, current.head())
    evidence = str(evidence_path(run))
    result = check(monkeypatch, run_dir=str(run.path), evidence=evidence, line=line)
    assert (result['converg_check'], result['matched'], result['differences']) == ('MATCH', 'final', [])
    assert 'failed' not in result
    decide = {name: value for name, value in current.documents().items()
              if name not in {'verdict', 'evidence'}}
    at_decide = spool.evidence_head(run.token, decide, current.tasks_checkpoint())
    assert (result['converg_status'], result['converg_result']) == (
        'PASS', json.loads((run.path / 'verdict.json').read_text()))
    result = check(monkeypatch, run_dir=str(run.path), evidence=evidence, head=at_decide)
    assert (result['converg_check'], result['matched'], result['failed']) == ('MATCH', 'decide', True)
    assert result['msg'] == ('a decide-time head does not cover the verdict; use the evidence '
                             'line or require: MATCH')
    assert 'converg_result' not in result
    result = check(monkeypatch, run_dir=str(run.path), evidence=evidence, head=at_decide, require='MATCH')
    assert (result['converg_check'], result['matched']) == ('MATCH', 'decide')
    assert 'failed' not in result
    assert 'verdict' in result['msg']
    assert 'converg_result' not in result and 'converg_status' not in result


def test_checker_line_carries_only_the_final_head(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    current = spool.ledger()
    decide = {name: value for name, value in current.documents().items()
              if name not in {'verdict', 'evidence'}}
    at_decide = spool.evidence_head(run.token, decide, current.tasks_checkpoint())
    line = spool.evidence_line(current, at_decide)
    result = check(monkeypatch, run_dir=str(run.path), evidence=str(evidence_path(run)), line=line)
    assert (result['converg_check'], result['differences'], result['failed']) == ('MISMATCH', ['head'], True)


@pytest.mark.parametrize('damage', ['fragment', 'evidence', 'stream', 'extra', 'line'])
def test_checker_reports_mismatch(tmp_path, monkeypatch, damage):
    run = witnessed_run(tmp_path, monkeypatch)
    current = spool.ledger()
    line = spool.evidence_line(current, current.head())
    evidence = evidence_path(run)
    if damage == 'fragment':
        path = next(run.path.glob('observations_*.json'))
        path.write_bytes(path.read_bytes() + b' ')
    elif damage == 'evidence':
        evidence.write_bytes(evidence.read_bytes() + b' ')
    elif damage == 'stream':
        path = run.path / 'tasks.jsonl'
        path.write_bytes(path.read_bytes().replace(b'"failed":false', b'"failed":true', 1))
    elif damage == 'extra':
        (run.path / 'observations_extra.json').write_text('{}')
    else:
        line = re.sub(r'sha256 [0-9a-f]{64}', 'sha256 ' + '0' * 64, line)
    result = check(monkeypatch, run_dir=str(run.path), evidence=str(evidence), line=line)
    assert result['converg_check'] == 'MISMATCH' and result['failed'] is True
    assert result['differences'] == {'fragment': ['head'], 'evidence': ['head', 'sha256'],
                                     'stream': ['head'], 'extra': ['head'],
                                     'line': ['sha256']}[damage]
    assert 'MISMATCH' in result['msg']


@pytest.mark.parametrize('args, message', [
    ({'line': 'x', 'head': '0' * 64}, 'exactly one'),
    ({}, 'exactly one'),
    ({'head': 'short'}, '64 character'),
    ({'head': '0' * 64, 'status': 'PASS'}, 'does not accept'),
    ({'head': '0' * 64, 'require': 'FAIL'}, 'require must be PASS or MATCH'),
    ({'line': 'x', 'capture_dir': 'c'}, 'takes either'),
    ({'head': '0' * 64, 'capture_dir': 'c', 'artifact_dir': 'a'}, 'head is refused'),
])
def test_checker_refuses_bad_arguments(tmp_path, monkeypatch, args, message):
    with pytest.raises(AnsibleError, match=message):
        check(monkeypatch, run_dir=str(tmp_path), evidence=str(tmp_path / 'e.json'), **args)


@pytest.mark.parametrize('args, message', [
    ({'capture_dir': 'c', 'line': 'x'}, 'takes either'),
    ({'capture_dir': 'c', 'artifact_dir': '', 'line': 'x'}, 'needs artifact_dir'),
])
def test_checker_refuses_a_partial_directory_shape(monkeypatch, args, message):
    with pytest.raises(AnsibleError, match=message):
        check(monkeypatch, **args)


def test_checker_refuses_a_line_that_does_not_name_the_run(tmp_path, monkeypatch):
    run_dir = tmp_path / ('a' * 32)
    result = check(monkeypatch, run_dir=str(run_dir), evidence=str(tmp_path / 'e.json'),
                   line='no line here')
    assert (result['converg_check'], result['failed'], result['differences']) == ('REFUSED', True, [])
    assert result['reason'] == f"the text holds no converg evidence line for run {'a' * 32}"


def test_checker_refuses_a_directory_that_is_not_a_run(tmp_path, monkeypatch):
    result = check(monkeypatch, run_dir=str(tmp_path), evidence=str(tmp_path / 'e.json'), head='0' * 64)
    assert (result['converg_check'], result['failed']) == ('REFUSED', True)
    assert result['reason'] == 'the run directory must be named by its 32 character run id'
    run_dir = tmp_path / ('b' * 32)
    run_dir.mkdir()
    result = check(monkeypatch, run_dir=str(run_dir), evidence=str(tmp_path / 'e.json'), head='0' * 64)
    assert result['converg_check'] == 'REFUSED'
    assert result['reason'].startswith('converg cannot recompute the evidence head')


def fake_line(run_id, head='1', sha='2'):
    return (f'converg evidence: run {run_id} head {head * 64} evidence converg-{run_id}.json '
            f'sha256 {sha * 64} hardening=nondumpable')


A, B, C = 'a' * 32, 'b' * 32, 'c' * 32


def test_evidence_line_is_selected_by_run_id():
    text = '\n'.join(['noise', fake_line(A), fake_line(B, head='3'), fake_line(C), 'more'])
    assert spool.parse_evidence_line(text, run_id=B)['head'] == '3' * 64
    assert spool.parse_evidence_line(text, run_id=A)['run_id'] == A
    with pytest.raises(spool.SpoolError, match='exactly one'):
        spool.parse_evidence_line(text)


def test_evidence_line_for_a_run_must_exist():
    text = '\n'.join([fake_line(A), fake_line(C)])
    with pytest.raises(spool.SpoolError) as error:
        spool.parse_evidence_line(text, run_id=B)
    assert str(error.value) == f'the text holds no converg evidence line for run {B}'


@pytest.mark.parametrize('second', [fake_line(A), fake_line(A, head='9')], ids=['identical', 'different'])
def test_evidence_line_for_a_run_must_be_unique(second):
    text = '\n'.join([fake_line(A), fake_line(B), second])
    with pytest.raises(spool.SpoolError) as error:
        spool.parse_evidence_line(text, run_id=A)
    assert str(error.value) == f'the text holds 2 converg evidence lines for run {A}; it must hold exactly one'
    assert spool.parse_evidence_line(text, run_id=B)['run_id'] == B


@pytest.mark.parametrize('run_id', ['A' * 32, 'a' * 31, '../' + 'a' * 29, 7],
                         ids=['upper', 'short', 'path', 'number'])
def test_evidence_line_run_id_must_be_a_token(run_id):
    with pytest.raises(spool.SpoolError, match='32 character run id'):
        spool.parse_evidence_line(fake_line(A), run_id=run_id)


def make_run(capture_dir, opened_at, *, documents=(), evidence_dir=None):
    run = spool.open_run(capture_dir, opened_at=opened_at)
    for name in documents:
        spool.write_document(run, name, {'run_id': run.token})
    if evidence_dir is not None:
        evidence_dir.mkdir(exist_ok=True)
        (evidence_dir / spool.evidence_file_name(run.token)).write_text('{}')
    spool.close_run()
    return run.token


def test_list_runs_reads_each_state_and_ignores_what_is_not_a_run(tmp_path):
    captures, artifacts = tmp_path / '.converg', tmp_path / 'converg-artifacts'
    tokens = {
        'completed': make_run(captures, '2026-10-15T10:00:00.000001Z', documents=['verdict'],
                              evidence_dir=artifacts),
        'missing_verdict': make_run(captures, '2026-10-15T10:00:01.000000Z', documents=['missing_verdict']),
        'capture_failed': make_run(captures, '2026-10-15T10:00:02.000000Z',
                                   documents=['capture_failure', 'verdict'], evidence_dir=artifacts),
        'incomplete': make_run(captures, '2026-10-15T10:00:03.000000Z'),
        'no_evidence': make_run(captures, '2026-10-15T10:00:04.000000Z', documents=['verdict']),
    }
    bare = captures / ('d' * 32)
    bare.mkdir()
    (captures / ('e' * 32)).symlink_to(captures / tokens['completed'], target_is_directory=True)
    (captures / 'not-a-run').mkdir()
    (captures / ('f' * 32)).write_text('a file')
    runs = {run.run_id: run for run in spool.list_runs(captures, artifacts)}
    assert set(runs) == {*tokens.values(), bare.name}
    assert {name: runs[token].state for name, token in tokens.items()} == {
        'completed': 'completed', 'missing_verdict': 'missing_verdict',
        'capture_failed': 'capture_failed', 'incomplete': 'incomplete', 'no_evidence': 'incomplete'}
    assert runs[tokens['no_evidence']].detail == 'verdict without evidence file in artifact_dir'
    assert runs[tokens['completed']].to_dict()['opened_at'] == '2026-10-15T10:00:00.000001Z'
    assert runs[tokens['missing_verdict']].to_dict()['opened_at'] == '2026-10-15T10:00:01.000000Z'
    assert (runs[bare.name].state, runs[bare.name].opened_at) == ('incomplete', None)


def state(run_id, name, second):
    from datetime import UTC, datetime
    opened = None if second is None else datetime(2026, 10, 15, 10, 0, second, tzinfo=UTC)
    return spool.RunState(run_id, name, opened, '')


def test_the_last_evidence_line_names_the_run():
    runs = [state(A, 'completed', 1), state(B, 'completed', 2)]
    text = '\n'.join([fake_line(A), fake_line(B)])
    assert spool.select_witnessed_run(text, runs) == B
    with pytest.raises(spool.SpoolError, match=f'run {B} completed after the witnessed run'):
        spool.select_witnessed_run('\n'.join([fake_line(B), fake_line(A)]), runs)


@pytest.mark.parametrize('name', ['capture_failed', 'missing_verdict', 'incomplete'])
def test_a_witnessed_run_that_did_not_complete_is_refused(name):
    with pytest.raises(spool.SpoolError) as error:
        spool.select_witnessed_run(fake_line(A), [state(A, name, 1)])
    assert str(error.value) == f'the witnessed run {A} is {name}'


def test_a_witnessed_run_must_exist_and_be_ordered():
    with pytest.raises(spool.SpoolError, match='is not in the capture directory'):
        spool.select_witnessed_run(fake_line(A), [state(B, 'completed', 1)])
    with pytest.raises(spool.SpoolError) as error:
        spool.select_witnessed_run(fake_line(A), [state(A, 'completed', None)])
    assert str(error.value) == f'run {A} has no opened_at and cannot be ordered against the other runs'
    with pytest.raises(spool.SpoolError, match='no converg evidence line in the witness text'):
        spool.select_witnessed_run('nothing here', [state(A, 'completed', 1)])
    with pytest.raises(spool.SpoolError, match='must hold exactly one'):
        spool.select_witnessed_run('\n'.join([fake_line(A), fake_line(B), fake_line(A)]),
                                   [state(A, 'completed', 1), state(B, 'completed', 2)])


@pytest.mark.parametrize('name', ['incomplete', 'missing_verdict', 'capture_failed'])
def test_a_newer_run_without_a_verdict_is_refused(name):
    runs = [state(A, 'completed', 1), state(B, name, 2)]
    with pytest.raises(spool.SpoolError) as error:
        spool.select_witnessed_run(fake_line(A), runs)
    assert str(error.value) == (f'a newer run {B} opened at 2026-10-15T10:00:02.000000Z did not reach a '
                                f'verdict ({name}); the newest completed run is not the newest run')


def test_a_newer_completed_run_without_a_line_is_refused():
    with pytest.raises(spool.SpoolError) as error:
        spool.select_witnessed_run(fake_line(A), [state(A, 'completed', 1), state(B, 'completed', 2)])
    assert str(error.value) == (f'run {B} completed after the witnessed run but is not the last '
                                'evidence line in the witness text')


@pytest.mark.parametrize('name', ['completed', 'incomplete', 'missing_verdict', 'capture_failed'])
def test_an_older_run_is_ignored_in_any_state(name):
    assert spool.select_witnessed_run(fake_line(A), [state(B, name, 1), state(A, 'completed', 2)]) == A


@pytest.mark.parametrize('second', [None, 1], ids=['no-opened-at', 'same-opened-at'])
def test_an_unordered_run_is_refused(second):
    with pytest.raises(spool.SpoolError) as error:
        spool.select_witnessed_run(fake_line(A), [state(A, 'completed', 1), state(B, 'missing_verdict', second)])
    assert str(error.value) == (f'run {B} (missing_verdict) cannot be ordered against the witnessed '
                                f'run {A}, so converg cannot say it is older')


def test_the_own_run_is_the_only_run_left_out():
    runs = [state(A, 'completed', 1), state(B, 'incomplete', 2), state(C, 'incomplete', 3)]
    with pytest.raises(spool.SpoolError, match=f'a newer run {C}'):
        spool.select_witnessed_run(fake_line(A), runs, own_token=B)
    assert spool.select_witnessed_run(fake_line(A), runs[:2], own_token=B) == A


def test_read_witnessed_refuses_other_bytes(tmp_path):
    path = tmp_path / 'verdict.json'
    path.write_text('{"status": "PASS"}')
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert spool.read_witnessed(path, digest) == {'status': 'PASS'}
    path.write_text('{"status": "PASS" }')
    with pytest.raises(spool.SpoolError, match='changed during the check'):
        spool.read_witnessed(path, digest)


def test_directory_mode_checks_the_witnessed_run_and_lists_the_own_run(tmp_path, monkeypatch):
    run = witnessed_run(tmp_path, monkeypatch)
    line = spool.evidence_line(spool.ledger(), spool.ledger().head())
    captures, artifacts = tmp_path / 'captures', tmp_path / 'artifacts'
    captures.mkdir()
    artifacts.mkdir()
    shutil.copytree(run.path, captures / run.token)
    shutil.copyfile(evidence_path(run), artifacts / spool.evidence_file_name(run.token))
    spool.close_run()
    own = spool.open_run(captures)
    result = check(monkeypatch, capture_dir=str(captures), artifact_dir=str(artifacts), line=f'log\n{line}\n')
    assert (result['converg_check'], result['matched'], result['run_id']) == ('MATCH', 'final', run.token)
    assert result['converg_status'] == 'PASS'
    assert {entry['run_id']: entry['state'] for entry in result['runs']} == {
        run.token: 'completed', own.token: 'own_invocation'}
