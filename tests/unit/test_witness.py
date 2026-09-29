"""The published evidence witness, the hardening record, and the evidence check."""
import errno
import hashlib
import json
import os
import re

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import check_evidence
from ansible_collections.converg.verify.plugins.callback import capture
from ansible_collections.converg.verify.plugins.plugin_utils import observing, spool
from support.ledger import anchor_run
from test_capture import make_result
from test_deciding import PLAN, action, decide_action, decided_run, enforce_action, fragment, seal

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
    spool.seal_run(run)
    plan = seal({**PLAN, 'run_id': run.token})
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
    monkeypatch.setattr(callback, 'get_option', lambda name: str(tmp_path / 'spool'))
    callback.v2_playbook_on_start(None)
    run = spool.current_run()
    assert spool.ledger().hardening == 'unavailable:prctl-eperm'
    assert 'non-dumpable' in warnings[0]
    spool.seal_run(run)
    plan = seal({**PLAN, 'run_id': run.token})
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
    spool.append_task(run, {'sequence': 1, 'failed': False})
    spool.append_task(run, {'sequence': 2, 'failed': False})
    spool.seal_run(run)
    plan = seal({**PLAN, 'run_id': run.token})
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
    result = check(monkeypatch, run_dir=str(run.path), evidence=evidence, head=at_decide)
    assert (result['converg_check'], result['matched']) == ('MATCH', 'decide')
    assert 'verdict' in result['msg']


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
    ({'line': 'no line here'}, 'exactly one converg evidence line'),
    ({'head': '0' * 64, 'status': 'PASS'}, 'does not accept'),
])
def test_checker_refuses_bad_arguments(tmp_path, monkeypatch, args, message):
    with pytest.raises(AnsibleError, match=message):
        check(monkeypatch, run_dir=str(tmp_path), evidence=str(tmp_path / 'e.json'), **args)


def test_checker_refuses_a_directory_that_is_not_a_run(tmp_path, monkeypatch):
    with pytest.raises(AnsibleError, match='cannot recompute'):
        check(monkeypatch, run_dir=str(tmp_path), evidence=str(tmp_path / 'e.json'), head='0' * 64)
