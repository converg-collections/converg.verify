"""Controller receipts bind the exact bytes consumed by the real actions."""
import hashlib
import json
import os
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import observe
from ansible_collections.converg.verify.plugins.callback import capture
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
from support.ledger import anchor_run
from test_capture import make_result
from test_deciding import (
    action,
    decide_action,
    decided_run,
    decision_inputs,
    enforce_action,
    fragment,
    seal,
    shared_plan,
)


@pytest.fixture(autouse=True)
def reset():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def write_anchor(run, name, value):
    written = spool.write_document(run, name, value)
    spool.anchor_document(run, name, reported_sha256=written.sha256)
    return written


def test_anchor_compares_reported_digest(tmp_path):
    run = spool.open_run(tmp_path)
    written = spool.write_document(run, 'plan', {'value': 'original'})
    with pytest.raises(spool.EvidenceIntegrityError, match='plan differs'):
        spool.anchor_document(run, 'plan', reported_sha256='0' * 64)
    assert 'plan' not in spool.ledger().anchors
    spool.anchor_document(run, 'plan', reported_sha256=written.sha256)
    assert spool.ledger().anchors['plan'].sha256 == hashlib.sha256(written.path.read_bytes()).hexdigest()


def test_anchor_write_once(tmp_path):
    run = spool.open_run(tmp_path)
    written = write_anchor(run, 'plan', {})
    with pytest.raises(spool.EvidenceIntegrityError, match='already anchored'):
        spool.anchor_document(run, 'plan', reported_sha256=written.sha256)


def test_anchor_owner_pid(tmp_path):
    run = spool.open_run(tmp_path)
    written = spool.write_document(run, 'plan', {})
    pid = os.fork()
    if pid == 0:
        try:
            spool.anchor_document(run, 'plan', reported_sha256=written.sha256)
        except spool.EvidenceIntegrityError:
            os._exit(0)
        os._exit(1)
    assert os.waitpid(pid, 0)[1] == 0
    assert 'plan' not in spool.ledger().anchors


def test_read_anchored_single_read(tmp_path, monkeypatch):
    run = spool.open_run(tmp_path)
    write_anchor(run, 'plan', {'value': 'original'})
    original = spool._read_bytes
    calls = []

    def change_after_read(path):
        calls.append(path)
        contents = original(path)
        path.write_text('{"value": "changed"}')
        return contents

    monkeypatch.setattr(spool, '_read_bytes', change_after_read)
    assert spool.read_anchored(run, 'plan') == {'value': 'original'}
    assert len(calls) == 1


@pytest.mark.parametrize('damage', ['unanchored', 'missing', 'changed'])
def test_read_anchored_refuses(tmp_path, damage):
    run = spool.open_run(tmp_path)
    written = write_anchor(run, 'plan', {})
    if damage == 'unanchored':
        spool.ledger().anchors.pop('plan')
    elif damage == 'missing':
        written.path.unlink()
    else:
        written.path.write_text('{"secret": "PRIVATE-LEDGER-SENTINEL"}')
    with pytest.raises(spool.EvidenceIntegrityError, match='plan') as error:
        spool.read_anchored(run, 'plan')
    assert 'PRIVATE-LEDGER-SENTINEL' not in str(error.value)


def test_stream_digest_per_record(tmp_path):
    run = spool.open_run(tmp_path)
    expected = [hashlib.sha256(b'').hexdigest()]
    for sequence in range(1, 4):
        spool.append_task(run, {'sequence': sequence})
        expected.append(hashlib.sha256((run.path / 'tasks.jsonl').read_bytes()).hexdigest())
        assert spool.ledger().stream_digests == expected
        spool.verify_stream(run)
    (run.path / 'tasks.jsonl').write_text('{}\n' * 3)
    with pytest.raises(spool.EvidenceIntegrityError, match='tasks'):
        spool.verify_stream(run)


def callback_result(run, name, *, digest=None, **flags):
    callback = capture.CallbackModule()
    written = spool.write_document(run, 'plan', {})
    payload = {'converg_anchors': {'plan': written.sha256 if digest is None else digest}, **flags}
    result = make_result(name, 'localhost', {}, payload_updates=payload)
    callback.v2_runner_on_ok(result)
    return callback


def test_callback_only_converg_actions(tmp_path):
    run = spool.open_run(tmp_path)
    callback_result(run, 'ansible.builtin.debug')
    assert 'plan' not in spool.ledger().anchors


@pytest.mark.parametrize('flag', ['failed', 'skipped', 'unreachable', 'censored', '_ansible_no_log'])
def test_callback_only_ok_results(tmp_path, flag):
    run = spool.open_run(tmp_path)
    callback_result(run, 'converg.verify.seal', **{flag: True})
    assert 'plan' not in spool.ledger().anchors


def test_callback_passes_reported_digest(tmp_path, monkeypatch):
    supplied = []
    original = spool.anchor_document

    def track(*args, **kwargs):
        supplied.append(kwargs["reported_sha256"])
        return original(*args, **kwargs)

    run = spool.open_run(tmp_path)
    monkeypatch.setattr(spool, 'anchor_document', track)
    cb = callback_result(run, 'converg.verify.seal', digest='0' * 64)
    assert supplied == ['0' * 64]
    assert cb.capture_failed
    assert 'plan differs' in cb.capture_error
    assert 'plan' not in spool.ledger().anchors


def test_seal_crosschecks_stream(tmp_path):
    run = spool.open_run(tmp_path)
    spool.append_task(run, {'sequence': 1, 'failed': True})
    (run.path / 'tasks.jsonl').write_text('{"sequence":1,"failed":false}\n')
    written = spool.seal_run(run)
    cb = capture.CallbackModule()
    cb.v2_runner_on_ok(make_result('converg.verify.seal', 'localhost', {},
                        payload_updates={'converg_anchors': {'seal': written.sha256}}))
    assert cb.capture_failed
    assert 'tasks' in cb.capture_error
    with pytest.raises(spool.SpoolError, match='INTEGRITY_FAILED'):
        spool.require_run()


@pytest.mark.parametrize('mode', ['enforce', 'audit'])
@pytest.mark.parametrize('missing', [True, False])
def test_enforce_requires_ledger(tmp_path, monkeypatch, mode, missing):
    decided_run(tmp_path, monkeypatch)
    if missing:
        spool._LEDGER = None
    else:
        spool.ledger().run_id = 'other'
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED.*no evidence ledger'):
        action(enforce_action, monkeypatch, args={'mode': mode}).run()


def inputs(tmp_path):
    run = spool.open_run(tmp_path / 'spool')
    plan = seal({**shared_plan(), 'run_id': run.token})
    for task in decision_inputs[plan['proof']['source']['capture']['tasks_sha256']]:
        spool.append_task(run, task)
    spool.seal_run(run)
    spool.write_document(run, 'plan', plan)
    spool.write_document(run, observing.observation_document_name('ios-01'),
                         fragment(digest=plan['digest']))
    anchor_run(run)
    return run


@pytest.mark.parametrize('damage', ['plan', 'fragment', 'extra', 'stream', 'censored'])
def test_decide_publishes_integrity_failed(tmp_path, monkeypatch, damage):
    run = inputs(tmp_path)
    assert deciding.load_sealed(run).problems == []
    if damage == 'plan':
        (run.path / 'plan.json').write_text('{}')
    elif damage == 'fragment':
        path = next(run.path.glob('observations_*.json'))
        path.write_bytes(path.read_bytes() + b' ')
    elif damage == 'extra':
        spool.write_document(run, 'observations_extra', {})
    elif damage == 'stream':
        (run.path / 'tasks.jsonl').write_text('{}\n')
    else:
        name = observing.observation_document_name('ios-01')
        spool.ledger().anchors.pop(name)
        spool.ledger().censored.add('converg.verify.observe')
    result = action(decide_action, monkeypatch).run()['converg_result']
    assert result['status'] == 'FAIL'
    assert result['failure_codes'][0] == 'INTEGRITY_FAILED'
    if damage == 'stream':
        assert 'tasks differs from the stream the controller anchored' in result['summary']
    if damage == 'censored':
        assert 'no_log' in result['summary']


@pytest.mark.parametrize('mode', ['enforce', 'audit'])
@pytest.mark.parametrize('damage', ['plan', 'verdict', 'fragment', 'extra', 'stream', 'evidence', 'binding'])
def test_enforce_refuses_edits(tmp_path, monkeypatch, mode, damage):
    run = decided_run(tmp_path, monkeypatch)
    if damage == 'extra':
        spool.write_document(run, 'observations_extra', {})
    elif damage == 'binding':
        record = spool.read_document(run, 'verdict')
        record['artifact']['body_sha256'] = '0' * 64
        (run.path / 'verdict.json').write_text(json.dumps(record))
        anchor_run(run)
    else:
        path = (next(run.path.glob('observations_*.json')) if damage == 'fragment'
                else run.path / 'tasks.jsonl' if damage == 'stream'
                else next((run.path / 'artifacts').glob('*.json')) if damage == 'evidence'
                else run.path / f'{damage}.json')
        path.write_bytes(path.read_bytes() + b' ')
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch, args={'mode': mode}).run()


def test_observe_stream_prefix(tmp_path, monkeypatch):
    run = inputs(tmp_path)
    spool.append_task(run, {'sequence': 1, 'action': 'before-observe'})
    current = spool.ledger()
    snapshot = spool.Ledger(run.token, os.getpid(), anchors=dict(current.anchors),
                            stream_digests=list(current.stream_digests))
    spool.append_task(run, {'sequence': 2, 'action': 'previous-item'})
    spool._LEDGER = snapshot
    spool.verify_stream(run, prefix=True)
    with pytest.raises(spool.EvidenceIntegrityError):
        spool.verify_stream(run)
    path = run.path / 'tasks.jsonl'
    path.write_bytes(path.read_bytes().replace(b'before-observe', b'edited-record'))
    plugin = action(observe, monkeypatch)
    plugin._task.delegate_to = 'ios-01'
    plugin._connection = SimpleNamespace(socket_path='unused')
    monkeypatch.setattr(observe, '_read', lambda *args: pytest.fail('a device read was sent'))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED.*tasks'):
        plugin.run()


def test_observe_checks_plan_anchor(tmp_path, monkeypatch):
    run = inputs(tmp_path)
    plan = spool.read_document(run, 'plan')
    plan['intents'] = []
    plan['obligations'] = []
    (run.path / 'plan.json').write_text(json.dumps(seal(plan)))
    plugin = action(observe, monkeypatch)
    plugin._task.delegate_to = 'ios-01'
    plugin._connection = SimpleNamespace(socket_path='unused')
    calls = []
    monkeypatch.setattr(observe, '_read', lambda *args: calls.append(args))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED.*plan'):
        plugin.run()
    assert calls == []


def test_integrity_problems_lead():
    plan = shared_plan()
    plan['problems'] = [{'code': 'TASK_FAILED', 'detail': 'older failure'}]
    seal(plan)
    reason = ('INTEGRITY_FAILED', 'controller bytes changed')
    result = deciding.reconcile(plan, [fragment(digest=plan['digest'])], problems=[reason])
    assert result.codes[0] == 'INTEGRITY_FAILED'
    assert result.problems[0] == reason
