"""The narrow IOS attachment read never retains configuration secrets."""
import json
import secrets
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_acl_attachment
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from support.ledger import anchor_run
from test_acl_attachment import a3_task, clean_spool, ios_captures, plan_for
from test_deciding import action, enforce_action

__all__ = ['clean_spool']


@pytest.mark.parametrize('outside', [False, True])
def test_planted_attachment_secrets(monkeypatch, tmp_path, capsys, outside):
    tokens = [secrets.token_hex(6) for _ in range(7)]
    captures = ios_captures()
    raw = captures[f.SLOTS_READ] + (
        f' ip ospf message-digest-key 1 md5 {tokens[0]}\n'
        f' ip ospf authentication-key {tokens[1]}\n'
        f' standby 1 authentication {tokens[2]}\n'
        f' neighbor 192.0.2.2 password 7 {tokens[3]}\n'
        f' future-config {tokens[4]}\n'
        f' ip access-group {tokens[5]} unknown-family in\n')
    if outside:
        raw += f'!\n ip access-group {tokens[6]} unknown-family out\n'
        with pytest.raises(PackError) as caught:
            ios_acl_attachment.parse_slots(raw)
        assert 'line ' in str(caught.value) and 'block ' in str(caught.value)
        assert not any(token in str(caught.value) for token in tokens)
    else:
        parsed = ios_acl_attachment.parse_slots(raw)
    captures[f.SLOTS_READ] = raw
    captured_task = a3_task()
    plan = plan_for(captured_task)
    device = plan.reads[0].device
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.append_task(run, captured_task)
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)
    commands = {read.command: captures[read.read_id] for read in plan.reads}

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            return commands[command]

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = device
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observed = observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(device))
    sealed = spool.read_document(run, 'plan')
    result = deciding.reconcile(sealed, [fragment])
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    try:
        enforced = action(enforce_action, monkeypatch).run()
        error = ''
    except AnsibleError as caught:
        error = str(caught)
        enforced = None
    captured = capsys.readouterr()
    surfaces = [str(observed), str(published), str(enforced), error, result.summary, captured.out, captured.err]
    files = [path for path in tmp_path.rglob('*') if path.is_file()]
    assert any(path.name.startswith('observations_') for path in files)
    assert any(path.name.startswith('converg-') and path.suffix == '.json' for path in files)
    surfaces += [path.read_bytes().decode(errors='replace') for path in files]
    assert all(token not in surface for token in tokens for surface in surfaces)
    assert result.status == ('FAIL' if outside else 'PASS'), result.summary
    if outside:
        assert error and enforced is None
    else:
        assert enforced['converg_status'] == 'PASS'
        assert not any(token in json.dumps(dict(parsed)) for token in tokens)
        assert parsed.unreadable and all(part.reason == 'unmodelled_kind' for part in parsed.unreadable)


@pytest.mark.parametrize('value', [[], {'Gi3': {'raw': 'secret'}}, {'Gi3': dict.fromkeys(f.SLOTS, 3)},
                                    {'Gi3': {**dict.fromkeys(f.SLOTS), 'ipv4_in': {'raw': 'secret'}}}])
def test_slots_schema_rejects_unknown_and_mistyped_fields(value):
    with pytest.raises(ValueError, match='projection'):
        f.validate_slots(value)
