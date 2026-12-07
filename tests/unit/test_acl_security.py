"""ACL remark text never reaches device evidence or diagnostics."""
import json
import secrets
from copy import deepcopy
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from support.ledger import anchor_run
from test_acl_category import EOS, FIXTURES, IOS, clean_spool, permit, plan_for, task
from test_deciding import action, enforce_action

__all__ = ['clean_spool']


def planted(platform):
    tokens = [secrets.token_hex(6) for _ in range(8)]
    if platform == IOS:
        raw = (FIXTURES / 'ios_acl_config_pi8b.txt').read_text()
        raw = raw.replace('ip access-list extended CONVERG_ACL_SAME\n',
                          'ip access-list extended CONVERG_ACL_SAME\n 10 remark ' + tokens[0] + '\n')
        raw = raw.replace(' 20 deny   ip', ' 20 remark ' + tokens[1] + '\n 20 deny   ip')
        raw += 'snmp-server community ' + tokens[2] + ' RO access-list SNMP\n'
        raw += ('interface GigabitEthernet3\n'
                f' ip ospf message-digest-key 1 md5 {tokens[3]}\n'
                f' ip ospf authentication-key {tokens[4]}\n'
                f' standby 1 authentication {tokens[5]}\n'
                f' neighbor 192.0.2.2 password 7 {tokens[6]}\n'
                f' future-config {tokens[7]}\n')
        captures = {f.CONFIG: raw, f.LIST: (FIXTURES / 'ios_acl_ipv4_pi8b.txt').read_text()}
        ace = {**permit(10), 'remarks': ['converg fixture first']}
    else:
        raw = json.loads((FIXTURES / 'eos_acl_ipv4_veos_pe1.json').read_text())
        claimed = raw['aclList'][0]
        claimed['sequence'].append({'sequenceNumber': 60, 'text': 'remark ' + tokens[1]})
        unclaimed = deepcopy(claimed)
        unclaimed['name'] = 'UNCLAIMED'
        unclaimed['sequence'] = [{'sequenceNumber': 10, 'text': 'remark ' + tokens[0]}]
        raw['aclList'].append(unclaimed)
        raw['ignoredConfiguration'] = ('snmp-server community ' + tokens[2] + ' RO access-list SNMP\n'
                                       f'ip ospf message-digest-key 1 md5 {tokens[3]}\n'
                                       f'ip ospf authentication-key {tokens[4]}\n'
                                       f'standby 1 authentication {tokens[5]}\n'
                                       f'neighbor 192.0.2.2 password 7 {tokens[6]}\n'
                                       f'future-config {tokens[7]}')
        captures = {f.LIST: json.dumps(raw)}
        ace = {'sequence': 10, 'remark': 'converg fixture first'}
    return captures, tokens, ace


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('damage', [None, 'remark_differs', 'bad_remark', 'bad_header'])
def test_planted_acl_secrets_through_actions(monkeypatch, tmp_path, capsys, platform, damage):
    captures, tokens, ace = planted(platform)
    if damage == 'remark_differs':
        ace['remarks' if platform == IOS else 'remark'] = ['different intended text'] if platform == IOS else 'different intended text'
    if damage == 'bad_remark':
        if platform == IOS:
            captures[f.CONFIG] += 'ip access-list extended BAD\n malformed ' + tokens[0] + '\n'
        else:
            payload = json.loads(captures[f.LIST])
            payload['aclList'][0]['sequence'][0]['text'] = 'remark ' + tokens[0]
            payload['aclList'][0]['sequence'][0]['ruleFilter'] = {'private': tokens[0]}
            captures[f.LIST] = json.dumps(payload)
    if damage == 'bad_header':
        if platform == IOS:
            captures[f.CONFIG] += 'ip access-list unknown ' + tokens[0] + '\n'
        else:
            payload = json.loads(captures[f.LIST])
            payload['aclList'][0]['sequence'][0]['sequenceNumber'] = 0
            captures[f.LIST] = json.dumps(payload)
    raw_task = task(platform, [ace])
    plan = plan_for(raw_task)
    device = plan.reads[0].device
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.append_task(run, raw_task)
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
    paths = [path for path in tmp_path.rglob('*') if path.is_file()]
    assert any(path.name.startswith('observations_') for path in paths)
    assert any(path.name.startswith('converg-') and path.suffix == '.json' for path in paths)
    surfaces += [path.read_bytes().decode(errors='replace') for path in paths]
    for token in tokens:
        assert all(token not in surface for surface in surfaces), 'device remark text escaped'
    assert result.status == ('PASS' if damage is None else 'FAIL'), result.summary
    if damage is None:
        assert enforced['converg_status'] == 'PASS'
    else:
        assert error and enforced is None
        assert any(code in result.codes for code in ('STATE_MISMATCH', 'EVIDENCE_UNAVAILABLE', 'OBSERVATION_FAILED'))


@pytest.mark.parametrize('value', [
    {'ipv4': {}, 'ipv6': {}, 'mac': {}, 'raw': 'secret'},
    {'ipv4': {'A': {'remarks': {'10': ['plaintext']}, 'sequences': [10]}}, 'ipv6': {}, 'mac': {}},
    {'ipv4': {'A': {'remarks': {}, 'sequences': [True]}}, 'ipv6': {}, 'mac': {}},
    {'ipv4': {'A': {'remarks': {}, 'sequences': ['10']}}, 'ipv6': {}, 'mac': {}},
])
def test_configuration_schema_refuses_raw_or_mistyped_values(value):
    with pytest.raises(ValueError, match='projection'):
        f.validate_config(value)


@pytest.mark.parametrize('raw', [
    'ip access-list unknown secret-token\n',
    'ip access-list extended A\n broken secret-token\n',
    'ip access-list extended A\n 0 remark secret-token\n',
    'ip access-list extended A\nip access-list extended A\n',
])
def test_config_error_text_is_fixed(raw):
    with pytest.raises(PackError) as caught:
        ios_acl.parse_config(raw)
    assert 'secret-token' not in str(caught.value)
    assert 'line ' in str(caught.value) and 'block ' in str(caught.value)
    assert caught.value.__suppress_context__ or caught.value.__context__ is None
