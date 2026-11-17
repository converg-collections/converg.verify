"""Adapter diagnostics remain value-free through classification and sealed replay."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    classify,
    coverage,
    deciding,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import UnclaimedReasons
from test_deciding import action, enforce_action, fragment, seal
from test_seal_logic import HOSTVARS, bgp_task
from test_structured_expected import publish

REASONS = ('no_reader_for_leaf', 'no_reader_for_mode', 'mode_required', 'wrong_interface_type',
           'no_reader_for_cell', 'no_reader_for_protocol', 'uncertified_read', 'unparsed_line_argument')
PATH = 'config.neighbors[0].remote_as'


class DiagnosticAdapter:
    def __init__(self, original):
        self.original = original
        self.diagnostics = UnclaimedReasons('no_reader_for_mode', {PATH: 'mode_required',
            'config.neighbors[0].neighbor_address': 'mode_required'})

    def __getattr__(self, name):
        return getattr(self.original, name)

    def unclaimed_reasons(self, fields):
        return self.diagnostics

    def to_assertions(self, device, fields, binding):
        fields = deepcopy(fields)
        fields['neighbors'] = fields['neighbors'][1:]
        return self.original.to_assertions(device, fields, binding)

    to_intent = to_assertions


@pytest.fixture
def probe(monkeypatch):
    task = planning.captured_task(bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001'))
    original = adapters.for_action(task.action)
    task = replace(task, fields=original.extract({'state': 'merged', 'config': {
        'as_number': '65001', 'neighbors': [
            {'neighbor_address': '10.100.0.3', 'remote_as': '65003'},
            {'neighbor_address': '10.100.0.2', 'remote_as': '65002'}]}}))
    adapter = DiagnosticAdapter(original)
    monkeypatch.setitem(adapters._ADAPTERS, task.action, adapter)
    return task, adapter


def records(task):
    result = classify.classify(task, planning.network_hosts(HOSTVARS))
    return result, classify.coverage_for(task, result)


@pytest.mark.parametrize('reason', REASONS)
def test_each_reason_is_accepted(probe, reason, monkeypatch):
    task, adapter = probe
    adapter.diagnostics = UnclaimedReasons(reason, {PATH: reason})
    monkeypatch.setattr(adapter, 'supports', lambda fields: False)
    result, found = records(task)
    assert result.availability_reason == reason
    assert all(item['reason'] == reason for item in found)
    coverage.validate(found)


@pytest.mark.parametrize('damage', ['task_reason', 'leaf_reason', 'absent_path', 'wildcard', 'unspellable',
                                    'wrong_type', 'raising', 'unhashable'])
def test_invalid_hook_fails_closed(probe, monkeypatch, damage):
    task, adapter = probe
    choices = {
        'task_reason': UnclaimedReasons('unknown', {PATH: 'mode_required'}),
        'leaf_reason': UnclaimedReasons('no_reader_for_mode', {PATH: 'unknown'}),
        'absent_path': UnclaimedReasons(None, {'config.neighbors[9].remote_as': 'mode_required'}),
        'wildcard': UnclaimedReasons(None, {'config.neighbors[].remote_as': 'mode_required'}),
        'unspellable': UnclaimedReasons(None, {'bad key': 'mode_required'}),
        'wrong_type': (None, {}),
        'unhashable': UnclaimedReasons([], {}),
    }
    if damage == 'raising':
        def raises(fields):
            raise RuntimeError('private diagnostic')
        monkeypatch.setattr(adapter, 'unclaimed_reasons', raises)
    else:
        adapter.diagnostics = choices[damage]
    if damage == 'unspellable':
        task = replace(task, fields={**task.to_dict()['fields'], 'leaf_paths': [PATH, 'bad key']})
    result, found = records(task)
    assert result.klass == classify.UNSUPPORTED
    assert result.availability_reason == 'no_admission_for_leaf'
    assert all(item['reason'] == 'no_admission_for_leaf' for item in found)
    assert 'private diagnostic' not in str(found)


@pytest.mark.parametrize('branch', ['invalid_fields', 'supports', 'conversion'])
def test_task_reason_only_on_refusal(probe, monkeypatch, branch):
    task, adapter = probe
    if branch == 'invalid_fields':
        monkeypatch.setattr(adapter, 'invalid_fields', lambda fields: ('config',))
    elif branch == 'supports':
        monkeypatch.setattr(adapter, 'supports', lambda fields: False)
    else:
        def raises(*args):
            raise ValueError('conversion')
        monkeypatch.setattr(adapter, 'to_assertions', raises)
    result, found = records(task)
    assert result.availability_reason == 'no_reader_for_mode'
    assert found[0]['reason'] == 'no_reader_for_mode'
    assert next(item for item in found if item['path'] == PATH)['reason'] == 'mode_required'


@pytest.mark.parametrize('branch,reason', [
    ('state', 'unsupported_state'), ('hidden', 'arguments_withheld'), ('empty', 'no_subject_in_scope'),
    ('unknown_action', 'no_adapter_for_action'), ('host', 'host_not_declared'),
    ('unresolved', 'host_unresolved'), ('platform', 'no_pack_for_platform'),
    ('failed', None), ('unreachable', None), ('check_mode', None), ('conflict', None), ('skipped', None),
])
def test_non_refusal_reason_is_preserved(probe, monkeypatch, branch, reason):
    task, adapter = probe
    hosts = planning.network_hosts(HOSTVARS)
    if branch == 'state':
        task = replace(task, fields={**task.to_dict()['fields'], 'state': 'deleted'})
    elif branch == 'empty':
        monkeypatch.setattr(adapter, 'to_assertions', lambda *args: [])
    elif branch == 'hidden':
        task = replace(task, args_available=False)
    elif branch == 'unknown_action':
        task = replace(task, action='unknown.action')
    elif branch in {'host', 'unresolved'}:
        task = replace(task, host='missing' if branch == 'host' else '{{ host }}')
    elif branch in {'platform', 'conflict'}:
        hosts[task.host] = 'unknown' if branch == 'platform' else 'arista.eos.eos'
    else:
        task = replace(task, **{branch: True})
    result = classify.classify(task, hosts)
    assert result.availability_reason == reason


def test_partial_withholding_keeps_other_leaves_and_assertions(probe):
    task, adapter = probe
    fields = adapter.extract({'state': 'merged', 'config': {'as_number': '65001', 'neighbors': [
        {'neighbor_address': '10.100.0.2', 'remote_as': '65002'},
        {'neighbor_address': '10.100.0.3', 'remote_as': '65003'}]}})
    task = replace(task, fields=fields)
    result, found = records(task)
    assert result.klass == classify.SUPPORTED_CONFIG
    leaves = {item['path']: item for item in found}
    assert leaves[PATH]['reason'] == 'mode_required'
    assert leaves['config.neighbors[1].remote_as']['disposition'] == 'verified'
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    values = [item.to_dict() for item in plan.intents]
    assert len(values) == 1
    assert values[0]['subject']['key'] == '10.100.0.3'
    assert any(a['attribute'] == 'remote_as' for a in values[0]['assertions'])


def test_diagnostics_through_publication_and_enforce(probe, monkeypatch, tmp_path):
    task, _ = probe
    plan = planning.build_plan([task.to_dict()], HOSTVARS, preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'diagnostics', 0
    sealed = seal(plan.to_dict())
    fragments = [fragment(digest=sealed['digest'])]
    # The IOS session claim also reads its neighbor's detail: a complete record with no timer, with
    # the summary's read bracket in each round.
    from read_fixtures import detail_record, timing
    for read in plan.reads:
        if read.read_id == 'bgp.neighbor_detail':
            detail = detail_record(read.parameters['peer']).to_dict()
            for number, acquisition in enumerate(detail['rounds']):
                acquisition['timing'] = timing(5 + 5 * number, 5 + 5 * number)
            fragments[0]['observations'].append(detail)
    run, _ = publish(tmp_path, monkeypatch, sealed, fragments, 'PASS')
    public = spool.read_document(run, 'verdict')
    assert public['scope']['unclaimed'] == coverage.unclaimed(plan.coverage)
    stored = spool.read_document(run, 'plan')
    changed = next(item for item in stored['coverage'] if item['path'] == PATH)
    changed['reason'] = 'no_reader_for_leaf'
    assert 'INTEGRITY_FAILED' in deciding.reconcile(stored, fragments).codes
    (run.path / 'plan.json').write_text(json.dumps(stored))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch).run()


def test_cell_reason_precedes_hook_reason(probe, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
    task, adapter = probe
    original = adapter.subject_keys(task.host, task.to_dict()['fields'])
    monkeypatch.setattr(adapter, 'subject_keys', lambda *args: (
        replace(original[0], cell=Cell.from_dict({'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'unread'})),))
    result, _ = records(task)
    assert result.availability_reason == 'no_reader_for_cell'


def test_optional_task_reason_keeps_default_and_unmapped_leaves(probe, monkeypatch):
    task, adapter = probe
    adapter.diagnostics = UnclaimedReasons(None, {PATH: 'mode_required'})
    monkeypatch.setattr(adapter, 'supports', lambda fields: False)
    result, found = records(task)
    assert result.availability_reason == 'no_admission_for_leaf'
    assert all(item['reason'] == ('mode_required' if item['path'] == PATH else 'no_admission_for_leaf')
               for item in found)


def test_unknown_and_preservation_reasons_are_not_coverage():
    for reason in ('unknown', 'age_beyond_certified_range'):
        with pytest.raises(ValueError, match='availability'):
            coverage.validate([{'sequence': 1, 'device': 'ios-01', 'action': 'test.action', 'path': None,
                                'disposition': 'unclaimed', 'reason': reason}])
