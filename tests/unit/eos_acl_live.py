"""SYNTHETIC raw tasks paired with unchanged, committed EOS device captures."""
import json
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    artifact,
    classify,
    deciding,
    planning,
    spool,
)
from test_acl_category import retained
from test_capture_arguments import make_result, records
from test_deciding import action, decided_run, enforce_action

ACTION = 'arista.eos.eos_acls'
PLATFORM = 'arista.eos.eos'
FIXTURES = Path(__file__).parent / 'fixtures'
PREFIX = 'config[].acls[].aces[].'
CONTAINERS = tuple(PREFIX + name for name in (
    'source.port_protocol', 'destination.port_protocol', 'hop_limit'))


def arguments(ace=None, *, afi='ipv4', name='CONVERG_ACL_V4'):
    if ace is None:
        ace = {'sequence': 20, 'grant': 'permit', 'protocol': 'tcp',
               'source': {'host': '192.0.2.1'}, 'destination': {'any': True}}
    return {'state': 'merged', 'config': [{'afi': afi, 'acls': [
        {'name': name, 'aces': [ace]}]}]}


def capture(callback, monkeypatch, raw):
    rebuild = adapting.task_module_arguments
    rebuilt = []

    def track_rebuild(adapter, args):
        result = rebuild(adapter, args)
        rebuilt.append(result)
        return result

    with monkeypatch.context() as patch:
        patch.setattr(adapting, 'task_module_arguments', track_rebuild)
        callback.v2_runner_on_ok(make_result(ACTION, raw))
    assert len(rebuilt) == 1 and rebuilt[0] is not None
    record = records()[-1]
    assert record['args_available'] is True
    classified = classify.classify(planning.captured_task(record), {'device-01': PLATFORM})
    return record, classified, rebuilt[0]


def publish_record(tmp_path, monkeypatch, record, captures, status='PASS'):
    plan = planning.build_plan([record], {'device-01': {'ansible_network_os': PLATFORM}},
                              preservation_enabled=False,
                              sampling_policy=planning.SamplingPolicy(initial_delay=0))
    if status == 'PASS':
        assert not plan.problems
    plan.run_id, plan.observation_started_at = 'eos-acl-live', 0
    if plan.reads:
        sealed, fragments = retained(plan, {key: (FIXTURES / value).read_text()
                                           for key, value in captures.items()})
    else:
        sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
        fragments = []
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == status, (decision.codes, decision.summary)
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    written = artifact.write(tmp_path / 'written', plan.run_id, decision, body, {})
    document = json.loads(written.path.read_text())
    assert document['coverage'] == plan.coverage
    assert artifact.recomputed_result(decision, body)['status'] == status
    run = decided_run(tmp_path, monkeypatch, sealed, fragments, records=[record])
    assert spool.read_document(run, 'verdict')['status'] == status
    assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == status
    if status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == status
    else:
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    stored, observations, problems = deciding.load_evidence(run)
    assert not problems
    replay = deciding.reconcile(stored, observations, run_id=run.token)
    assert replay.status == status
    assert replay.coverage == document['coverage']
    assert [item.to_dict() for item in replay.findings] == document['findings']
    return document


def adapter():
    return adapters.for_action(ACTION)
