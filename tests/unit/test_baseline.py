"""The optional opening play retains exact reads and proves their order."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import baseline as action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    baseline,
    bindings,
    deciding,
    facts,
    obligations,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Observation,
    ReadInstance,
)
from assertion_fixtures import bgp_intent
from read_fixtures import record, timing

FIXTURES = Path(__file__).parent / 'fixtures'
PLATFORMS = {'ios': 'cisco.ios.ios', 'eos': 'arista.eos.eos'}


def document(vendor='ios', end=1):
    platform = PLATFORMS[vendor]
    def reader(command, timeout):
        if command == bindings.read_for(platform, 'bgp.summary', bgp.CELL).command:
            suffix = 'txt' if vendor == 'ios' else 'json'
            return (FIXTURES / f'{vendor}_bgp_summary_established.{suffix}').read_text()
        raise RuntimeError('fixture read unavailable')
    return baseline.collect(f'{vendor}-01', platform, reader, now=lambda: end)


def planned(doc, start=2):
    device = doc['device']
    read = next(ReadInstance.from_dict(item) for item in doc['reads'] if item['read_id'] == 'bgp.summary')
    # Baseline controls exercise summary population, not session stability. Keep
    # the deliberately absent peer claim. A shutdown neighbor derives only claims the
    # summary answers, so no claim pretends a summary alone can prove an IOS session.
    intents = [bgp_intent(device, '10.100.0.9', local_as=65001 if device == 'ios-01' else 65002, remote_as=65002,
                          present=True, enabled=False, sources=(1,), cell=bgp.CELL)]
    items = [replace(claim, reads=(read.read,)) for claim in obligations.sealed(intents, 1)]
    plan = planning.Plan(run_id='baseline-test', devices=[device], packs={device: doc['platform']},
                         reads=[read], obligations=items, intents=intents, observation_started_at=3,
                         sampling_policy=planning.SamplingPolicy(initial_delay=0, interval=1, required_samples=1),
                         preservation={'enabled': True, 'started_monotonic': start, 'excluded': {}})
    plan.baseline = baseline.seal([doc], plan.devices, start)
    value = next(item['rounds'][0]['value'] for item in doc['observations'] if item['read'] == read.read)
    observed = record(value, device=device, platform=doc['platform'], read=read, count=1, bracket=timing(4, 4))
    fragment = {'device': device, 'plan_digest': plan.digest(), 'observations': [observed.to_dict()]}
    return plan, fragment


@pytest.mark.parametrize('vendor', PLATFORMS)
def test_action_retains_document_decodable_by_fact_index(monkeypatch, tmp_path, vendor):
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    monkeypatch.setattr(ActionBase, 'run', lambda *args, **kwargs: {})
    platform, device = PLATFORMS[vendor], f'{vendor}-01'
    raw = (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if vendor == 'ios' else 'json'}").read_text()
    commands = []
    def reader(socket, command, timeout):
        commands.append(command)
        if command == bindings.read_for(platform, 'bgp.summary', bgp.CELL).command:
            return raw
        raise RuntimeError('fixture read unavailable')
    monkeypatch.setattr(action, '_read', reader)
    plugin = object.__new__(action.ActionModule)
    plugin._task = SimpleNamespace(args={}, delegate_to=device)
    plugin._connection = SimpleNamespace(socket_path='fake')
    try:
        result = plugin.run(task_vars={'hostvars': {device: {'ansible_network_os': platform}}})
        name = baseline.document_name(device)
        doc = spool.read_document(run, name)
        assert result['converg_anchors'][name] == baseline.digest(doc)
        reads, ended = baseline.inspect(doc)
        assert ended is not None and len(commands) == len(reads)
        assert all(not item.parameters for item in reads)
        assert all('{vrf}' not in command for command in commands)
        plan, _ = planned(doc, start=ended + 1)
        index = facts.FactIndex(plan.reads, [], plan.obligations,
                               baseline=[(reads, [Observation(**item) for item in doc['observations']])])
        assert index.history(plan.obligations[0]) == ()
        assert index.baseline(plan.obligations[0]).family.records
        assert any(item['error'] for item in doc['observations'])
    finally:
        spool.close_run()


def test_ordered_baseline_is_sealed():
    doc = document()
    result = baseline.seal([doc], ['ios-01', 'eos-01'], 2)
    assert result['ios-01']['sha256'] == baseline.digest(doc)
    assert result['ios-01']['read_ended_monotonic'] == 1
    assert result['eos-01'] == {'rejected': 'baseline_missing'}


def test_baseline_after_global_first_mutation_is_rejected():
    result = baseline.seal([document(end=3)], ['ios-01', 'eos-01'], 2)
    assert result['ios-01'] == {'rejected': 'baseline_after_first_mutation'}


def test_baseline_without_paired_mutation_timing_is_rejected():
    assert baseline.seal([document()], ['ios-01'], None)['ios-01'] == {'rejected': 'baseline_order_unproven'}


def test_baseline_command_must_equal_registered_declaration():
    doc = document()
    doc['reads'][0]['command'] += ' changed'
    assert baseline.seal([doc], ['ios-01'], 2)['ios-01']['rejected'].startswith('baseline_read_mismatch')


def test_no_document_keeps_plan_shape():
    assert 'baseline' not in planning.build_plan([], {}).to_dict()


def test_replay_refuses_baseline_head_mismatch():
    doc = document()
    plan, fragment = planned(doc)
    changed = deepcopy(doc)
    changed['observations'][0]['rounds'][0]['value']['neighbors']['10.100.0.2']['remote_as'] = 65004
    result = deciding.reconcile({**plan.to_dict(), 'digest': plan.digest()}, [fragment], baseline=[changed])
    assert 'INTEGRITY_FAILED' in result.codes
    assert 'head differs' in result.summary


def test_failed_read_is_retained_as_baseline_failure():
    doc = document()
    plan, _ = planned(doc)
    doc['observations'][0]['error'] = 'read failed'
    index = facts.FactIndex(plan.reads, [], plan.obligations,
                           baseline=[([ReadInstance.from_dict(item) for item in doc['reads']],
                                      [Observation(**item) for item in doc['observations']])])
    assert str(index.baseline(plan.obligations[0]).error) == 'baseline_read_failed'
