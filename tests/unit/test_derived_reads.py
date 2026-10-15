"""Reads whose parameters come from another device's facts, and groups that span devices."""
import json
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    ReadInstance,
)
from derived_gate import (
    DEPENDENT,
    PEER,
    SOURCE,
    TABLE,
    finding,
    install,
    plan_for,
    run_flow,
    tasks,
)
from read_fixtures import timing


@pytest.fixture(autouse=True)
def close_spool():
    spool.close_run()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def outputs(table, peers):
    """The fake device answers: the source table and each derived peer read."""
    result = {'show synthetic table': table}
    result.update({f'show synthetic peer {key}': value for key, value in peers.items()})
    return result


UP = outputs({'a': {}, 'b': {}}, {'a': {'a': {'state': 'up'}}, 'b': {'b': {'state': 'up'}}})


def test_sealed_device_order_puts_the_source_first(monkeypatch):
    install(monkeypatch)
    plan = plan_for(tasks())
    assert plan.problems == []
    # Sorted names would read the dependent device first; the sealed order reads its source first.
    assert sorted(plan.devices) == [DEPENDENT, SOURCE]
    assert plan.devices == [SOURCE, DEPENDENT]
    template = next(read for read in plan.reads if read.read_id == PEER)
    assert template.device == DEPENDENT and template.parameters == {}
    assert template.command == 'show synthetic peer {peer}'
    assert template.derivation == {'source': {'device': SOURCE, 'category': 'dsrc', 'cell': {}}, 'map': {'peer': 'key'}}
    wire = json.loads(json.dumps(template.to_dict()))
    assert ReadInstance.from_dict(wire) == template
    # The identity covers the derivation: another source is another request.
    moved = {**wire, 'derivation': {**wire['derivation'], 'source': {**wire['derivation']['source'], 'device': 'other'}}}
    with pytest.raises(ValueError, match='identity'):
        ReadInstance.from_dict(moved)


def test_dependency_order_and_cycle():
    assert planning.dependency_order({'b', 'a', 'c'}, set()) == ['a', 'b', 'c']
    assert planning.dependency_order({'b', 'a', 'c'}, {('a', 'c'), ('b', 'a')}) == ['c', 'a', 'b']
    with pytest.raises(ValueError, match='cycle'):
        planning.dependency_order({'a', 'b'}, {('a', 'b'), ('b', 'a')})


def test_derived_reads_in_both_directions_are_a_cycle_at_seal(monkeypatch):
    install(monkeypatch)
    plan = plan_for(tasks(both=True))
    assert [code for code, _detail in plan.problems] == ['INTEGRITY_FAILED']
    assert 'cycle' in plan.problems[0][1]


def test_two_device_derived_read_through_every_stage(monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP)
    assert flow.result.status == 'PASS', flow.result.summary
    assert flow.enforced == 'PASS'
    assert flow.commands == ['show synthetic table', 'show synthetic peer a', 'show synthetic peer b']
    dependent = flow.fragments[1]
    assert [item['parameters'] for item in dependent['reads']] == [{'peer': 'a'}, {'peer': 'b'}]
    template = next(read for read in flow.plan.reads if read.read_id == PEER)
    assert all(item['templates'] == [template.read] for item in dependent['reads'])


def test_derived_value_decides_the_dependent_row(monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, outputs({'a': {}}, {'a': {'a': {'state': 'down'}}}))
    assert flow.result.status == 'FAIL'
    assert finding(flow.result, flow.plan)[0].code == 'STATE_MISMATCH'


def forged(flow):
    """A dependent fragment whose derived parameter was edited, consistently with its observation."""
    fragment = deepcopy(flow.fragments[1])
    item = fragment['reads'][0]
    concrete = ReadInstance.create(item['device'], item['platform'], item['read_id'], c.Cell.from_dict(item['cell']),
                                   {'peer': 'z'}, 'show synthetic peer z', templates=tuple(item['templates']))
    old = item['read']
    fragment['reads'][0] = concrete.to_dict()
    for record in fragment['observations']:
        if record['read'] == old:
            record['read'] = concrete.read
    return [flow.fragments[0], fragment]


def test_edited_derived_parameter_is_refused(monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP)
    result = deciding.reconcile(flow.sealed, forged(flow))
    assert result.status == 'FAIL'
    assert result.codes[0] == 'INTEGRITY_FAILED'
    assert any('derived read parameters differ from the facts they were derived from' in detail
               for _code, detail in result.problems)


def test_absent_source_fails_the_dependent_obligation(monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP, skip=(SOURCE,))
    assert flow.result.status == 'FAIL'
    dependent = finding(flow.result, flow.plan)[0]
    assert dependent.code == 'OBSERVATION_FAILED'
    assert f'parameters not yet observed on {SOURCE}' in dependent.detail
    assert flow.commands == []


def test_dependent_observed_first_cannot_read(monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP, order=[DEPENDENT, SOURCE])
    assert flow.commands == ['show synthetic table']
    assert flow.fragments[0]['observations'][0]['error'] == f'parameters not yet observed on {SOURCE}'
    # At decide the source fragment exists, so the stored failure differs from the recomputation.
    assert flow.result.codes[0] == 'INTEGRITY_FAILED'
    assert any(f'derived read parameters differ from the facts they were derived from on {DEPENDENT}' in detail
               for _code, detail in flow.result.problems)


def test_parameter_outside_the_token_floor_is_refused(monkeypatch, tmp_path):
    install(monkeypatch)
    hostile = outputs({'a b': {}}, {})
    flow = run_flow(monkeypatch, tmp_path, hostile, task_records=tasks(source_keys=('a b',), followed=('a',)))
    assert flow.result.status == 'FAIL'
    dependent = finding(flow.result, flow.plan)[0]
    assert dependent.code == 'OBSERVATION_FAILED'
    assert 'outside its declared domain' in dependent.detail
    assert flow.commands == ['show synthetic table']


def test_derived_source_forms_are_validated():
    key = lambda value: True
    read = c.Read('x.peer', c.Cell(), 'show {peer}', json.loads, True, enumerates=False, parameters=('peer',),
                  domains={'peer': key}, sources={'peer': 'derived:speaker'})
    assert dict(read.derived) == {'peer': 'speaker'}
    with pytest.raises(ValueError, match='resolved from observed facts'):
        read.arguments(c.SubjectKey('d', c.Cell(), 'k'))
    with pytest.raises(ValueError, match='invalid intent source'):
        c.Read('x.peer', c.Cell(), 'show {peer}', json.loads, True, enumerates=False, parameters=('peer',),
               domains={'peer': key}, sources={'peer': 'derived:not a field'})
    with pytest.raises(ValueError, match='takes its other parameters from its cell'):
        c.Read('x.peer', c.Cell(), 'show {peer} {name}', json.loads, True, enumerates=False,
               parameters=('peer', 'name'), domains={'peer': key, 'name': key},
               sources={'peer': 'derived:speaker', 'name': 'key'})


def test_eos_vrf_summary_is_still_sealed_from_its_cell():
    from test_bgp_vrf import task
    from test_seal_logic import HOSTVARS

    plan = planning.build_plan([task()], HOSTVARS)
    assert plan.problems == []
    summary = next(read for read in plan.reads if read.read_id == 'bgp.summary')
    assert summary.parameters == {'vrf': 'CVAF'} and summary.derivation is None
    assert summary.command == 'show bgp ipv4 unicast summary vrf CVAF | json'
    assert 'derivation' not in summary.to_dict() and 'templates' not in summary.to_dict()


def test_a_group_reads_from_several_devices(monkeypatch):
    install(monkeypatch)
    here = ReadInstance.create(SOURCE, 'cisco.ios.ios', TABLE, c.Cell(), {}, 'show synthetic table')
    there = ReadInstance.create(DEPENDENT, 'cisco.ios.ios', TABLE, c.Cell(), {}, 'show synthetic table')
    obligation = Obligation('0123456789abcdef', SOURCE, 'dsrc.claimed', 'a', {}, cell=c.Cell(), category='dsrc',
                            reads=(here.read, there.read))
    part = c.Unreadable('b', frozenset({'state'}), 'unknown_word', 'the state word', 'a known word')

    def observed(read, value):
        return Observation(read.read, read.device, 'cisco.ios', '0.1.0', (Acquisition(0, value, timing(5, 5.1)),))

    index = FactIndex([here, there], [observed(here, {'a': {'state': 'up'}}),
                                      observed(there, c.ParseResult({'b': {'state': 'up'}}, (part,)))], [obligation])
    near, far = index.family(SOURCE, 'dsrc', c.Cell()), index.family(DEPENDENT, 'dsrc', c.Cell())
    assert near is far
    assert {fact.subject.device for fact in far.records} == {SOURCE, DEPENDENT}
    # A part from the far read marks the far device's record, not a record on the group's own device.
    marked = far.get(c.SubjectKey(DEPENDENT, c.Cell(), 'b'))
    assert marked.unreadable == frozenset({'state'})
    assert far.get(c.SubjectKey(SOURCE, c.Cell(), 'b')) is None
