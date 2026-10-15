"""The checks behind joint rows and derived reads, one per guarded property."""
import json
from copy import deepcopy
from dataclasses import replace

import derived_gate
import joint_gate
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    engine,
    observing,
    packs,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.facts import CellFacts, FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, ReadInstance
from joint_gate import CELL, DEP_READ, IOS, SRC_READ
from test_observing import Clock


@pytest.fixture(autouse=True)
def close_spool():
    spool.close_run()
    yield
    spool.close_run()
    spool.clear_capture_failure()


SUBJECT = c.SubjectKey('beta', CELL, 'a')
OWN = c.Ref('alpha', 'jsrc', CELL, None, 'state')


def joint_row(**changes):
    return replace(c.Row(SUBJECT, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'points', DEP_READ,
                         evidence=OWN), **changes)


def own_fact(subject=SUBJECT):
    return c.FactRecord(subject, joint_gate.DEP_FIELDS, {'key': subject.key, 'present': True, 'state': 'up'})


class OneFamily:
    """An index holding one referenced family, and nothing else."""

    def __init__(self, family):
        self.value = family

    def family(self, device, category, cell):
        return self.value


def source_family(**values):
    return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey('alpha', CELL, key), joint_gate.SRC_FIELDS,
                                            {'key': key, 'present': True, **extra}) for key, extra in values.items()))


def test_joint_interval_refused_at_evaluation(monkeypatch):
    joint_gate.install(monkeypatch)
    index = OneFamily(source_family(a={'state': 'up'}))
    assert engine.evaluate_row(joint_row(), own_fact(), index).status is c.RowStatus.PROVEN
    with pytest.raises(ValueError, match='cannot license an interval'):
        engine.evaluate_row(joint_row(ceiling='interval', witness='state'), own_fact(), index)


def test_joint_ceiling_comes_from_the_referenced_fields(monkeypatch):
    joint_gate.install(monkeypatch)
    index = OneFamily(source_family(a={'state': 'up'}))
    # present is a CONFIG field of the referenced category: a point, never sampled points.
    config = joint_row(field='present', expected=c.Equals(True), evidence=replace(OWN, field='present'))
    assert engine.evaluate_row(replace(config, ceiling='point'), own_fact(), index).status is c.RowStatus.PROVEN
    with pytest.raises(ValueError, match='evidence ceiling'):
        engine.evaluate_row(config, own_fact(), index)


def test_joint_row_polarity_and_subject(monkeypatch):
    joint_gate.install(monkeypatch)
    index = OneFamily(source_family(a={'state': 'up'}))
    with pytest.raises(ValueError, match='unadmitted row polarity'):
        engine.evaluate_row(joint_row(polarity='sometimes'), own_fact(), index)
    with pytest.raises(ValueError, match='different subject'):
        engine.evaluate_row(joint_row(), own_fact(replace(SUBJECT, key='b')), index)


def test_age_licence_skips_joint_rows(monkeypatch):
    joint_gate.install(monkeypatch)
    row = joint_row(temporal='stable', ceiling='interval', witness='state')
    monkeypatch.setitem(categories.REGISTRY, 'jdep', replace(joint_gate.DEPENDENT, rows=lambda item: (row,)))
    obligation = Obligation('0123456789abcdef', 'beta', 'jdep.held', 'a', {}, cell=CELL, category='jdep',
                            required_samples=3)

    class NoWitness:
        def witness_source(self, *args):
            raise AssertionError('a joint row reached the interval licence')

    entry = CellFacts(c.FamilyFacts((own_fact(),)))
    assert verdict._age_licensed(obligation, entry, planning.SamplingPolicy(), NoWitness()) is None


def test_reference_family_resolution(monkeypatch):
    joint_gate.install(monkeypatch)
    other = joint_gate.read('jsrc.other')
    binding = bindings.REGISTRY[('jsrc', IOS)]
    monkeypatch.setitem(bindings.REGISTRY, ('jsrc', IOS), replace(binding, reads=(*binding.reads, other)))
    monkeypatch.setitem(bindings._READ_REGISTRY, (IOS, 'jsrc.other', CELL), other)
    table = ReadInstance.create('alpha', IOS, SRC_READ, CELL, {}, f'show synthetic {SRC_READ}')
    extra = ReadInstance.create('alpha', IOS, 'jsrc.other', CELL, {}, 'show synthetic jsrc.other')

    def obligation(name, reads):
        return Obligation(name * 16, 'alpha', 'jsrc.claimed', 'a', {}, cell=CELL, category='jsrc',
                          reads=tuple(read.read for read in reads))

    apart = FactIndex([table, extra], [], [obligation('1', [table]), obligation('2', [extra])])
    with pytest.raises(ValueError, match='ambiguous'):
        apart.family('alpha', 'jsrc', CELL)
    nested = FactIndex([table, extra], [], [obligation('1', [table]), obligation('3', [table, extra])])
    assert nested.family('alpha', 'jsrc', CELL) is None
    assert sorted(read.read_id for read in nested.family_reads('alpha', 'jsrc', CELL)) == sorted([SRC_READ, 'jsrc.other'])
    assert nested.family('beta', 'jsrc', CELL) is None and nested.family_reads('beta', 'jsrc', CELL) == ()


def test_artifact_refuses_an_unsafe_reference(monkeypatch):
    joint_gate.install(monkeypatch)
    plan = joint_gate.plan_for(joint_gate.tasks('same', source='bad name'))
    dependent = next(item for item in plan.obligations if item.device == 'beta')
    assert dependent.rows[0].evidence.device == 'bad name'
    wire = json.loads(json.dumps(dependent.to_dict()))
    with pytest.raises(artifact.ArtifactError, match='reference.device'):
        artifact._validate_obligation(wire, 0, {(read.device, read.read) for read in plan.reads})


def test_artifact_refuses_an_altered_template(monkeypatch):
    derived_gate.install(monkeypatch)
    plan = derived_gate.plan_for(derived_gate.tasks())
    template = next(read for read in plan.reads if read.derivation is not None).to_dict()
    assert artifact._validate_read(template, 0) == (template['device'], template['read'])
    for change in ({'parameters': {'peer': 'a'}}, {'command': 'show synthetic peer a'},
                   {'derivation': {**template['derivation'], 'map': {'peer': 'state'}}}):
        with pytest.raises(artifact.ArtifactError, match='template differs'):
            artifact._validate_read({**template, **change}, 0)


def test_category_functions_are_validated():
    with pytest.raises(ValueError, match='functions must map names to callables'):
        replace(joint_gate.DEPENDENT, functions={'one_of': 'not callable'})


def test_row_evidence_must_be_a_reference():
    with pytest.raises(ValueError, match='must be a reference'):
        joint_row(evidence=OWN.to_dict())
    scope = c.Scope('beta', CELL)
    with pytest.raises(ValueError, match='must be a reference'):
        c.SetRow(scope, c.Quantifier.EACH, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', 'r',
                 evidence=OWN.to_dict())


def test_template_derivation_is_validated():
    good = {'source': {'device': 'zulu', 'category': 'dsrc', 'cell': {}}, 'map': {'peer': 'key'}}
    template = ReadInstance.create('alpha', IOS, 'dsrc.peer', CELL, {}, 'show synthetic peer {peer}', derivation=good)
    assert ReadInstance.from_dict(json.loads(json.dumps(template.to_dict()))) == template
    for bad in ({'source': good['source']}, {**good, 'map': {}}, {**good, 'source': {'device': 'zulu'}}):
        with pytest.raises(ValueError, match='malformed derivation'):
            ReadInstance.create('alpha', IOS, 'dsrc.peer', CELL, {}, 'show synthetic peer {peer}', derivation=bad)
    with pytest.raises(ValueError, match='malformed derivation'):
        ReadInstance.create('alpha', IOS, 'dsrc.peer', CELL, {'peer': 'a'}, 'show synthetic peer a', derivation=good)


def test_failed_template_does_not_hold_sampling(monkeypatch):
    derived_gate.install(monkeypatch)
    plan = derived_gate.plan_for(derived_gate.tasks())
    dependent = [replace(item, required_samples=3).to_dict() for item in plan.obligations
                 if item.device == derived_gate.DEPENDENT]
    reads = [read for read in plan.reads if read.device == derived_gate.DEPENDENT]
    clock = Clock()
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=60)
    observations, count = observing.observe_device(
        derived_gate.DEPENDENT, packs.for_platform(IOS), dependent, lambda command, timeout: '{}',
        reads=reads, policy=policy, started_at=0, now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-15T00:00:00Z')
    # The template failed, so no sample can settle it: one round, not a wait until the deadline.
    assert count == 1
    assert [item.error for item in observations] == [f'parameters not yet observed on {derived_gate.SOURCE}']


def test_edited_template_failure_is_refused(monkeypatch, tmp_path):
    derived_gate.install(monkeypatch)
    flow = derived_gate.run_flow(monkeypatch, tmp_path, {}, skip=(derived_gate.SOURCE,))
    fragment = deepcopy(flow.fragments[0])
    # Claim the template resolved to nothing, so the obligation would read no derived read.
    fragment['observations'][0]['error'] = None
    result = deciding.reconcile(flow.sealed, [fragment])
    assert result.codes[0] == 'INTEGRITY_FAILED'
    assert any('derived read parameters differ from the facts they were derived from' in detail
               for _code, detail in result.problems)
