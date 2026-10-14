"""Executable absence needs complete enumeration and sealed membership."""
import json
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    engine,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from deletion_gate import CATEGORY, CELL, EOS, FIELDS, IOS, execute, install, plan_for, rows, task
from test_deciding import action, enforce_action


@pytest.fixture(autouse=True)
def close_spool():
    spool.close_run()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def test_deleted_still_configured(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {'alpha': {}})
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH']
    assert 'alpha is still configured; observed present: true' in result.summary


def test_deleted_absent(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {})
    assert result.status == 'PASS', result.summary
    assert 'absent from the enumerating read' in result.findings[0].detail


@pytest.mark.parametrize('entries,expected', [(['keep'], 'PASS'), (['remove'], 'FAIL'), ([], 'PASS')])
def test_deleted_with_entries(monkeypatch, tmp_path, entries, expected):
    result, plan, _ = execute(monkeypatch, tmp_path, [task(config={'alpha': {'entries': ['remove']}})],
                             {'alpha': {'entries': entries}})
    assert result.status == expected, result.summary
    assert all(row.field == 'entries' for item in plan.obligations for row in item.rows)
    if expected == 'FAIL':
        assert 'remove' in result.summary and result.codes == ['STATE_MISMATCH']


@pytest.mark.parametrize('extra', [False, True])
def test_overridden(monkeypatch, tmp_path, extra):
    records = {'alpha': {}, 'beta': {}}
    if extra:
        records['gamma'] = {}
    result, _, _ = execute(monkeypatch, tmp_path,
        [task('overridden', {'alpha': {'present': True}, 'beta': {'present': True}})], records)
    assert result.status == ('FAIL' if extra else 'PASS'), result.summary
    if extra:
        assert 'gamma' in result.summary and result.codes == ['STATE_MISMATCH']
    else:
        assert any('no unnamed subject exists' in finding.detail for finding in result.findings)


def test_zero_incomplete_never_proves(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path,
        [task('overridden', {'alpha': {'present': True}, 'beta': {'present': True}})], {}, incomplete=True)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE']
    assert all(finding.status != 'met' for finding in result.findings)


@pytest.mark.parametrize('state', ['deleted', 'overridden'])
def test_classification_needs_enumeration(monkeypatch, state):
    install(monkeypatch, EOS)
    plan = plan_for([task(state)], EOS)
    assert plan.coverage[0]['reason'] == 'no_certified_enumeration'
    assert not plan.obligations
    result = deciding.reconcile({**plan.to_dict(), 'digest': plan.digest()}, [])
    assert 'no certified enumeration' in result.summary


def test_lookup_read_absence_backstop(monkeypatch, tmp_path):
    def force_lookup(plan):
        install(monkeypatch, IOS, enumerates=False)
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {}, change_plan=force_lookup)
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert 'subject absence needs an enumerating read' in result.summary


def test_composition_last_writer(monkeypatch):
    install(monkeypatch)
    merged = task('merged', {'alpha': {'present': True, 'enabled': True, 'entries': ['keep', 'remove']}}, 1)
    deleted = task(sequence=2)
    plan = plan_for([merged, deleted])
    item = plan.intents[0]
    assert item.state == 'deleted'
    assert [(a.attribute, a.polarity) for a in item.assertions] == [('present', c.Polarity.ABSENT)]
    merged['sequence'] = 3
    item = plan_for([deleted, merged]).intents[0]
    assert item.state == 'merged' and all(a.polarity is c.Polarity.ASSERTED for a in item.assertions)
    assert item.entries == ('keep', 'remove')
    deleted['fields']['config'] = {'alpha': {'entries': ['remove']}}
    deleted['sequence'] = 4
    item = plan_for([merged, deleted]).intents[0]
    assert item.entries == ('keep',)
    assert next(a for a in item.assertions if a.attribute == 'entries').polarity is c.Polarity.ASSERTED


def fact(key='alpha', **values):
    return c.FactRecord(c.SubjectKey('router', CELL, key), FIELDS, {'key': key, 'present': True, **values})


def test_contains_membership():
    scope = c.Scope('router', CELL, (c.FieldContains('owners', 'owner'),))
    yes, no, scalar = fact(owners=['owner', 'other']), fact('beta', owners=['other']), fact('gamma', owners='owner')
    assert engine.scope_members(scope, c.FamilyFacts((yes, no, scalar))) == (yes,)
    assert c.Scope.from_dict(scope.to_dict()) == scope
    unknown = replace(yes, unreadable=frozenset({'owners'}), unreadable_reasons={'owners': 'sources_disagree'})
    outcome = engine.scope_members(scope, c.FamilyFacts((unknown,)))
    assert outcome.reason == 'scope_undetermined' and 'sources_disagree' in outcome.detail
    assert engine.scope_members(scope, c.FamilyFacts((fact(),))).reason == 'scope_undetermined'
    typed = replace(scope, where=(c.FieldContains('owners', True),))
    assert not engine.scope_members(typed, c.FamilyFacts((fact(owners=[1]),)))


def select_keys(keys):
    def select(plan):
        item = replace(plan.obligations[0], expected={'selection_keys': keys})
        plan.obligations = [replace(item, rows=rows(item))]
    return select


def test_selection_hook_selects_from_sealed_data(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {'alpha': {}, 'beta': {}},
                           change_plan=select_keys(['beta']))
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    assert 'beta' in result.summary and 'alpha' not in result.summary


def test_selection_hook(monkeypatch, tmp_path):
    selection = {'keys': ['gamma']}
    result, plan, run = execute(monkeypatch, tmp_path, [task()], {'alpha': {}},
                                change_plan=select_keys(selection['keys']))
    assert result.status == 'PASS', result.summary
    assert any('no selected subject exists' in finding.detail for finding in result.findings)
    row = plan.obligations[0].rows[0]
    selection['keys'].append('alpha')
    assert row.scope.selection['keys'] == ('gamma',)
    assert c.row_from_dict(row.to_dict()) == row
    stored = spool.read_document(run, 'plan')
    stored['obligations'][0]['rows'][0]['scope']['selection']['keys'].append('alpha')
    (run.path / 'plan.json').write_text(json.dumps(stored))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize('values', [
    {'enabled': True}, {'present': True, 'enabled': True}, {'enabled': True, 'present': True},
])
def test_absence_contract_and_unreadable(monkeypatch, values):
    binding = install(monkeypatch)
    subject = fact().subject
    item = engine.assert_named(CATEGORY, binding, subject, values, 'deleted')
    for operation in (lambda: engine.compose(CATEGORY, [item], {IOS: binding}),
                      lambda: engine.validate_assertions(CATEGORY, binding, item)):
        with pytest.raises(ValueError, match='absence is a presence or sequence claim'):
            operation()
    absent = engine.assert_named(CATEGORY, binding, subject, {'present': True}, 'deleted')
    absent = replace(absent, state='overridden')
    assert engine.fill_defaults(CATEGORY, binding, absent) == absent
    assert engine.default_gaps(CATEGORY, absent) == ()
    row = c.Row(subject, 'entries', c.Equals({'seq': 1}), c.Polarity.ABSENT, 'point', 'point', 'read')
    assert engine.evaluate_row(row, fact(entries=[{'seq': 1, 'other': True}])).status is c.RowStatus.PROVEN
    assert engine.evaluate_row(row, fact(entries=[{'seq': 1}])).status is c.RowStatus.REFUTED
    unreadable = replace(fact(entries=[]), unreadable={'entries'}, unreadable_reasons={'entries': 'sources_disagree'})
    assert engine.evaluate_row(row, unreadable).reason == 'sources_disagree'
    with pytest.raises(ValueError, match='absence is a presence or sequence claim'):
        engine.evaluate_row(replace(row, field='enabled'), fact(enabled=True))


@pytest.mark.parametrize('bad', ['', ' ', '{secret}', 'line\nbreak'])
def test_zero_detail_validated(bad):
    with pytest.raises(ValueError):
        c.SetRow(c.Scope('router', CELL), c.Quantifier.EACH, 'present', c.Equals(False), c.Polarity.ABSENT,
                 'point', 'point', 'read', at_least=0, empty_detail=bad)


def test_selection_leaves_are_validated():
    artifact._validate_selection({'labels': {'app': ['alpha', None, True, 1]}}, 'selection')
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_selection({'labels': {'app': '{unsafe}'}}, 'selection')


@pytest.mark.parametrize('state', ['deleted', 'overridden'])
def test_preservation_names_deleted_and_set_members(monkeypatch, tmp_path, state):
    result, plan, _ = execute(monkeypatch, tmp_path, [task(state)], {'alpha': {}, 'gamma': {}}, preservation=True)
    assert any(item['key'] == 'alpha' for item in plan.preservation['subjects'])
    peers = {item['peer'] for item in result.preservation['findings']}
    assert 'alpha' not in peers
    if state == 'overridden':
        assert 'gamma' not in peers
    else:
        assert 'gamma' in peers


def test_selection_hook_contract(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    install(monkeypatch)
    scope = c.Scope('router', CELL, category='deletion', selection={'keys': ['alpha']},
                    where=(c.FieldIn('key', {'alpha'}, negated=True),))
    family = c.FamilyFacts((fact(), fact('beta')))
    assert engine.scope_members(scope, family) == ()
    monkeypatch.setitem(categories.REGISTRY, 'deletion', replace(CATEGORY, select_scope=None))
    with pytest.raises(ValueError, match='selection hook'):
        engine.scope_members(scope, family)
    unknown = c.RowOutcome(c.RowStatus.UNKNOWN, 'scope_undetermined', 'labels unreadable')
    monkeypatch.setitem(categories.REGISTRY, 'deletion', replace(CATEGORY, select_scope=lambda selection, family: unknown))
    assert engine.scope_members(scope, family) == unknown
    monkeypatch.setitem(categories.REGISTRY, 'deletion', replace(CATEGORY, select_scope=lambda selection, family: (fact('outside'),)))
    with pytest.raises(ValueError, match='outside its family'):
        engine.scope_members(scope, family)


def test_classification_checks_required_reads_beside_additions(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    binding = install(monkeypatch, EOS)
    addition = replace(binding.reads[0], read_id='deletion.extra', enumerates=True)
    binding = replace(binding, reads=(*binding.reads, addition), kind_reads={'deletion.configured': ('deletion.extra',)})
    monkeypatch.setitem(bindings.REGISTRY, ('deletion', EOS), binding)
    assert plan_for([task()], EOS).coverage[0]['reason'] == 'no_certified_enumeration'


def test_scalar_absence_row_is_integrity_failure(monkeypatch, tmp_path):
    def scalar(plan):
        item = replace(plan.obligations[0], expected={'claims': [
            {'field': 'enabled', 'value': True, 'polarity': 'absent'}]})
        plan.obligations = [replace(item, rows=rows(item))]
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {'alpha': {'enabled': True}}, change_plan=scalar)
    assert result.codes == ['INTEGRITY_FAILED']
    assert 'absence is a presence or sequence claim' in result.summary


@pytest.mark.parametrize('condition', [c.FieldIn('owners', {'owner'}, negated=True), c.FieldContains('owners', 'owner')])
def test_scope_missing_and_unreadable_stay_unknown(condition):
    scope = c.Scope('router', CELL, (condition,))
    assert engine.scope_members(scope, c.FamilyFacts((fact(),))).reason == 'scope_undetermined'
    unreadable = replace(fact(owners=['owner']), unreadable={'owners'}, unreadable_reasons={'owners': 'unknown_word'})
    outcome = engine.scope_members(scope, c.FamilyFacts((unreadable,)))
    assert outcome.reason == 'scope_undetermined' and 'unknown_word' in outcome.detail


def test_composition_recreates_accumulates_and_keeps_semantics(monkeypatch):
    install(monkeypatch)
    deleted = task(sequence=1)
    merged = task('merged', {'alpha': {'enabled': True}}, 2)
    item = plan_for([deleted, merged]).intents[0]
    assert item.state == 'merged'
    assert [(a.attribute, a.polarity) for a in item.assertions] == [('enabled', c.Polarity.ASSERTED)]
    first = task(config={'alpha': {'entries': ['one']}}, sequence=1)
    second = task(config={'alpha': {'entries': ['two', 'one']}}, sequence=2)
    item = plan_for([first, second]).intents[0]
    assert [(a.attribute, a.value, a.polarity) for a in item.assertions] == [
        ('entries', ('one', 'two'), c.Polarity.ABSENT)]
    merged = task('merged', {'alpha': {'present': True, 'entries': ['keep', 'remove']}}, 1)
    removal = task(config={'alpha': {'entries': ['remove']}}, sequence=2)
    assert plan_for([merged, removal]).intents[0].state == 'merged'
    overridden = task('overridden', {'alpha': {'present': True}, 'beta': {'present': True}}, 1)
    later = task('merged', {'alpha': {'enabled': True}}, 2)
    assert {item.peer: item.state for item in plan_for([overridden, later]).intents} == {
        'alpha': 'overridden', 'beta': 'overridden'}


def test_merged_after_deleted_recreates_the_subject(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path, [task(sequence=1), task('merged', {'alpha': {'enabled': True}}, 2)],
                           {'alpha': {'enabled': True}})
    assert result.status == 'PASS', result.summary


def test_merged_after_overridden_keeps_the_override(monkeypatch, tmp_path):
    tasks = [task('overridden', {'alpha': {'present': True}, 'beta': {'present': True}}, 1),
             task('merged', {'alpha': {'enabled': True}}, 2)]
    result, _, _ = execute(monkeypatch, tmp_path, tasks, {'alpha': {'enabled': True}, 'beta': {}})
    assert result.status == 'PASS', result.summary


@pytest.mark.parametrize('enumerates', [True, False])
def test_zero_minimum_needs_an_enumerating_read(monkeypatch, tmp_path, enumerates):
    def listed(plan):
        item = replace(plan.obligations[0], expected={'listed': ['gamma']})
        plan.obligations = [replace(item, rows=rows(item))]
        install(monkeypatch, IOS, enumerates=enumerates)
    result, _, _ = execute(monkeypatch, tmp_path, [task('merged')], {'alpha': {}}, change_plan=listed)
    if enumerates:
        assert result.status == 'PASS', result.summary
        assert any('no listed subject exists' in finding.detail for finding in result.findings)
    else:
        assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
        assert 'subject absence needs an enumerating read' in result.summary
