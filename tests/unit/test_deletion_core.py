"""Executable absence needs complete enumeration and sealed membership."""
import json
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    engine,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from deletion_gate import (
    CATEGORY,
    CELL,
    CONTEXT_CATEGORY,
    EOS,
    FIELDS,
    IOS,
    Adapter,
    execute,
    install,
    plan_for,
    rows,
    select_scope,
    task,
)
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


def deriving(expected, category=CATEGORY):
    """A copy of the category whose first derived claim carries this expectation.

    Seal and both decision boundaries derive through it, so the claim is the one the intent derives.
    """
    def omega(intents):
        derived = category.omega(intents)
        first = replace(derived[0], expected=expected)
        return [replace(first, rows=rows(first)), *derived[1:]]
    return replace(category, omega=omega)


def select_keys(keys, category=CATEGORY):
    return deriving({'selection_keys': keys}, category)


def test_selection_hook_selects_from_sealed_data(monkeypatch, tmp_path):
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {'alpha': {}, 'beta': {}},
                           category=select_keys(['beta']))
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    assert 'beta' in result.summary and 'alpha' not in result.summary


def test_selection_hook(monkeypatch, tmp_path):
    selection = {'keys': ['gamma']}
    result, plan, run = execute(monkeypatch, tmp_path, [task()], {'alpha': {}},
                                category=select_keys(selection['keys']))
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
    scalar = deriving({'claims': [{'field': 'enabled', 'value': True, 'polarity': 'absent'}]})
    result, _, _ = execute(monkeypatch, tmp_path, [task()], {'alpha': {'enabled': True}}, category=scalar)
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
    category = deriving({'listed': ['gamma']})

    def listed(plan):
        install(monkeypatch, IOS, enumerates=enumerates, category=category)
    result, _, _ = execute(monkeypatch, tmp_path, [task('merged')], {'alpha': {}}, change_plan=listed,
                           category=category)
    if enumerates:
        assert result.status == 'PASS', result.summary
        assert any('no listed subject exists' in finding.detail for finding in result.findings)
    else:
        assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
        assert 'subject absence needs an enumerating read' in result.summary


def context_plan(monkeypatch, tasks, category=CONTEXT_CATEGORY):
    install(monkeypatch, category=category)
    plan = plan_for(tasks)
    assert not plan.problems, plan.problems
    return plan


def shape(item):
    return [(a.attribute, a.value, a.polarity) for a in item.assertions]


def test_present_then_delete_composes_to_the_deletion_and_its_context(monkeypatch):
    """The false-PASS case: a later delete never merges into the earlier present expression.

    The deletion keeps its own absence and context; the earlier values reach it only as the
    sealed history of what the subject held, never as presence or as configured values.
    """
    present = task('merged', {'alpha': {'present': True, 'enabled': True, 'entries': ['a', 'b']}}, 1)
    deleted = task(config={'alpha': {'present': True, 'context': {'enabled': False}}}, sequence=2)
    plan = context_plan(monkeypatch, [present, deleted])
    [item] = plan.intents
    assert item.state == 'deleted' and item.sources == (1, 2)
    assert shape(item) == [('present', True, c.Polarity.ABSENT), ('enabled', False, c.Polarity.ASSERTED),
                           ('history', ({'enabled': True},), c.Polarity.ASSERTED)]
    assert not any(a.polarity is c.Polarity.DEFAULT for a in item.assertions)
    assert engine.default_gaps(CONTEXT_CATEGORY, item) == ()
    [obligation] = plan.obligations
    assert [(row.field, row.polarity) for row in obligation.rows] == [('present', c.Polarity.ABSENT)]


def test_present_then_delete_still_present_is_refuted(monkeypatch, tmp_path):
    present = task('merged', {'alpha': {'present': True, 'enabled': True}}, 1)
    deleted = task(config={'alpha': {'present': True, 'context': {'enabled': True}}}, sequence=2)
    result, plan, _ = execute(monkeypatch, tmp_path, [present, deleted], {'alpha': {'enabled': True}},
                              category=CONTEXT_CATEGORY)
    assert plan.intents[0].state == 'deleted'
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    assert 'alpha is still configured' in result.summary


def test_modify_then_delete_carries_every_earlier_context(monkeypatch):
    """Each earlier expression's context joins the deletion as a union, in run order; presence never does."""
    first = task('merged', {'alpha': {'present': True, 'enabled': True}}, 1)
    second = task('merged', {'alpha': {'enabled': False}}, 2)
    again = task('merged', {'alpha': {'enabled': True}}, 3)
    deleted = task(sequence=4)
    [item] = context_plan(monkeypatch, [first, second, again, deleted]).intents
    assert item.state == 'deleted'
    assert shape(item) == [('present', True, c.Polarity.ABSENT),
                           ('history', ({'enabled': True}, {'enabled': False}), c.Polarity.ASSERTED)]
    assert json.loads(json.dumps(item.to_dict()))['assertions'][1]['value'] == [{'enabled': True}, {'enabled': False}]


def test_delete_then_present_recreates_without_the_deletion_context(monkeypatch):
    deleted = task(config={'alpha': {'present': True, 'context': {'enabled': False}}}, sequence=1)
    present = task('merged', {'alpha': {'enabled': True}}, 2)
    [item] = context_plan(monkeypatch, [deleted, present]).intents
    assert item.state == 'merged'
    assert shape(item) == [('enabled', True, c.Polarity.ASSERTED)]


def test_deletion_context_is_declared_and_refused_elsewhere(monkeypatch):
    binding = install(monkeypatch, category=CONTEXT_CATEGORY)
    subject = fact().subject
    item = engine.assert_named(CONTEXT_CATEGORY, binding, subject, {'present': True}, 'deleted',
                               context={'enabled': False})
    assert shape(item) == [('present', True, c.Polarity.ABSENT), ('enabled', False, c.Polarity.ASSERTED)]
    with pytest.raises(ValueError, match='deletion context needs a deleting state'):
        engine.assert_named(CONTEXT_CATEGORY, binding, subject, {'present': True}, 'merged', context={'enabled': False})
    for name in ('entries', 'history'):
        with pytest.raises(ValueError, match=f'deletion context is not declared for {name}'):
            engine.assert_named(CONTEXT_CATEGORY, binding, subject, {'present': True}, 'deleted', context={name: ()})
    with pytest.raises(ValueError, match='invalid attribute enabled'):
        engine.assert_named(CONTEXT_CATEGORY, binding, subject, {'present': True}, 'deleted', context={'enabled': 1})
    stray = replace(item, assertions=(*item.assertions, c.Assertion('entries', ('a',))))
    with pytest.raises(ValueError, match='deletion context is not declared for entries'):
        engine.compose(CONTEXT_CATEGORY, [stray], {IOS: binding})
    expressed = engine.assert_named(CONTEXT_CATEGORY, binding, subject, {'history': ({'enabled': True},)}, 'merged')
    with pytest.raises(ValueError, match='composed, never expressed'):
        engine.compose(CONTEXT_CATEGORY, [expressed], {IOS: binding})


def test_undeclared_context_on_a_deletion_is_refused_not_dropped(monkeypatch):
    binding = install(monkeypatch)
    item = engine.assert_named(CATEGORY, binding, fact().subject, {'present': True}, 'deleted')
    with pytest.raises(ValueError, match='deletion context is not declared for enabled'):
        engine.assert_named(CATEGORY, binding, fact().subject, {'present': True}, 'deleted', context={'enabled': True})
    stray = replace(item, assertions=(*item.assertions, c.Assertion('enabled', True)))
    with pytest.raises(ValueError, match='deletion context is not declared for enabled'):
        engine.compose(CATEGORY, [stray], {IOS: binding})


@pytest.mark.parametrize('changes,message', [
    ({'deletion_context': frozenset({'missing'}), 'deletion_history': 'history'}, 'non-presence attributes'),
    ({'deletion_context': frozenset({'present'}), 'deletion_history': 'history'}, 'non-presence attributes'),
    ({'deletion_context': frozenset({'enabled'}), 'deletion_history': None}, 'needs a deletion history'),
    ({'deletion_context': frozenset({'enabled'}), 'deletion_history': 'enabled'}, 'sequence attribute'),
    ({'deletion_context': frozenset(), 'deletion_history': 'history'}, 'sequence attribute'),
])
def test_deletion_context_declaration_is_validated(changes, message):
    with pytest.raises(ValueError, match=message):
        replace(CONTEXT_CATEGORY, **changes)


def test_classification_maps_module_words_to_engine_states(monkeypatch):
    """A module that spells deletion as absent still needs an enumerating read."""
    class AbsentAdapter(Adapter):
        states = frozenset({'merged', 'deleted', 'overridden', 'absent'})
        engine_states = MappingProxyType({'absent': 'deleted'})

    install(monkeypatch, EOS, adapter=AbsentAdapter(EOS))
    plan = plan_for([task('absent')], EOS)
    assert plan.coverage[0]['reason'] == 'no_certified_enumeration'
    assert not plan.obligations
    install(monkeypatch, EOS, adapter=type('Unmapped', (AbsentAdapter,), {'engine_states': None})(EOS))
    plan = plan_for([task('absent')], EOS)
    assert plan.coverage[0]['reason'] != 'no_certified_enumeration'


def keyed(family, *keys):
    return tuple(record for record in family.records if record.subject.key in keys)


def set_row(field='enabled', expected=True, polarity=c.Polarity.ASSERTED):
    scope = c.Scope('router', CELL, category='deletion', selection={'keys': ['alpha', 'beta']})
    return c.SetRow(scope, c.Quantifier.EACH, field, c.Equals(expected), polarity, 'point', 'point', 'read',
                    at_least=0, empty_detail='no selected subject exists')


def test_scope_hook_sees_the_baseline(monkeypatch):
    def hook(selection, family, *, baseline=None):
        if baseline is None:
            return c.RowOutcome(c.RowStatus.UNKNOWN, 'scope_undetermined', 'no read before the change')
        return keyed(family, *(record.subject.key for record in baseline.records))

    install(monkeypatch, category=replace(CATEGORY, select_scope=hook))
    family = c.FamilyFacts((fact(enabled=True), fact('beta', enabled=False)))
    before = c.FamilyFacts((fact(enabled=False),))
    index = SimpleNamespace(baseline_family=lambda device, category, cell: before)
    outcome = engine.evaluate_set_row(set_row(), family, index)
    assert outcome.status is c.RowStatus.PROVEN and outcome.detail == 'alpha: holds'
    assert engine.scope_members(set_row().scope, family, index) == (family.records[0],)
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.status is c.RowStatus.UNKNOWN and outcome.detail == 'no read before the change'
    none = SimpleNamespace(baseline_family=lambda device, category, cell: None)
    assert engine.evaluate_set_row(set_row(), family, none).reason == 'scope_undetermined'


def test_scope_selection_note_comes_first(monkeypatch):
    chosen = {}

    def hook(selection, family):
        return c.ScopeSelection(keyed(family, *chosen['keys']), 'scoped by the test selectors')

    install(monkeypatch, category=replace(CATEGORY, select_scope=hook))
    family = c.FamilyFacts((fact(enabled=True), fact('beta', enabled=False)))
    chosen['keys'] = ('alpha',)
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.status is c.RowStatus.PROVEN and outcome.detail == 'scoped by the test selectors; alpha: holds'
    chosen['keys'] = ()
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.detail == 'scoped by the test selectors; no selected subject exists'
    chosen['keys'] = ('beta',)
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.status is c.RowStatus.REFUTED
    assert outcome.detail == 'scoped by the test selectors; beta: value_differs'
    assert engine.select_members(set_row().scope, family)[1] == 'scoped by the test selectors'
    for bad in ('', '{secret}', 'line\nbreak'):
        with pytest.raises(ValueError):
            c.ScopeSelection((), bad)


def test_scope_selection_records_stay_in_their_family(monkeypatch):
    outside = fact('alpha', enabled=True)
    install(monkeypatch, category=replace(CATEGORY, select_scope=lambda selection, family: c.ScopeSelection(
        (outside,), 'scoped by the test selectors')))
    family = c.FamilyFacts((fact(enabled=True),))
    with pytest.raises(ValueError, match='outside its family'):
        engine.scope_members(set_row().scope, family)


def test_scope_note_reaches_findings_and_summary(monkeypatch, tmp_path):
    def noted(selection, family):
        return c.ScopeSelection(select_scope(selection, family), 'scoped by the test selectors')

    category = replace(CATEGORY, select_scope=noted)
    result, _, _ = execute(monkeypatch, tmp_path / 'empty', [task()], {'alpha': {}},
                           category=select_keys(['gamma'], category))
    assert result.status == 'PASS', result.summary
    assert any('scoped by the test selectors; no selected subject exists' in f.detail for f in result.findings)
    result, _, _ = execute(monkeypatch, tmp_path / 'refuted', [task()], {'alpha': {}, 'beta': {}},
                           category=select_keys(['beta'], category))
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH'], result.summary
    assert 'scoped by the test selectors; beta' in result.summary


def test_deletion_history_is_never_a_default_or_a_gap(monkeypatch):
    history = replace(CONTEXT_CATEGORY.attribute('history'), defaults=(c.DefaultFill(IOS, (), 'synthetic default'),))
    category = replace(CONTEXT_CATEGORY, attributes=(*CONTEXT_CATEGORY.attributes[:-1], history))
    binding = install(monkeypatch, category=category)
    item = engine.assert_named(category, binding, fact().subject, {'present': True}, 'overridden')
    assert 'history' not in engine.default_gaps(CONTEXT_CATEGORY, item)
    assert 'history' not in {a.attribute for a in engine.fill_defaults(category, binding, item).assertions}


@pytest.mark.parametrize('status,terminal', [(c.RowStatus.PROVEN, True), (c.RowStatus.REFUTED, True),
                                             (c.RowStatus.UNKNOWN, 1), (c.RowStatus.UNKNOWN, 'yes')])
def test_only_an_unknown_can_be_terminal(status, terminal):
    reason = {c.RowStatus.PROVEN: None, c.RowStatus.REFUTED: 'value_differs'}.get(status, 'scope_undetermined')
    with pytest.raises(ValueError):
        c.RowOutcome(status, reason, terminal=terminal)
    assert c.RowOutcome(c.RowStatus.UNKNOWN, 'scope_undetermined', 'fixed', terminal=True).terminal is True


@pytest.mark.parametrize('terminal', [True, False])
def test_terminal_unknown_survives_another_rows_text(monkeypatch, terminal):
    """A later row's UNKNOWN text replaces the terminal row's text; the claim still ends at once."""
    from ansible_collections.converg.verify.plugins.plugin_utils import planning, verdict
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    def hook(selection, family):
        return c.RowOutcome(c.RowStatus.UNKNOWN, 'scope_undetermined', 'fixed before the change', terminal=terminal)

    subject = c.SubjectKey('router', CELL, 'alpha')
    scope = c.Scope('router', CELL, category='deletion', selection={'keys': ['alpha']})
    claim_rows = (c.SetRow(scope, c.Quantifier.EACH, 'present', c.Equals(False), c.Polarity.ABSENT, 'point', 'point',
                           'read', at_least=0, empty_detail='no selected subject exists'),
                  c.Row(subject, 'enabled', c.Equals(True), c.Polarity.ASSERTED, 'point', 'point', 'read'))
    install(monkeypatch, category=replace(CATEGORY, select_scope=hook, rows=lambda item: claim_rows))
    obligation = Obligation('aaaaaaaaaaaaaaaa', 'router', 'deletion.configured', 'alpha', {}, 3, cell=CELL,
                            category='deletion', rows=claim_rows)
    entry = SimpleNamespace(family=c.FamilyFacts((fact(),)), error=None)
    index = SimpleNamespace(records_for=lambda item: [SimpleNamespace(error=None)], history=lambda item: (entry,),
                            baseline_family=lambda *args: None, unreadable_detail=lambda subject: '')
    failures = verdict._row_failures(obligation, entry, index)
    assert failures['EVIDENCE_UNAVAILABLE'].startswith('alpha / enabled: field_missing')
    # The surfaced text no longer carries the terminal sentence; the recorded code does.
    assert not failures['EVIDENCE_UNAVAILABLE'].endswith(verdict.UNCHANGEABLE)
    assert failures.terminal == ({'EVIDENCE_UNAVAILABLE'} if terminal else set())
    licence = verdict.licence_for(obligation, index, planning.SamplingPolicy())
    assert licence.terminal is terminal and licence.settled is terminal
    assert set(licence.failures) == ({'EVIDENCE_UNAVAILABLE'} if terminal else {'EVIDENCE_UNAVAILABLE', 'CONVERGENCE_TIMEOUT'})
