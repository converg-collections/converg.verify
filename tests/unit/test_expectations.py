"""Sealed predicates preserve types, order and composition across JSON."""
import json
from dataclasses import replace
from types import MappingProxyType

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from test_contract import declaration, fact, probe_binding, row, subject


@pytest.mark.parametrize('expected,actual,holds', [
    (c.Equals(True), True, True), (c.Equals(True), 1, False),
    (c.Equals(1), True, False), (c.Equals(1), 1.0, False),
    (c.Equals('up'), 'down', False),
    (c.OneOf(frozenset({'up', 'ready'})), 'ready', True),
    (c.OneOf(frozenset({True})), 1, False),
    (c.OneOf(frozenset({1})), True, False),
    (c.OneOf(frozenset()), 'up', False),
    (c.OrderedEquals(('a', 'b')), ('a', 'b'), True),
    (c.OrderedEquals(('a', 'b')), ('b', 'a'), False),
    (c.OrderedEquals(('a', 'a')), ('a',), False),
    (c.OrderedEquals((True,)), (1,), False),
    (c.OrderedEquals(()), (), True),
    (c.OrderedSubsequence(('a', 'c')), ('a', 'b', 'c'), True),
    (c.OrderedSubsequence(('a', 'c')), ('c', 'a'), False),
    (c.OrderedSubsequence(('a', 'a')), ('a',), False),
    (c.OrderedSubsequence((True,)), (1,), False),
    (c.OrderedSubsequence(()), (), True),
    (c.OrderedSubsequence(('a',)), 'a', False),
])
def test_typed_expectations(expected, actual, holds):
    assert engine.evaluate_expectation(expected, actual).status is (
        c.RowStatus.PROVEN if holds else c.RowStatus.REFUTED)


@pytest.mark.parametrize('expected', [
    c.Equals(True), c.Equals(1), c.Equals(None), c.Equals(frozenset()),
    c.Equals({'nested': (1, True), 'set': frozenset({'x', 'y'})}),
    c.OneOf(frozenset({1, 'one', None})),
    c.OrderedEquals(({'sequence': 10, 'permit': True}, {'sequence': 20})),
    c.OrderedSubsequence(('a', 'a', 'c')),
])
def test_expectation_and_row_json_round_trip(expected):
    payload = json.loads(json.dumps(expected.to_dict()))
    assert type(expected).from_dict(payload) == expected
    sealed = row(expected=expected)
    assert c.Row.from_dict(json.loads(json.dumps(sealed.to_dict()))) == sealed
    assert 'comparator' not in sealed.to_dict()
    assert 'condition' not in sealed.to_dict()


def test_unknown_and_mismatched_expectation_tags_are_refused():
    with pytest.raises(ValueError):
        c.expectation_from_dict({'kind': 'guess'})
    with pytest.raises(TypeError):
        c.Equals.from_dict(c.OneOf(frozenset({True})).to_dict())


def test_health_uses_the_typed_predicate():
    assert c.Health('healthy', c.OneOf(frozenset({True}))).holds(fact())
    assert not c.Health('healthy', c.Equals(1)).holds(fact())
    assert not c.Health('far_end', c.Equals(None)).holds(fact())


def test_map_and_sequence_composition_preserves_silence_order_and_duplicates():
    category = replace(declaration(), attributes=(
        c.Attribute('settings', c.Kind.MAP, lambda v: isinstance(v, dict), 'map'),
        c.Attribute('entries', c.Kind.SEQUENCE, lambda v: isinstance(v, (list, tuple)), 'sequence'),
    ))
    binding = replace(probe_binding(), admissions=tuple(
        replace(probe_binding().admissions[0], attribute=a.name) for a in category.attributes))
    values = [
        {'settings': {'keep': 1, 'replace': 2}, 'entries': ['b', 'a']},
        {'settings': {'replace': 3, 'new': 4}, 'entries': ['a', 'c']},
        {},
    ]
    items = [engine.assert_named(category, binding, subject(), value, sources=(i,))
             for i, value in enumerate(values)]
    result, = engine.compose(category, items, {'platform': binding})
    assert result.get('settings') == {'keep': 1, 'replace': 3, 'new': 4}
    assert result.get('entries') == ('b', 'a', 'a', 'c')
    assert result.sources == (0, 1, 2)


def entry(seq, action, **extra):
    return {'seq': seq, 'action': action, **extra}


def test_subsequence_reports_unexpressed_entries_before_each_expressed_entry():
    outcome = engine.evaluate_expectation(c.OrderedSubsequence(('a', 'c')), ('x', 'a', 'b', 'y', 'c'))
    assert outcome.status is c.RowStatus.PROVEN
    assert outcome.detail == (
        '1 entry not expressed by the transcript precedes expressed entry 1 (device positions 1); '
        '2 entries not expressed by the transcript precede expressed entry 2 (device positions 3, 4)')
    assert engine.evaluate_expectation(c.OrderedSubsequence(('a', 'c')), ('a', 'c', 'z')).detail is None


def test_partial_items_match_on_every_key_they_carry():
    expected = c.OrderedSubsequence((entry(10, 'permit'), {'action': 'deny'}), partial=True)
    observed = (entry(10, 'permit', log=True), entry(15, 'permit'), entry(20, 'deny', source='any'))
    outcome = engine.evaluate_expectation(expected, observed)
    assert outcome.status is c.RowStatus.PROVEN
    assert outcome.detail == (
        'expressed entry 1 matched a device entry with extra keys log; '
        '1 entry not expressed by the transcript precedes expressed entry 2 (device positions 2); '
        'expressed entry 2 matched a device entry with extra keys seq, source')
    differing = (entry(10, 'deny', log=True), entry(20, 'deny'))
    assert engine.evaluate_expectation(c.OrderedSubsequence((entry(10, 'permit'),), partial=True),
                                       differing).status is c.RowStatus.REFUTED
    exact = c.OrderedSubsequence((entry(10, 'permit'),))
    assert engine.evaluate_expectation(exact, observed).status is c.RowStatus.REFUTED
    assert engine.evaluate_expectation(exact, (entry(10, 'permit'),)).status is c.RowStatus.PROVEN


def test_partial_items_keep_the_type_strict_rule():
    expected = c.OrderedSubsequence(({'count': 1},), partial=True)
    assert engine.evaluate_expectation(expected, ({'count': True},)).status is c.RowStatus.REFUTED
    assert engine.evaluate_expectation(expected, ({'count': 1},)).status is c.RowStatus.PROVEN


@pytest.mark.parametrize('partial', [False, True])
def test_a_resequenced_match_is_refuted_and_named(partial):
    expected = c.OrderedSubsequence((entry(10, 'permit'), entry(20, 'deny')), partial=partial)
    outcome = engine.evaluate_expectation(expected, (entry(15, 'permit'), entry(25, 'deny')))
    assert (outcome.status, outcome.reason) == (c.RowStatus.REFUTED, 'value_differs')
    assert outcome.detail.startswith('resequenced')
    other = engine.evaluate_expectation(expected, (entry(15, 'permit'), entry(25, 'permit')))
    assert other == c.RowOutcome(c.RowStatus.REFUTED, 'value_differs')


def test_partial_is_sealed_only_when_set():
    plain = c.OrderedSubsequence((entry(10, 'permit'),))
    partial = c.OrderedSubsequence((entry(10, 'permit'),), partial=True)
    assert 'partial' not in plain.to_dict()
    assert partial.to_dict()['partial'] is True
    for expected in (plain, partial):
        assert c.OrderedSubsequence.from_dict(json.loads(json.dumps(expected.to_dict()))) == expected
    with pytest.raises(ValueError):
        c.expectation_from_dict({**plain.to_dict(), 'partial': False})
    with pytest.raises(ValueError):
        c.OrderedSubsequence(('a',), partial=True)


@pytest.mark.parametrize('actual,holds', [
    ((), True), (('a',), True), (('b', 'a'), True), (['b'], True),
    (('c',), False), (('a', 'c'), False), ('a', False), (None, False),
    ({'a'}, False), ({'a': True}, False),
])
def test_subset_of_checks_every_observed_item_and_requires_a_sequence(actual, holds):
    expected = c.SubsetOf(('a', 'b'))
    assert engine.evaluate_expectation(expected, actual).status is (
        c.RowStatus.PROVEN if holds else c.RowStatus.REFUTED)


@pytest.mark.parametrize('allowed,actual', [(True, 1), (1, True), (1, 1.0)])
def test_subset_of_keeps_strict_value_types(allowed, actual):
    assert engine.evaluate_expectation(c.SubsetOf((allowed,)), (actual,)).status is c.RowStatus.REFUTED


def test_subset_of_round_trips_as_an_expectation_and_a_row():
    expected = c.SubsetOf(('a', 'b'))
    payload = json.loads(json.dumps(expected.to_dict()))
    assert payload == {'kind': 'subset_of', 'items': ['a', 'b']}
    assert c.expectation_from_dict(payload) == expected
    assert c.SubsetOf.from_dict(payload) == expected
    sealed = row(expected=expected)
    assert c.Row.from_dict(json.loads(json.dumps(sealed.to_dict()))) == sealed
    with pytest.raises(ValueError, match='malformed expectation'):
        c.expectation_from_dict({**payload, 'extra': True})


def test_subset_of_freezes_nested_items():
    items = [{'members': ['a', 'b']}]
    expected = c.SubsetOf(items)
    items[0]['members'].append('c')
    assert expected.items[0]['members'] == ('a', 'b')
    actual = MappingProxyType({'members': ('a', 'b')})
    different = MappingProxyType({'members': ('a', 'b', 'c')})
    assert engine.evaluate_expectation(expected, (actual,)).status is c.RowStatus.PROVEN
    assert engine.evaluate_expectation(expected, (different,)).status is c.RowStatus.REFUTED
    assert engine.evaluate_expectation(expected, (dict(actual),)).status is c.RowStatus.REFUTED


def test_subset_of_text_and_verdict_kind():
    from ansible_collections.converg.verify.plugins.plugin_utils import verdict

    expected = c.SubsetOf(('a', 'b'))
    assert engine._expectation_text(expected) == "subset of ('a', 'b')"
    assert verdict._expected_kind(expected) == 'subset_of'
    outcome = engine.evaluate_expectation(c.Conditional(((None, expected),)), ('a',))
    assert outcome.status is c.RowStatus.PROVEN
    assert outcome.detail == "alternative 0: otherwise; subset of ('a', 'b')"
