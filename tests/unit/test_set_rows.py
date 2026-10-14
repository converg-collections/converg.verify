"""Set claims keep membership uncertainty and counterexamples in scope."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv2', 'process': '1'})
FIELDS = (
    c.FactField('key', c.Role.KEY, lambda value: isinstance(value, str)),
    c.FactField('interface', c.Role.CONFIG, lambda value: isinstance(value, str), optional=True),
    c.FactField('area', c.Role.CONFIG, lambda value: isinstance(value, str), optional=True),
    c.FactField('state', c.Role.STATE, values={'FULL', '2WAY', 'EXSTART'}, optional=True),
    c.FactField('pair_role', c.Role.STATE, lambda value: isinstance(value, str), optional=True),
    c.FactField('uptime', c.Role.WITNESS, lambda value: True, optional=True),
)


def member(key='peer/Gi2', interface='Gi2', *, state='FULL', unreadable=(), **values):
    return c.FactRecord(c.SubjectKey('router', CELL, key), FIELDS,
                       {'key': key, 'interface': interface, 'area': '0.0.0.0',
                        'state': state, 'pair_role': 'DR/BDR', **values}, frozenset(unreadable))


def set_row(interface='Gi2'):
    return c.SetRow(c.Scope('router', CELL, (c.FieldIn('interface', {interface}),
                                            c.FieldIn('area', {'0.0.0.0'}))),
                    c.Quantifier.EACH, 'state', c.Equals('FULL'), c.Polarity.ASSERTED,
                    'stable', 'interval', 'ospf.neighbor / state', witness='uptime')


def test_set_row_empty_never_proves():
    outcome = engine.evaluate_set_row(set_row(), c.FamilyFacts(()))
    assert (outcome.status, outcome.reason) == (c.RowStatus.REFUTED, 'subject_missing')


@pytest.mark.parametrize('minimum', [-1, True, 1.5])
def test_set_row_requires_a_positive_integer_minimum(minimum):
    with pytest.raises(ValueError, match='at least one'):
        replace(set_row(), at_least=minimum)


def test_set_row_is_evaluated_per_scope():
    family = c.FamilyFacts((member(),))
    assert engine.evaluate_set_row(set_row('Gi2'), family).status is c.RowStatus.PROVEN
    assert engine.evaluate_set_row(set_row('Gi5'), family).status is c.RowStatus.REFUTED


def test_set_row_counterexample_refutes():
    family = c.FamilyFacts((member(), member('other/Gi2', state='2WAY')))
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.status is c.RowStatus.REFUTED and 'other/Gi2' in outcome.detail


def test_set_row_refuted_beats_unknown():
    family = c.FamilyFacts((member(unreadable={'state'}), member('other/Gi2', state='2WAY')))
    assert engine.evaluate_set_row(set_row(), family).status is c.RowStatus.REFUTED


@pytest.mark.parametrize('field', ['interface', 'area'])
def test_set_row_scope_undetermined_names_the_record(field):
    record = member(unreadable={field})
    outcome = engine.evaluate_set_row(set_row(), c.FamilyFacts((record,)))
    assert (outcome.status, outcome.reason) == (c.RowStatus.UNKNOWN, 'scope_undetermined')
    assert record.subject.key in outcome.detail


def test_a_definitely_excluded_record_does_not_make_membership_unknown():
    record = member('other/Gi5', 'Gi5', unreadable={'area'})
    assert engine.scope_members(set_row().scope, c.FamilyFacts((member(), record))) == (member(),)


def test_conditional_role_rule_and_unreadable_alternative():
    row = replace(set_row(), expected=c.Conditional((
        (c.FieldIn('pair_role', {'DROTHER/DROTHER'}), c.OneOf({'FULL', '2WAY'})),
        (None, c.Equals('FULL')))))
    good = member(state='2WAY', pair_role='DROTHER/DROTHER')
    result = engine.evaluate_set_row(row, c.FamilyFacts((good,)))
    assert result.status is c.RowStatus.PROVEN and 'alternative 0' in result.detail
    unknown = replace(good, unreadable=frozenset({'pair_role'}))
    result = engine.evaluate_set_row(row, c.FamilyFacts((unknown,)))
    assert (result.status, result.reason) == (c.RowStatus.UNKNOWN, 'field_unreadable')


@pytest.mark.parametrize("as_context", [False, True])
def test_family_refuses_duplicate_subject(as_context):
    record = member()
    with pytest.raises(ValueError, match='duplicate subject'):
        duplicate = replace(record, values={**record.values, 'state': '2WAY'})
        c.FamilyFacts((record,), duplicate) if as_context else c.FamilyFacts((record, duplicate))


def test_set_row_round_trip_preserves_its_scope_and_predicate():
    row = set_row()
    item = Obligation('set', 'router', 'ospf.adjacency.full', '', {}, 3,
                      cell=CELL, category='ospf', rows=(row,))
    assert item.to_dict()['rows'][0]['row_kind'] == 'set'
    assert Obligation(**item.to_dict()) == item
    plain = row.for_subject(member().subject)
    assert 'row_kind' not in plain.to_dict()
    assert c.Row.from_dict(plain.to_dict()) == plain


def test_unknown_row_kind_is_refused():
    wire = {**set_row().for_subject(member().subject).to_dict(), 'row_kind': 'unrecognized'}
    with pytest.raises(ValueError, match='unknown row kind'):
        Obligation('set', 'router', 'ospf.adjacency.full', '', cell=CELL, category='ospf', rows=(wire,))


def test_set_row_must_match_the_kind_witness():
    kind = c.ClaimKind('ospf.adjacency.full', ('ospf.interface', 'ospf.neighbor'), True, witness='uptime')
    kind.check_rows((set_row(),))
    with pytest.raises(ValueError, match='declares witness'):
        kind.check_rows((replace(set_row(), witness='other'),))


def test_known_counterexample_beats_an_undetermined_member():
    family = c.FamilyFacts((member(unreadable={'area'}), member('other/Gi2', state='2WAY')))
    outcome = engine.evaluate_set_row(set_row(), family)
    assert outcome.status is c.RowStatus.REFUTED
    assert 'other/Gi2' in outcome.detail


def test_zero_minimum_requires_safe_detail():
    with pytest.raises(ValueError, match='empty_detail'):
        replace(set_row(), at_least=0)
    row = replace(set_row(), at_least=0, empty_detail='no member exists')
    assert c.row_from_dict(row.to_dict()) == row
    assert engine.evaluate_set_row(row, c.FamilyFacts(())).detail == 'no member exists'
