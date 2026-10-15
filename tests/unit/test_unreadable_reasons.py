"""Closed causes survive row evaluation, part attachment and decoder derivation."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import part_rules
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from test_contract import declaration, fact, row


def test_part_reasons_fit_closed_row_vocabulary():
    assert c.UNREADABLE_REASONS == frozenset({
        'field_unreadable', 'unmodelled_kind', 'unknown_word', 'unplaceable_line',
        'uncertified_name', 'cell_not_readable', 'session_state', 'sources_disagree', 'selection_ambiguous', 'slot_disagreement',
        'reference_unavailable'})
    assert set().union(*part_rules.REASONS.values()) <= c.UNREADABLE_REASONS
    for reason in c.UNREADABLE_REASONS:
        assert c.RowOutcome(c.RowStatus.UNKNOWN, reason).reason == reason


def test_part_reasoned_row_and_readable_neighbor():
    record = replace(fact(), unreadable=frozenset({'configured'}), unreadable_reasons={'configured': 'unknown_word'})
    assert engine.evaluate_row(row(), record) == c.RowOutcome(c.RowStatus.UNKNOWN, 'unknown_word')
    assert engine.evaluate_row(row(field='healthy'), record) == c.RowOutcome(c.RowStatus.PROVEN)


def test_wildcard_and_generic_fallback():
    record = replace(fact(), unreadable=frozenset({'*'}), unreadable_reasons={'*': 'session_state'})
    for field in ('configured', 'healthy', 'count'):
        assert engine.evaluate_row(row(field=field), record).reason == 'session_state'
    record = replace(record, unreadable=frozenset({'*', 'configured'}),
                     unreadable_reasons={'*': 'session_state', 'configured': 'sources_disagree'})
    assert record.reason_for('configured') == 'sources_disagree'
    assert record.reason_for('healthy') == 'session_state'
    assert replace(record, unreadable_reasons={}).reason_for('configured') == 'field_unreadable'
    assert engine.evaluate_row(row(), replace(record, unreadable_reasons={})).reason == 'field_unreadable'


@pytest.mark.parametrize('reason', ['raw configuration text', '', None, 3, ['unknown_word']])
def test_decoder_reason_outside_vocabulary_is_refused(reason):
    with pytest.raises(ValueError, match='unknown unreadable reason'):
        replace(fact(), unreadable=frozenset({'configured'}), unreadable_reasons={'configured': reason})


@pytest.mark.parametrize('key', ['healthy', '*'])
def test_reason_key_must_be_unreadable(key):
    with pytest.raises(ValueError, match='reason key must be unreadable'):
        replace(fact(), unreadable=frozenset({'configured'}), unreadable_reasons={key: 'unknown_word'})


def test_reason_mapping_is_frozen_copy():
    reasons = {'configured': 'unknown_word'}
    record = replace(fact(), unreadable=frozenset(reasons), unreadable_reasons=reasons)
    reasons['configured'] = 'session_state'
    assert record.reason_for('configured') == 'unknown_word'
    with pytest.raises(TypeError):
        record.unreadable_reasons['configured'] = 'session_state'


def test_conditional_and_scope_use_condition_reason():
    record = replace(fact(), unreadable=frozenset({'healthy'}), unreadable_reasons={'healthy': 'sources_disagree'})
    condition = c.FieldIn('healthy', {True})
    expected = c.Conditional(((condition, c.Equals(True)),))
    assert engine.evaluate_row(row(expected=expected), record).reason == 'sources_disagree'
    health = c.Health('configured', expected)
    assert health.unreadable_reasons(record) == {'healthy': 'sources_disagree'}
    assert not health.holds(record)
    scope = c.Scope(record.subject.device, record.subject.cell, (condition,))
    assert engine.scope_members(scope, c.FamilyFacts((record,))) == c.RowOutcome(
        c.RowStatus.UNKNOWN, 'scope_undetermined', 'key: scope membership cannot be determined (sources_disagree)')
    scope = replace(scope, where=(c.FieldIn('far_end', {True}),))
    assert engine.scope_members(scope, c.FamilyFacts((record,))).detail == (
        'key: scope membership cannot be determined (field_missing)')


@pytest.mark.parametrize('fields', [frozenset({'configured'}), None])
@pytest.mark.parametrize('listed', [False, True])
def test_attach_maps_part_reasons(fields, listed):
    record = fact()
    part = c.Unreadable(record.subject.key, fields, 'unknown_word', 'fixed description', 'capture')
    family = c.FamilyFacts((record,) if listed else ())
    attached = FactIndex._attach(family, declaration(), record.subject.device, record.subject.cell,
                                {'probe.read': (part,)}, {'probe.read'})
    actual = attached.get(record.subject)
    assert actual.unreadable_reasons == {field: 'unknown_word' for field in (fields or {'*'})}
    assert actual.reason_for('configured') == 'unknown_word'


def test_attach_preserves_decoder_reason_and_context():
    record = replace(fact(), unreadable=frozenset({'configured'}), unreadable_reasons={'configured': 'sources_disagree'})
    part = c.Unreadable(record.subject.key, frozenset({'configured', 'healthy'}), 'unknown_word', 'fixed description', 'capture')
    family = FactIndex._attach(c.FamilyFacts((record,)), declaration(), record.subject.device, record.subject.cell,
                               {'probe.read': (part,)}, {'probe.read'})
    assert family.get(record.subject).unreadable_reasons == {'configured': 'sources_disagree', 'healthy': 'unknown_word'}
    part = replace(part, key='', fields=None, reason='cell_not_readable')
    for context in (None, replace(record, unreadable=frozenset({'*'}), unreadable_reasons={'*': 'session_state'})):
        family = FactIndex._attach(c.FamilyFacts((), context), declaration(), record.subject.device, record.subject.cell,
                                   {'probe.read': (part,)}, {'probe.read'})
        assert not family.enumerated
        assert family.context.reason_for('*') == ('session_state' if context else 'cell_not_readable')


@pytest.mark.parametrize('source,fields,reason,derived', [
    ('ospf.neighbor', {'neighbor_role'}, 'unknown_word', {'neighbor_role', 'pair_role'}),
    ('ospf.interface', {'local_role', 'area'}, 'unplaceable_line', {'local_role', 'area', 'pair_role'}),
    ('ospf.process', {'areas'}, 'unplaceable_line', {'areas'}),
])
def test_ospf_consumed_and_derived_causes(source, fields, reason, derived):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf

    peer, interface = '192.0.2.1/GigabitEthernet2', 'GigabitEthernet2'
    keys = {ospf.NEIGHBOR_READ: peer, ospf.INTERFACE_READ: interface, ospf.PROCESS_READ: 'process'}
    # Synthetic typed records isolate the join from parser behavior.
    values = {ospf.NEIGHBOR_READ: {peer: {'interface': interface, 'neighbor_role': 'DR'}},
              ospf.INTERFACE_READ: {interface: {'area': '0.0.0.0', 'local_role': 'BDR'}},
              ospf.PROCESS_READ: {'process': {'areas': ['0.0.0.0']}}}
    part = c.Unreadable(keys[source], frozenset(fields), reason, 'fixed description', 'capture')
    family = ospf.decode('device', values, ospf.CELL, unreadable={source: (part,)})
    target = 'process' if source == ospf.PROCESS_READ else peer
    record = family.get(c.SubjectKey('device', ospf.CELL, target))
    assert record.unreadable_reasons == dict.fromkeys(derived, reason)
    if source == ospf.INTERFACE_READ:
        assert family.get(c.SubjectKey('device', ospf.CELL, interface)).unreadable_reasons == dict.fromkeys(fields, reason)


def test_bgp_whole_part_keeps_context_reason():
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    part = c.Unreadable('', None, 'cell_not_readable', 'fixed description', 'capture')
    family = bgp.decode('device', {'bgp.summary': {'local_as': 65001, 'neighbors': {}}},
                        unreadable={'bgp.summary': (part,)})
    assert not family.enumerated
    assert family.context.unreadable_reasons == {'*': 'cell_not_readable'}


@pytest.mark.parametrize('source', ['partner_age', 'partner_state', 'actor_state', '*'])
def test_lag_partner_fresh_inherits_source_reason(source):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import lag
    from test_lag_category import IOS, captures

    parsed = {rid: bindings.read_for(IOS, rid, lag.CELL).parse(text) for rid, text in captures(IOS).items()}
    part = c.Unreadable('GigabitEthernet3', None if source == '*' else frozenset({source}),
                        'unknown_word', 'fixed description', 'capture')
    family = lag.decode('ios-01', {rid: getattr(value, 'value', value) for rid, value in parsed.items()},
                        unreadable={lag.LACP_NEIGHBOR_READ: (part,)})
    record = family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3'))
    assert record.reason_for('partner_fresh') == 'unknown_word'


@pytest.mark.parametrize('mapped', [False, True])
def test_not_enumerated_uses_context_reason(monkeypatch, mapped):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils import categories, verdict
    from ansible_collections.converg.verify.plugins.plugin_utils.facts import CellFacts

    category = replace(declaration(), rows=lambda item: (row(),))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    context = replace(fact(), unreadable=frozenset({'*'}), unreadable_reasons={'*': 'cell_not_readable'}) if mapped else None
    entry = CellFacts(c.FamilyFacts((), context, enumerated=False))
    item = SimpleNamespace(category=category.name, rows=())
    index = SimpleNamespace(unreadable_detail=lambda subject: 'part detail')
    failures = verdict._row_failures(item, entry, index)
    reason = 'cell_not_readable' if mapped else 'field_unreadable'
    assert failures == {'EVIDENCE_UNAVAILABLE':
                        f'key / configured: unreadable ({reason}); evidence needed from show probe / configured '
                        'to evaluate equals on device; part detail'}
